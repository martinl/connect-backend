package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/martinl/connect-backend/internal/db"
	"github.com/martinl/connect-backend/internal/ffmpeg"
	"github.com/martinl/connect-backend/internal/metrics"
	"github.com/martinl/connect-backend/internal/storage"
)

// SegmentJobPayload is stored in ingest_jobs.payload.
type SegmentJobPayload struct {
	DongleID string `json:"dongle_id"`
	RouteID  string `json:"route_id"`
	Segment  int    `json:"segment"`
	Key      string `json:"key"`
	Filename string `json:"filename"`
}

// Worker consumes durable Postgres ingest_jobs using SKIP LOCKED.
type Worker struct {
	store   db.Store
	objects storage.ObjectStore
	log     *slog.Logger
}

func NewWorker(store db.Store, objects storage.ObjectStore, log *slog.Logger) *Worker {
	return &Worker{store: store, objects: objects, log: log}
}

// Run polls for pending ingest jobs until ctx is cancelled.
func (w *Worker) Run(ctx context.Context) {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for {
				job, err := w.store.ClaimNextIngestJob(ctx)
				if errors.Is(err, db.ErrNotFound) {
					break
				}
				if err != nil {
					w.log.Error("claim ingest job failed", "err", err)
					break
				}
				started := time.Now()
				err = w.process(ctx, job)
				metrics.ObserveIngestJob(job.Kind, err, time.Since(started))
				if err != nil {
					w.log.Warn("ingest job failed", "job_id", job.ID, "kind", job.Kind, "attempt", job.Attempts, "err", err)
					retry := time.Now().UTC().Add(time.Duration(job.Attempts*job.Attempts*5) * time.Second)
					_ = w.store.FailIngestJob(ctx, job.ID, err.Error(), retry)
				} else {
					_ = w.store.CompleteIngestJob(ctx, job.ID)
				}
			}
		}
	}
}

func (w *Worker) process(ctx context.Context, job *db.IngestJob) error {
	var p SegmentJobPayload
	if err := json.Unmarshal(job.Payload, &p); err != nil {
		return fmt.Errorf("invalid payload: %w", err)
	}
	switch job.Kind {
	case "qcam_probe":
		return w.probeQCam(ctx, p)
	case "segment_log":
		if strings.HasPrefix(p.Filename, "qlog.") {
			return w.processQLog(ctx, p)
		}
		return w.validateRLog(ctx, p)
	case "bootlog":
		return w.processBootlog(ctx, p)
	default:
		return fmt.Errorf("unknown ingest job kind: %s", job.Kind)
	}
}

func (w *Worker) processQLog(ctx context.Context, p SegmentJobPayload) error {
	obj, err := w.objects.Get(ctx, p.Key, "")
	if err != nil {
		return err
	}
	defer obj.Body.Close()

	data, truncated, err := DecompressBoundedPartial(obj.Body, p.Filename, DefaultMaxDecompressedBytes)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		w.log.Warn("skipping empty qlog", "key", p.Key, "truncated", truncated)
		return nil
	}
	if truncated {
		w.log.Warn("qlog stream truncated; continuing with partial payload", "key", p.Key, "decoded_bytes", len(data))
	}

	res, err := ParseQLog(data, p.Segment)
	if errors.Is(err, ErrEmptyLog) {
		w.log.Warn("skipping qlog with no readable messages", "key", p.Key)
		return nil
	}
	if err != nil {
		return err
	}

	segStr := strconv.Itoa(p.Segment)
	coordsKey, err := storage.DerivedSegmentKey(p.DongleID, p.RouteID, segStr, "coords.json")
	if err != nil {
		return err
	}
	eventsKey, err := storage.DerivedSegmentKey(p.DongleID, p.RouteID, segStr, "events.json")
	if err != nil {
		return err
	}

	coordsBytes, err := json.Marshal(res.Coords)
	if err != nil {
		return fmt.Errorf("marshal coords.json: %w", err)
	}
	eventsBytes, err := json.Marshal(res.Events)
	if err != nil {
		return fmt.Errorf("marshal events.json: %w", err)
	}

	if err := w.objects.Put(ctx, coordsKey, bytes.NewReader(coordsBytes), int64(len(coordsBytes)), "application/json"); err != nil {
		return fmt.Errorf("upload coords.json: %w", err)
	}
	if err := w.objects.Put(ctx, eventsKey, bytes.NewReader(eventsBytes), int64(len(eventsBytes)), "application/json"); err != nil {
		return fmt.Errorf("upload events.json: %w", err)
	}

	hasSprite := false
	if len(res.Thumbnails) > 0 {
		spriteBytes, err := BuildSpriteJPEG(res.Thumbnails)
		if err != nil {
			w.log.Warn("sprite build failed; continuing without sprite", "key", p.Key, "err", err)
		} else if len(spriteBytes) > 0 {
			spriteKey, err := storage.DerivedSegmentKey(p.DongleID, p.RouteID, segStr, "sprite.jpg")
			if err != nil {
				return err
			}
			if err := w.objects.Put(ctx, spriteKey, bytes.NewReader(spriteBytes), int64(len(spriteBytes)), "image/jpeg"); err != nil {
				return fmt.Errorf("upload sprite.jpg: %w", err)
			}
			hasSprite = true
		}
	}

	fullname := p.DongleID + "|" + p.RouteID
	if err := w.store.UpdateSegmentIngest(ctx, fullname, p.Segment, db.SegmentIngestUpdate{
		HasCoords:      true,
		HasEvents:      true,
		HasSprite:      hasSprite,
		HasGPS:         res.HasGPS,
		StartTime:      res.StartTime,
		EndTime:        res.EndTime,
		StartLat:       res.StartLat,
		StartLng:       res.StartLng,
		EndLat:         res.EndLat,
		EndLng:         res.EndLng,
		DistanceMeters: res.DistanceMeters,
	}); err != nil {
		return fmt.Errorf("update segment ingest: %w", err)
	}

	if err := w.store.RecomputeRouteSummary(ctx, fullname, &db.RouteMetadataUpdate{
		CarFingerprint: res.CarFingerprint,
		GitBranch:      res.GitBranch,
		GitCommit:      res.GitCommit,
		GitRemote:      res.GitRemote,
		Version:        res.Version,
	}); err != nil {
		return fmt.Errorf("recompute route summary: %w", err)
	}

	if res.DeviceType != "" || res.Version != "" {
		if err := w.store.UpdateDeviceMetadata(ctx, p.DongleID, res.DeviceType, res.Version); err != nil {
			return fmt.Errorf("update device metadata: %w", err)
		}
	}

	if res.LastLocation != nil {
		w.updateDeviceLastLocation(ctx, p.DongleID, res.LastLocation)
	}

	w.log.Info("qlog processed",
		"key", p.Key,
		"messages", res.ReadableMessages,
		"coords", len(res.Coords),
		"events", len(res.Events),
		"has_sprite", hasSprite,
		"distance_m", res.DistanceMeters,
	)
	return nil
}

func (w *Worker) updateDeviceLastLocation(ctx context.Context, dongleID string, loc *DeviceLocation) {
	dev, err := w.store.GetDevice(ctx, dongleID)
	if err != nil {
		return
	}
	if len(dev.LastLocation) > 0 {
		var prev struct {
			Time int64 `json:"time"`
		}
		if err := json.Unmarshal(dev.LastLocation, &prev); err == nil && prev.Time > loc.Time {
			return
		}
	}
	locBytes, err := json.Marshal(loc)
	if err != nil {
		return
	}
	if err := w.store.UpdateDeviceLocation(ctx, dongleID, locBytes); err != nil {
		w.log.Warn("update device location failed", "dongle_id", dongleID, "err", err)
	}
}

func (w *Worker) validateRLog(ctx context.Context, p SegmentJobPayload) error {
	obj, err := w.objects.Get(ctx, p.Key, "")
	if err != nil {
		return err
	}
	defer obj.Body.Close()

	if err := ValidateCompressedStreamHeader(obj.Body, p.Filename, 64*1024); err != nil {
		return err
	}
	w.log.Info("rlog header validated", "key", p.Key)
	return nil
}

func (w *Worker) processBootlog(ctx context.Context, p SegmentJobPayload) error {
	obj, err := w.objects.Get(ctx, p.Key, "")
	if err != nil {
		return err
	}
	defer obj.Body.Close()

	data, truncated, err := DecompressBoundedPartial(obj.Body, p.Filename, DefaultMaxDecompressedBytes)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		w.log.Warn("skipping empty bootlog", "key", p.Key, "truncated", truncated)
		return nil
	}
	if truncated {
		w.log.Warn("bootlog stream truncated; continuing with partial payload", "key", p.Key, "decoded_bytes", len(data))
	}

	res, err := ParseBootlog(data)
	if errors.Is(err, ErrEmptyLog) {
		w.log.Warn("skipping bootlog with no readable messages", "key", p.Key)
		return nil
	}
	if err != nil {
		return err
	}

	derivedKey, err := storage.BootlogDerivedKey(p.DongleID, p.Filename)
	if err != nil {
		return err
	}
	if err := w.objects.Put(ctx, derivedKey, bytes.NewReader(res.UnlogText), int64(len(res.UnlogText)), "text/plain; charset=utf-8"); err != nil {
		return fmt.Errorf("upload bootlog unlog: %w", err)
	}
	if err := w.store.UpdateDeviceLogUnlog(ctx, p.DongleID, p.Key, derivedKey, res.RecordedAt); err != nil {
		return fmt.Errorf("update device log unlog: %w", err)
	}
	if res.DeviceType != "" || res.Version != "" {
		if err := w.store.UpdateDeviceMetadata(ctx, p.DongleID, res.DeviceType, res.Version); err != nil {
			return fmt.Errorf("update device metadata: %w", err)
		}
	}

	w.log.Info("bootlog processed",
		"key", p.Key,
		"derived_key", derivedKey,
		"messages", res.ReadableMessages,
		"unlog_bytes", len(res.UnlogText),
	)
	return nil
}

func (w *Worker) probeQCam(ctx context.Context, p SegmentJobPayload) error {
	obj, err := w.objects.Get(ctx, p.Key, "")
	if err != nil {
		return err
	}
	defer obj.Body.Close()

	tmp, err := os.CreateTemp("", "qcam-*.ts")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	const maxProbeBytes = 200 * 1024 * 1024
	n, err := io.Copy(tmp, io.LimitReader(obj.Body, maxProbeBytes+1))
	_ = tmp.Close()
	if err != nil {
		return err
	}
	if n > maxProbeBytes {
		return errors.New("qcamera.ts exceeds max probe size")
	}

	head := make([]byte, 4096)
	// #nosec G304 -- server-created temp file path
	f, err := os.Open(tmpPath)
	if err == nil {
		readN, _ := f.Read(head)
		_ = f.Close()
		if !ValidateMPEGTS(head[:readN]) {
			return errors.New("invalid MPEG-TS sync header")
		}
	}

	dur, err := ffmpeg.ProbeDuration(ctx, tmpPath)
	if err != nil {
		return err
	}
	return w.store.UpdateSegmentQCamDuration(ctx, p.DongleID+"|"+p.RouteID, p.Segment, dur)
}
