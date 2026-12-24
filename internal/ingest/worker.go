package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/martinl/connect-backend/internal/db"
	"github.com/martinl/connect-backend/internal/ffmpeg"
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
				if err := w.process(ctx, job); err != nil {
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
		// Verify bounded decompression succeeds; full capnp extraction lands with capnpc-go codegen.
		obj, err := w.objects.Get(ctx, p.Key, "")
		if err != nil {
			return err
		}
		defer obj.Body.Close()
		data, err := DecompressBounded(obj.Body, p.Filename, DefaultMaxDecompressedBytes)
		if err != nil {
			return err
		}
		w.log.Info("segment log fetched and validated", "key", p.Key, "decompressed_bytes", len(data))
		return nil
	case "bootlog":
		obj, err := w.objects.Get(ctx, p.Key, "")
		if err != nil {
			return err
		}
		defer obj.Body.Close()
		data, err := DecompressBounded(obj.Body, p.Filename, DefaultMaxDecompressedBytes)
		if err != nil {
			return err
		}
		w.log.Info("bootlog fetched and validated", "key", p.Key, "decompressed_bytes", len(data))
		return nil
	default:
		return fmt.Errorf("unknown ingest job kind: %s", job.Kind)
	}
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
