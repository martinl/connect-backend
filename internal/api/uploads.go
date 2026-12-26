package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/martinl/connect-backend/internal/db"
	"github.com/martinl/connect-backend/internal/ingest"
	"github.com/martinl/connect-backend/internal/metrics"
	"github.com/martinl/connect-backend/internal/storage"
)

var (
	uploadDriveRe = regexp.MustCompile(`^((?:[0-9a-f]{8}--[0-9a-f]{10}|[0-9]{4}-[0-9]{2}-[0-9]{2}--[0-9]{2}-[0-9]{2}-[0-9]{2}))--([0-9]+)(?:--|/)(rlog\.(?:bz2|zst)|qlog\.(?:bz2|zst)|qcamera\.ts|fcamera\.hevc|dcamera\.hevc|ecamera\.hevc)$`)
	uploadBootRe  = regexp.MustCompile(`^boot/([A-Za-z0-9_.-]{1,128})$`)
	uploadCrashRe = regexp.MustCompile(`^crash/([A-Za-z0-9_.-]{1,128})_([0-9a-f]{8})_([A-Za-z0-9_.-]{1,128})$`)
)

func transformUploadPath(raw string) (string, bool) {
	if m := uploadDriveRe.FindStringSubmatch(raw); m != nil {
		return fmt.Sprintf("%s/%s/%s", m[1], m[2], m[3]), true
	}
	if m := uploadBootRe.FindStringSubmatch(raw); m != nil && storage.IsSafeToken(m[1]) {
		return "boot/" + m[1], true
	}
	if m := uploadCrashRe.FindStringSubmatch(raw); m != nil && storage.IsSafeToken(m[1]) && storage.IsSafeToken(m[3]) {
		return fmt.Sprintf("crash/%s/%s/%s", m[1], m[2], m[3]), true
	}
	return "", false
}

func (s *Server) handleGetUploadURL(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	rawPath := r.URL.Query().Get("path")
	transformed, ok := transformUploadPath(rawPath)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid upload path")
		return
	}
	dev, err := s.store.GetDevice(r.Context(), dongleID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if !dev.UploadsAllowed {
		writeError(w, http.StatusForbidden, "uploads disabled for device")
		return
	}
	tok, err := s.tokens.IssueScopedToken(dongleID, "upload:"+dongleID, 24*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue upload token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"url": fmt.Sprintf("%s/connectincoming/%s/%s", s.cfg.APIEndpoint, dongleID, transformed),
		"headers": map[string]string{
			"Content-Type":  "application/octet-stream",
			"Authorization": "JWT " + tok,
		},
	})
}

func (s *Server) handlePostUploadURLs(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	var req struct {
		Paths []string `json:"paths"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	dev, err := s.store.GetDevice(r.Context(), dongleID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if !dev.UploadsAllowed {
		writeError(w, http.StatusForbidden, "uploads disabled for device")
		return
	}
	tok, err := s.tokens.IssueScopedToken(dongleID, "upload:"+dongleID, 24*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue upload token")
		return
	}
	out := make([]map[string]any, 0, len(req.Paths))
	for _, p := range req.Paths {
		transformed, ok := transformUploadPath(p)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid upload path")
			return
		}
		out = append(out, map[string]any{
			"url": fmt.Sprintf("%s/connectincoming/%s/%s?sig=%s", s.cfg.APIEndpoint, dongleID, transformed, tok),
			"headers": map[string]string{
				"Content-Type": "application/octet-stream",
			},
		})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleUploadDrivingLog(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	routeID := chi.URLParam(r, "route_id")
	segStr := chi.URLParam(r, "segment")
	file := chi.URLParam(r, "file")

	key, segNum, err := storage.RawSegmentKey(dongleID, routeID, segStr, file)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid driving log upload path")
		return
	}
	col, err := storage.SegmentColumnForFile(file)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid upload file")
		return
	}

	written, err := s.streamUploadToS3(w, r, key, storage.ContentTypeForFile(file))
	if err != nil {
		return
	}

	rt, err := s.store.EnsureRoute(r.Context(), dongleID, routeID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if _, err := s.store.UpsertSegmentFile(r.Context(), rt.Fullname, segNum, col, key); err != nil {
		writeStoreError(w, err)
		return
	}
	_ = s.store.AddDeviceStorage(r.Context(), dongleID, written)

	// Enqueue durable ingest job in Postgres so restarts never drop work.
	var jobKind string
	switch {
	case strings.HasPrefix(file, "qlog.") || strings.HasPrefix(file, "rlog."):
		jobKind = "segment_log"
	case file == "qcamera.ts":
		jobKind = "qcam_probe"
	}
	if jobKind != "" {
		payload, _ := json.Marshal(ingest.SegmentJobPayload{
			DongleID: dongleID,
			RouteID:  routeID,
			Segment:  segNum,
			Key:      key,
			Filename: file,
		})
		_, _ = s.store.EnqueueIngestJob(r.Context(), jobKind, payload)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"key": key, "bytes": written})
}

func (s *Server) handleUploadBootlog(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	file := chi.URLParam(r, "file")
	key, err := storage.BootlogKey(dongleID, file)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid bootlog upload path")
		return
	}
	written, err := s.streamUploadToS3(w, r, key, "application/octet-stream")
	if err != nil {
		return
	}
	_, _ = s.store.CreateDeviceLog(r.Context(), &db.DeviceLog{
		DongleID: dongleID,
		Kind:     "boot",
		RawKey:   key,
	})
	_ = s.store.AddDeviceStorage(r.Context(), dongleID, written)
	payload, _ := json.Marshal(ingest.SegmentJobPayload{
		DongleID: dongleID,
		Key:      key,
		Filename: file,
	})
	_, _ = s.store.EnqueueIngestJob(r.Context(), "bootlog", payload)
	writeJSON(w, http.StatusCreated, map[string]any{"key": key, "bytes": written})
}

func (s *Server) handleUploadCrashlog(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	logID := chi.URLParam(r, "log_id")
	commit := chi.URLParam(r, "commit")
	name := chi.URLParam(r, "name")
	key, err := storage.CrashlogKey(dongleID, logID, commit, name)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid crash upload path")
		return
	}
	written, err := s.streamUploadToS3(w, r, key, "application/octet-stream")
	if err != nil {
		return
	}
	_, _ = s.store.CreateDeviceLog(r.Context(), &db.DeviceLog{
		DongleID: dongleID,
		Kind:     "crash",
		RawKey:   key,
	})
	_ = s.store.AddDeviceStorage(r.Context(), dongleID, written)
	writeJSON(w, http.StatusCreated, map[string]any{"key": key, "bytes": written})
}

// streamUploadToS3 streams directly into S3 without buffering the entire file in RAM.
func (s *Server) streamUploadToS3(w http.ResponseWriter, r *http.Request, key, contentType string) (int64, error) {
	if r.ContentLength > s.cfg.MaxUploadBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "upload exceeds maximum size")
		return 0, errors.New("payload too large")
	}
	cr := &countingReader{r: http.MaxBytesReader(w, r.Body, s.cfg.MaxUploadBytes)}
	uploadDone := metrics.UploadStarted()
	defer func() { uploadDone(cr.n) }()
	size := int64(-1)
	if r.ContentLength > 0 {
		size = r.ContentLength
	}
	if err := s.objects.Put(r.Context(), key, cr, size, contentType); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeError(w, http.StatusRequestEntityTooLarge, "upload exceeds maximum size")
			return cr.n, err
		}
		s.log.Error("s3 upload failed", "key", key, "err", err)
		writeError(w, http.StatusBadGateway, "storage upload failed")
		return cr.n, err
	}
	return cr.n, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (s *Server) handleDownloadBootlog(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	file := chi.URLParam(r, "file")
	key, err := storage.BootlogKey(dongleID, file)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid bootlog path")
		return
	}
	s.streamFromS3(w, r, key, file, false)
}

func (s *Server) handleDownloadDerivedBootlog(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	file := chi.URLParam(r, "file")
	key, err := storage.BootlogDerivedDownloadKey(dongleID, file)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid derived bootlog path")
		return
	}
	s.streamFromS3(w, r, key, file, false)
}

func (s *Server) streamFromS3(w http.ResponseWriter, r *http.Request, key, filename string, inline bool) {
	out, err := s.objects.Get(r.Context(), key, r.Header.Get("Range"))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	defer out.Body.Close()

	ct := storage.ContentTypeForFile(filename)
	if ct == "application/octet-stream" && out.ContentType != "" {
		ct = out.ContentType
	}
	disp := "attachment"
	if inline {
		disp = "inline"
	}
	h := w.Header()
	h.Set("Content-Type", ct)
	h.Set("Content-Disposition", fmt.Sprintf(`%s; filename="%s"`, disp, filename))
	h.Set("Cache-Control", "private, max-age=31536000")
	h.Set("Accept-Ranges", "bytes")
	if out.ETag != "" {
		h.Set("ETag", out.ETag)
	}
	if out.ContentLength >= 0 {
		h.Set("Content-Length", strconv.FormatInt(out.ContentLength, 10))
	}
	status := http.StatusOK
	if out.Partial && out.ContentRange != "" {
		h.Set("Content-Range", out.ContentRange)
		status = http.StatusPartialContent
	}
	w.WriteHeader(status)
	_, _ = io.Copy(w, out.Body)
}
