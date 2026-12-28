package api

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/martinl/connect-backend/internal/ffmpeg"
	"github.com/martinl/connect-backend/internal/storage"
)

func (s *Server) handleDownloadDerived(filename string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		dongleID := chi.URLParam(r, "dongle_id")
		routeID := chi.URLParam(r, "route_id")
		seg := chi.URLParam(r, "segment")
		key, err := storage.DerivedSegmentKey(dongleID, routeID, seg, filename)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid asset path")
			return
		}
		s.streamFromS3(w, r, key, filename, filename == "sprite.jpg")
	}
}

func (s *Server) handleDownloadRawSegment(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	routeID := chi.URLParam(r, "route_id")
	seg := chi.URLParam(r, "segment")
	file := chi.URLParam(r, "file")
	key, _, err := storage.RawSegmentKey(dongleID, routeID, seg, file)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid segment file path")
		return
	}
	s.streamFromS3(w, r, key, file, strings.HasSuffix(file, ".ts"))
}

const maxStitchInputBytes int64 = 512 * 1024 * 1024 // 512 MiB cap per stitch job to protect /tmp sizeLimit

func (s *Server) handleDownloadStitchedVideo(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	routeID := chi.URLParam(r, "route_id")
	fileType := chi.URLParam(r, "file_type")

	var hevcName string
	switch fileType {
	case "fcamera", "dcamera", "ecamera":
		hevcName = fileType + ".hevc"
	default:
		writeError(w, http.StatusBadRequest, "invalid camera type")
		return
	}
	prefix, err := storage.RoutePrefix(dongleID, routeID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid route path")
		return
	}
	keys, err := s.objects.ListPrefix(r.Context(), prefix)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	var segKeys []string
	suffix := "/raw/" + hevcName
	for _, k := range keys {
		if strings.HasSuffix(k, suffix) {
			segKeys = append(segKeys, k)
		}
	}
	if len(segKeys) == 0 {
		writeError(w, http.StatusNotFound, "no segments found")
		return
	}

	inTmp, err := os.CreateTemp("", "stitch-*.hevc")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create temp file")
		return
	}
	inPath := inTmp.Name()
	defer func() { _ = os.Remove(inPath) }()

	remaining := maxStitchInputBytes
	for _, k := range segKeys {
		obj, err := s.objects.Get(r.Context(), k, "")
		if err != nil {
			_ = inTmp.Close()
			writeStoreError(w, err)
			return
		}
		copied, copyErr := io.Copy(inTmp, io.LimitReader(obj.Body, remaining+1))
		_ = obj.Body.Close()
		if copyErr != nil {
			_ = inTmp.Close()
			writeError(w, http.StatusBadGateway, "failed to read segment")
			return
		}
		if copied > remaining {
			_ = inTmp.Close()
			writeError(w, http.StatusRequestEntityTooLarge, "route video exceeds maximum stitch size")
			return
		}
		remaining -= copied
	}
	_ = inTmp.Close()

	outTmp, err := os.CreateTemp("", "stitch-*.mp4")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create temp output")
		return
	}
	outPath := outTmp.Name()
	_ = outTmp.Close()
	defer func() { _ = os.Remove(outPath) }()

	if err := ffmpeg.RemuxHEVCToMP4(r.Context(), inPath, outPath, 20); err != nil {
		if errors.Is(err, ffmpeg.ErrBusy) {
			writeError(w, http.StatusServiceUnavailable, "video remux queue busy; please retry")
			return
		}
		s.log.Error("ffmpeg remux failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to remux video")
		return
	}

	// #nosec G304 -- server-created temp file path
	f, err := os.Open(outPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to open output video")
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to stat output video")
		return
	}
	filename := fmt.Sprintf("%s_%s_%s.mp4", dongleID, routeID, fileType)
	w.Header().Set("Content-Type", "video/mp4")
	w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}

func (s *Server) handleDeleteRoute(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	routeID := chi.URLParam(r, "route_id")
	prefix, err := storage.RoutePrefix(dongleID, routeID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid route path")
		return
	}
	fullname := dongleID + "|" + routeID
	if err := s.store.DeleteRoute(r.Context(), fullname); err != nil {
		writeStoreError(w, err)
		return
	}
	deleted, err := s.objects.DeletePrefix(r.Context(), prefix)
	if err != nil {
		s.log.Error("failed deleting route objects", "prefix", prefix, "err", err)
		writeError(w, http.StatusBadGateway, "failed deleting storage objects")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted_objects": deleted})
}

func (s *Server) handleDeleteDeviceData(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	prefix, err := storage.DevicePrefix(dongleID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid dongle id")
		return
	}
	deleted, err := s.objects.DeletePrefix(r.Context(), prefix)
	if err != nil {
		s.log.Error("failed deleting device objects", "prefix", prefix, "err", err)
		writeError(w, http.StatusBadGateway, "failed deleting storage objects")
		return
	}
	if err := s.store.ResetDeviceData(r.Context(), dongleID); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted_objects": deleted})
}
