package api

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/martinl/connect-backend/internal/auth"
	"github.com/martinl/connect-backend/internal/db"
	"github.com/martinl/connect-backend/internal/ingest"
)

const mediaTokenTTL = 24 * time.Hour

func routeParamFullname(r *http.Request) string {
	raw := chi.URLParam(r, "fullname")
	raw = strings.ReplaceAll(raw, "%7C", "|")
	return strings.ReplaceAll(raw, "%7c", "|")
}

func (s *Server) handleGetRoute(w http.ResponseWriter, r *http.Request) {
	fullname := routeParamFullname(r)
	rt, err := s.store.GetRoute(r.Context(), fullname)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	segs, _ := s.store.ListRouteSegments(r.Context(), fullname)
	sig, _ := s.mintMediaToken(r, rt.DongleID, rt.Fullname)
	exp := time.Now().UTC().Add(mediaTokenTTL).Unix()
	writeJSON(w, http.StatusOK, s.formatRoute(*rt, segs, sig, exp))
}

func (s *Server) handlePatchRoute(w http.ResponseWriter, r *http.Request) {
	fullname := routeParamFullname(r)
	var patch db.RoutePatch
	if !decodeJSON(w, r, &patch) {
		return
	}
	rt, err := s.store.PatchRoute(r.Context(), fullname, patch)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	segs, _ := s.store.ListRouteSegments(r.Context(), fullname)
	sig, _ := s.mintMediaToken(r, rt.DongleID, rt.Fullname)
	exp := time.Now().UTC().Add(mediaTokenTTL).Unix()
	writeJSON(w, http.StatusOK, s.formatRoute(*rt, segs, sig, exp))
}

func (s *Server) handlePreserveRoute(preserved bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		fullname := routeParamFullname(r)
		rt, err := s.store.PatchRoute(r.Context(), fullname, db.RoutePatch{IsPreserved: &preserved})
		if err != nil {
			writeStoreError(w, err)
			return
		}
		segs, _ := s.store.ListRouteSegments(r.Context(), fullname)
		sig, _ := s.mintMediaToken(r, rt.DongleID, rt.Fullname)
		exp := time.Now().UTC().Add(mediaTokenTTL).Unix()
		resp := s.formatRoute(*rt, segs, sig, exp)
		// Satisfy both comma-openapi.json (SuccessInteger) and openpilot-frontend (Route).
		resp["success"] = 1
		writeJSON(w, http.StatusOK, resp)
	}
}

func (s *Server) handleGetRouteSegments(w http.ResponseWriter, r *http.Request) {
	fullname := routeParamFullname(r)
	rt, err := s.store.GetRoute(r.Context(), fullname)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	segs, err := s.store.ListRouteSegments(r.Context(), fullname)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	baseURL := fmt.Sprintf("%s/connectdata/%s/%s", s.cfg.APIEndpoint, rt.DongleID, rt.RouteID)
	routeStartMS := rt.CreatedAt.UnixMilli()
	if rt.StartTime != nil {
		routeStartMS = rt.StartTime.UnixMilli()
	}
	out := make([]map[string]any, 0, len(segs))
	for _, seg := range segs {
		segStartMS := routeStartMS + int64(seg.SegmentNum)*60_000
		if seg.StartTime != nil {
			segStartMS = seg.StartTime.UnixMilli()
		}
		segEndMS := segStartMS + 60_000
		if seg.EndTime != nil {
			segEndMS = seg.EndTime.UnixMilli()
		}
		procStatus := func(key *string, processed bool) int {
			if key == nil {
				return -1
			}
			if processed {
				return 40
			}
			return 10
		}
		m := map[string]any{
			"canonical_name":        fmt.Sprintf("%s--%d", rt.Fullname, seg.SegmentNum),
			"number":                seg.SegmentNum,
			"canonical_route_name":  rt.Fullname,
			"dongle_id":             rt.DongleID,
			"create_time":           rt.CreatedAt.Unix(),
			"start_time_utc_millis": segStartMS,
			"end_time_utc_millis":   segEndMS,
			"url":                   fmt.Sprintf("%s/%d", baseURL, seg.SegmentNum),
			"length":                seg.DistanceMeters / 1609.344,
			"can":                   false,
			"hpgps":                 seg.HasGPS,
			"radar":                 false,
			"devicetype":            7,
			"proc_log":              procStatus(seg.RLogKey, false),
			"proc_qlog":             procStatus(seg.QLogKey, seg.HasCoords || seg.HasEvents),
			"proc_camera":           procStatus(seg.FCamKey, false),
			"proc_dcamera":          procStatus(seg.DCamKey, false),
			"passive":               false,
			"version":               rt.Version,
			"git_commit":            rt.GitCommit,
			"git_branch":            rt.GitBranch,
			"git_remote":            rt.GitRemote,
			"git_dirty":             false,
			"has_coords":            seg.HasCoords,
			"has_events":            seg.HasEvents,
			"has_sprite":            seg.HasSprite,
			"has_gps":               seg.HasGPS,
		}
		if seg.QCamDurationSec != nil {
			m["qcam_duration_sec"] = *seg.QCamDurationSec
		}
		out = append(out, m)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleListDeviceRoutesSegments(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	startMS, hasStart := parseOptionalInt64(r.URL.Query().Get("start"))
	endMS, hasEnd := parseOptionalInt64(r.URL.Query().Get("end"))

	routes, err := s.store.ListDeviceRoutes(r.Context(), dongleID, false, limit, 0)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	exp := time.Now().UTC().Add(mediaTokenTTL).Unix()

	out := make([]map[string]any, 0, len(routes))
	for _, rt := range routes {
		refMS := rt.CreatedAt.UnixMilli()
		if rt.StartTime != nil {
			refMS = rt.StartTime.UnixMilli()
		}
		if hasStart && refMS < startMS {
			continue
		}
		if hasEnd && refMS > endMS {
			continue
		}
		segs, _ := s.store.ListRouteSegments(r.Context(), rt.Fullname)
		sig, _ := s.mintMediaToken(r, rt.DongleID, rt.Fullname)
		formatted := s.formatRoute(rt, segs, sig, exp)

		segNums := make([]int, 0, len(segs))
		segStarts := make([]int64, 0, len(segs))
		segEnds := make([]int64, 0, len(segs))
		for _, seg := range segs {
			segNums = append(segNums, seg.SegmentNum)
			sStart := refMS + int64(seg.SegmentNum)*60_000
			if seg.StartTime != nil {
				sStart = seg.StartTime.UnixMilli()
			}
			sEnd := sStart + 60_000
			if seg.EndTime != nil {
				sEnd = seg.EndTime.UnixMilli()
			}
			segStarts = append(segStarts, sStart)
			segEnds = append(segEnds, sEnd)
		}
		formatted["segment_numbers"] = segNums
		formatted["segment_start_times"] = segStarts
		formatted["segment_end_times"] = segEnds
		out = append(out, formatted)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetRouteFiles(w http.ResponseWriter, r *http.Request) {
	fullname := routeParamFullname(r)
	dongleID, routeID, ok := strings.Cut(fullname, "|")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid route fullname")
		return
	}
	segs, err := s.store.ListRouteSegments(r.Context(), fullname)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	sig, err := s.mintMediaToken(r, dongleID, fullname)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to sign media urls")
		return
	}
	buildURL := func(segNum int, file string) string {
		return fmt.Sprintf("%s/connectdata/%s/%s/%d/%s?sig=%s", s.cfg.APIEndpoint, dongleID, routeID, segNum, file, sig)
	}
	resp := map[string][]string{
		"cameras":  {},
		"dcameras": {},
		"ecameras": {},
		"logs":     {},
		"qcameras": {},
		"qlogs":    {},
	}
	for _, seg := range segs {
		if seg.FCamKey != nil {
			resp["cameras"] = append(resp["cameras"], buildURL(seg.SegmentNum, "fcamera.hevc"))
		}
		if seg.DCamKey != nil {
			resp["dcameras"] = append(resp["dcameras"], buildURL(seg.SegmentNum, "dcamera.hevc"))
		}
		if seg.ECamKey != nil {
			resp["ecameras"] = append(resp["ecameras"], buildURL(seg.SegmentNum, "ecamera.hevc"))
		}
		if seg.QCamKey != nil {
			resp["qcameras"] = append(resp["qcameras"], buildURL(seg.SegmentNum, "qcamera.ts"))
		}
		if seg.QLogKey != nil {
			name := fileBase(*seg.QLogKey)
			resp["qlogs"] = append(resp["qlogs"], buildURL(seg.SegmentNum, name))
		}
		if seg.RLogKey != nil {
			name := fileBase(*seg.RLogKey)
			resp["logs"] = append(resp["logs"], buildURL(seg.SegmentNum, name))
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGetQCamPlaylist(w http.ResponseWriter, r *http.Request) {
	fullname := routeParamFullname(r)
	dongleID, routeID, ok := strings.Cut(fullname, "|")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid route fullname")
		return
	}
	segs, err := s.store.ListRouteSegments(r.Context(), fullname)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	sig := r.URL.Query().Get("sig")
	if sig == "" {
		if minted, err := s.mintMediaToken(r, dongleID, fullname); err == nil {
			sig = minted
		}
	}
	exp := int64(mediaTokenTTL.Seconds())
	var b strings.Builder
	b.WriteString("#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:61\n#EXT-X-MEDIA-SEQUENCE:0\n#EXT-X-PLAYLIST-TYPE:VOD\n")
	prev := 0
	for _, seg := range segs {
		if seg.QCamKey == nil {
			continue
		}
		if prev < seg.SegmentNum {
			b.WriteString("#EXT-X-DISCONTINUITY\n")
			prev = seg.SegmentNum
		}
		dur := float32(60.0)
		if seg.QCamDurationSec != nil && *seg.QCamDurationSec > 0 {
			dur = *seg.QCamDurationSec
		}
		u := fmt.Sprintf("%s/connectdata/%s/%s/%d/qcamera.ts?exp=%d&sig=%s", s.cfg.APIEndpoint, dongleID, routeID, seg.SegmentNum, exp, sig)
		fmt.Fprintf(&b, "#EXTINF:%.3f,%d\n%s\n", dur, seg.SegmentNum, u)
		prev++
	}
	b.WriteString("#EXT-X-ENDLIST\n")
	w.Header().Set("Content-Type", "application/vnd.apple.mpegurl")
	w.Header().Set("Cache-Control", "private, no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(b.String()))
}

func (s *Server) handleGetShareSignature(w http.ResponseWriter, r *http.Request) {
	fullname := routeParamFullname(r)
	dongleID, _, ok := strings.Cut(fullname, "|")
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid route fullname")
		return
	}
	sig, err := s.mintMediaToken(r, dongleID, fullname)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to sign share signature")
		return
	}
	exp := time.Now().UTC().Add(mediaTokenTTL).Unix()
	writeJSON(w, http.StatusOK, map[string]string{
		"exp": fmt.Sprintf("%d", exp),
		"sig": sig,
	})
}

func (s *Server) mintMediaToken(r *http.Request, dongleID, fullname string) (string, error) {
	identity := dongleID
	if pr := auth.FromContext(r.Context()); pr != nil {
		if pr.User != nil {
			identity = pr.User.ID.String()
		} else if pr.Device != nil {
			identity = pr.Device.DongleID
		}
	}
	return s.tokens.IssueScopedToken(identity, "media:"+fullname, mediaTokenTTL)
}

func (s *Server) formatRoutes(r *http.Request, routes []db.Route) []map[string]any {
	out := make([]map[string]any, 0, len(routes))
	exp := time.Now().UTC().Add(mediaTokenTTL).Unix()
	for _, rt := range routes {
		sig, _ := s.mintMediaToken(r, rt.DongleID, rt.Fullname)
		segs, _ := s.store.ListRouteSegments(r.Context(), rt.Fullname)
		out = append(out, s.formatRoute(rt, segs, sig, exp))
	}
	return out
}

func (s *Server) formatRoute(rt db.Route, segs []db.Segment, shareSig string, shareExp int64) map[string]any {
	// URLs are built dynamically from API_ENDPOINT — never stored in the DB.
	baseURL := fmt.Sprintf("%s/connectdata/%s/%s", s.cfg.APIEndpoint, rt.DongleID, rt.RouteID)

	startTime := rt.CreatedAt
	if rt.StartTime != nil {
		startTime = *rt.StartTime
	}
	endTime := startTime
	if rt.EndTime != nil {
		endTime = *rt.EndTime
	}

	maxQLog, maxQCam, maxLog, maxCam, maxDCam, maxECam := -1, -1, -1, -1, -1, -1
	procQLog, procQCam, procLog, procCam := -1, -1, -1, -1
	hpgps := false
	for _, seg := range segs {
		if seg.QLogKey != nil && seg.SegmentNum > maxQLog {
			maxQLog = seg.SegmentNum
		}
		if seg.QLogKey != nil && (seg.HasCoords || seg.HasEvents) && seg.SegmentNum > procQLog {
			procQLog = seg.SegmentNum
		}
		if seg.QCamKey != nil && seg.SegmentNum > maxQCam {
			maxQCam = seg.SegmentNum
		}
		if seg.QCamKey != nil && seg.QCamDurationSec != nil && seg.SegmentNum > procQCam {
			procQCam = seg.SegmentNum
		}
		if seg.RLogKey != nil && seg.SegmentNum > maxLog {
			maxLog = seg.SegmentNum
		}
		if seg.FCamKey != nil && seg.SegmentNum > maxCam {
			maxCam = seg.SegmentNum
		}
		if seg.DCamKey != nil && seg.SegmentNum > maxDCam {
			maxDCam = seg.SegmentNum
		}
		if seg.ECamKey != nil && seg.SegmentNum > maxECam {
			maxECam = seg.SegmentNum
		}
		if seg.HasGPS {
			hpgps = true
		}
	}

	m := map[string]any{
		"fullname":              rt.Fullname,
		"dongle_id":             rt.DongleID,
		"route_id":              rt.RouteID,
		"user_id":               rt.DongleID,
		"create_time":           rt.CreatedAt.Unix(),
		"url":                   baseURL,
		"share_sig":             shareSig,
		"share_exp":             strconv.FormatInt(shareExp, 10),
		"share_expiry":          shareExp,
		"is_public":             rt.IsPublic,
		"is_preserved":          rt.IsPreserved,
		"start_time":            startTime.Unix(),
		"end_time":              endTime.Unix(),
		"start_time_utc_millis": startTime.UnixMilli(),
		"end_time_utc_millis":   endTime.UnixMilli(),
		"length":                rt.DistanceMeters / 1609.344,
		"distance_meters":       rt.DistanceMeters,
		"devicetype":            7,
		"can":                   false,
		"hpgps":                 hpgps,
		"radar":                 false,
		"passive":               false,
		"max_segment":           rt.MaxSegment,
		"maxqlog":               maxQLog,
		"maxqcamera":            maxQCam,
		"maxlog":                maxLog,
		"maxcamera":             maxCam,
		"maxdcamera":            maxDCam,
		"maxecamera":            maxECam,
		"procqlog":              procQLog,
		"procqcamera":           procQCam,
		"proclog":               procLog,
		"proccamera":            procCam,
		"platform":              rt.CarFingerprint,
		"git_branch":            rt.GitBranch,
		"git_commit":            rt.GitCommit,
		"git_remote":            rt.GitRemote,
		"git_dirty":             false,
		"version":               rt.Version,
	}
	startLat, startLng, endLat, endLng := 0.0, 0.0, 0.0, 0.0
	if rt.StartLat != nil {
		startLat = *rt.StartLat
	}
	if rt.StartLng != nil {
		startLng = *rt.StartLng
	}
	if rt.EndLat != nil {
		endLat = *rt.EndLat
	}
	if rt.EndLng != nil {
		endLng = *rt.EndLng
	}
	m["start_lat"] = startLat
	m["start_lng"] = startLng
	m["end_lat"] = endLat
	m["end_lng"] = endLng
	return m
}

func parseOptionalInt64(raw string) (int64, bool) {
	if raw == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func (s *Server) handleInspectRouteQLog(w http.ResponseWriter, r *http.Request) {
	fullname := routeParamFullname(r)
	q := r.URL.Query()

	segNum := 0
	if raw := strings.TrimSpace(q.Get("segment")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "invalid segment parameter")
			return
		}
		segNum = v
	}
	limit := ingest.DefaultInspectLimit
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid limit parameter")
			return
		}
		limit = v
	}
	offset := 0
	if raw := strings.TrimSpace(q.Get("offset")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 0 {
			writeError(w, http.StatusBadRequest, "invalid offset parameter")
			return
		}
		offset = v
	}
	eventFilter := strings.TrimSpace(q.Get("event"))

	if _, err := s.store.GetRoute(r.Context(), fullname); err != nil {
		writeStoreError(w, err)
		return
	}
	segs, err := s.store.ListRouteSegments(r.Context(), fullname)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	var qlogKey string
	for _, seg := range segs {
		if seg.SegmentNum == segNum && seg.QLogKey != nil {
			qlogKey = *seg.QLogKey
			break
		}
	}
	if qlogKey == "" {
		writeError(w, http.StatusNotFound, "qlog not found for segment")
		return
	}

	obj, err := s.objects.Get(r.Context(), qlogKey, "")
	if err != nil {
		writeStoreError(w, err)
		return
	}
	defer obj.Body.Close()

	data, truncated, err := ingest.DecompressBoundedPartial(obj.Body, fileBase(qlogKey), ingest.DefaultMaxDecompressedBytes)
	if err != nil {
		if errors.Is(err, ingest.ErrDecompressedTooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "decompressed qlog exceeds size limit")
			return
		}
		if errors.Is(err, ingest.ErrUnsupportedFormat) {
			writeError(w, http.StatusUnprocessableEntity, "unsupported qlog compression format")
			return
		}
		writeError(w, http.StatusUnprocessableEntity, "failed to decompress qlog")
		return
	}

	res, err := ingest.InspectQLog(data, eventFilter, limit, offset)
	if err != nil {
		if errors.Is(err, ingest.ErrEmptyLog) {
			writeError(w, http.StatusUnprocessableEntity, "qlog contained no readable messages")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to inspect qlog")
		return
	}

	resp := map[string]any{
		"fullname":         fullname,
		"segment":          segNum,
		"truncated_stream": truncated,
		"total_messages":   res.TotalMessages,
		"event_types":      res.EventTypes,
		"event_counts":     res.EventCounts,
		"matched_count":    res.MatchedCount,
		"limit":            res.Limit,
		"offset":           res.Offset,
		"events":           res.Events,
	}
	if res.SelectedEvent != "" {
		resp["selected_event"] = res.SelectedEvent
	}
	writeJSON(w, http.StatusOK, resp)
}

func fileBase(key string) string {
	if idx := strings.LastIndexByte(key, '/'); idx >= 0 {
		return key[idx+1:]
	}
	return key
}
