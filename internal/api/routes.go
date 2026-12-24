package api

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/martinl/connect-backend/internal/auth"
	"github.com/martinl/connect-backend/internal/db"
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
	writeJSON(w, http.StatusOK, s.formatRoute(*rt))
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
	writeJSON(w, http.StatusOK, s.formatRoute(*rt))
}

func (s *Server) handleGetRouteSegments(w http.ResponseWriter, r *http.Request) {
	fullname := routeParamFullname(r)
	segs, err := s.store.ListRouteSegments(r.Context(), fullname)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, segs)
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
	sig, err := s.mintMediaToken(r, dongleID)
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
		if minted, err := s.mintMediaToken(r, dongleID); err == nil {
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
	sig, err := s.mintMediaToken(r, dongleID)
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

func (s *Server) mintMediaToken(r *http.Request, dongleID string) (string, error) {
	identity := dongleID
	if pr := auth.FromContext(r.Context()); pr != nil {
		if pr.User != nil {
			identity = pr.User.ID.String()
		} else if pr.Device != nil {
			identity = pr.Device.DongleID
		}
	}
	return s.tokens.IssueScopedToken(identity, "media:"+dongleID, mediaTokenTTL)
}

func (s *Server) formatRoutes(_ *http.Request, routes []db.Route) []map[string]any {
	out := make([]map[string]any, 0, len(routes))
	for _, rt := range routes {
		out = append(out, s.formatRoute(rt))
	}
	return out
}

func (s *Server) formatRoute(rt db.Route) map[string]any {
	// URLs are built dynamically from API_ENDPOINT — never stored in the DB.
	baseURL := fmt.Sprintf("%s/connectdata/%s/%s", s.cfg.APIEndpoint, rt.DongleID, rt.RouteID)
	return map[string]any{
		"fullname":        rt.Fullname,
		"dongle_id":       rt.DongleID,
		"route_id":        rt.RouteID,
		"url":             baseURL,
		"is_public":       rt.IsPublic,
		"is_preserved":    rt.IsPreserved,
		"start_time":      rt.StartTime,
		"end_time":        rt.EndTime,
		"start_lat":       rt.StartLat,
		"start_lng":       rt.StartLng,
		"end_lat":         rt.EndLat,
		"end_lng":         rt.EndLng,
		"length":          rt.DistanceMeters / 1609.344,
		"distance_meters": rt.DistanceMeters,
		"max_segment":     rt.MaxSegment,
		"platform":        rt.CarFingerprint,
		"git_branch":      rt.GitBranch,
		"git_commit":      rt.GitCommit,
		"version":         rt.Version,
	}
}

func fileBase(key string) string {
	if idx := strings.LastIndexByte(key, '/'); idx >= 0 {
		return key[idx+1:]
	}
	return key
}
