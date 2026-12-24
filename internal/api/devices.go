package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/martinl/connect-backend/internal/auth"
	"github.com/martinl/connect-backend/internal/db"
)

func (s *Server) handleGetMe(w http.ResponseWriter, r *http.Request) {
	u := auth.FromContext(r.Context()).User
	writeJSON(w, http.StatusOK, map[string]any{
		"email":     u.Email,
		"id":        u.ID.String(),
		"user_id":   u.ID.String(),
		"points":    0,
		"regdate":   u.CreatedAt.Unix(),
		"superuser": u.IsSuperuser,
		"username":  u.Name,
	})
}

func (s *Server) handleGetMyDevices(w http.ResponseWriter, r *http.Request) {
	u := auth.FromContext(r.Context()).User
	var (
		devs []db.Device
		err  error
	)
	if u.IsSuperuser {
		devs, err = s.store.ListAllDevices(r.Context())
	} else {
		devs, err = s.store.ListUserDevices(r.Context(), u.ID)
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	out := make([]map[string]any, 0, len(devs))
	for _, d := range devs {
		isOwner := d.OwnerID != nil && *d.OwnerID == u.ID
		out = append(out, s.formatDevice(d, isOwner))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetMeJWT(w http.ResponseWriter, r *http.Request) {
	u := auth.FromContext(r.Context()).User
	tok, err := s.tokens.IssueUserSession(u.ID.String(), 24*time.Hour)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"jwt": tok})
}

func (s *Server) handleGetICEServers(w http.ResponseWriter, r *http.Request) {
	u := auth.FromContext(r.Context()).User
	servers := []map[string]any{
		{"urls": s.cfg.StunURL},
	}
	if s.cfg.TurnURL != "" && s.cfg.TurnSecret != "" {
		username, credential := auth.GenerateTURNCredentials(s.cfg.TurnSecret, u.ID.String(), 24*time.Hour)
		servers = append(servers, map[string]any{
			"urls":       s.cfg.TurnURL,
			"username":   username,
			"credential": credential,
		})
	}
	writeJSON(w, http.StatusOK, servers)
}

func (s *Server) handleGetDevice(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	d, err := s.store.GetDevice(r.Context(), dongleID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	pr := auth.FromContext(r.Context())
	isOwner := pr.User != nil && d.OwnerID != nil && *d.OwnerID == pr.User.ID
	writeJSON(w, http.StatusOK, s.formatDevice(*d, isOwner))
}

func (s *Server) handlePatchDevice(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	var req struct {
		Alias string `json:"alias"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	d, err := s.store.UpdateDeviceAlias(r.Context(), dongleID, strings.TrimSpace(req.Alias))
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.formatDevice(*d, true))
}

func (s *Server) handleGetDeviceStats(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	st, err := s.store.GetDeviceStats(r.Context(), dongleID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"all": map[string]any{
			"distance": st.AllMeters / 1000.0,
			"minutes":  st.AllMinutes,
			"routes":   st.AllRoutes,
		},
		"week": map[string]any{
			"distance": st.WeekMeters / 1000.0,
			"minutes":  st.WeekMinutes,
			"routes":   st.WeekRoutes,
		},
		"storage_bytes": st.StorageBytes,
	})
}

func (s *Server) handleGetDeviceLocation(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	d, err := s.store.GetDevice(r.Context(), dongleID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if len(d.LastLocation) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"dongle_id": dongleID})
		return
	}
	var loc map[string]any
	if err := json.Unmarshal(d.LastLocation, &loc); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"dongle_id": dongleID})
		return
	}
	loc["dongle_id"] = dongleID
	writeJSON(w, http.StatusOK, loc)
}

func (s *Server) handleUnpairDevice(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	if err := s.store.UnpairDevice(r.Context(), dongleID); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (s *Server) handleSetFirehose(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	var req struct {
		Firehose bool `json:"firehose"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	d, err := s.store.UpdateDeviceFirehose(r.Context(), dongleID, req.Firehose)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"dongle_id": d.DongleID, "firehose": d.Firehose})
}

func (s *Server) handleListDeviceUsers(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	shares, err := s.store.ListDeviceShares(r.Context(), dongleID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	users := make([]map[string]string, 0, len(shares))
	for _, sh := range shares {
		users = append(users, map[string]string{"email": sh.Email, "permission": sh.Role})
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleAddDeviceUser(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	var req struct {
		Email string `json:"email"`
		Role  string `json:"permission"`
	}
	if !decodeJSON(w, r, &req) || strings.TrimSpace(req.Email) == "" {
		writeError(w, http.StatusBadRequest, "email required")
		return
	}
	target, err := s.store.GetUserByEmail(r.Context(), req.Email)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if err := s.store.AddDeviceShare(r.Context(), dongleID, target.ID, req.Role); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (s *Server) handleDelDeviceUser(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	var req struct {
		Email string `json:"email"`
	}
	if !decodeJSON(w, r, &req) || strings.TrimSpace(req.Email) == "" {
		writeError(w, http.StatusBadRequest, "email required")
		return
	}
	target, err := s.store.GetUserByEmail(r.Context(), req.Email)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if err := s.store.RemoveDeviceShare(r.Context(), dongleID, target.ID); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (s *Server) handleListDeviceBootlogs(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	logs, err := s.store.ListDeviceLogs(r.Context(), dongleID, "boot", 100)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) handleDeviceCloudlogs(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	writeJSON(w, http.StatusOK, s.athena.DeviceCloudlogs(dongleID))
}

func (s *Server) handleListDeviceRoutes(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	routes, err := s.store.ListDeviceRoutes(r.Context(), dongleID, false, limit)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.formatRoutes(r, routes))
}

func (s *Server) handleListPreservedRoutes(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	routes, err := s.store.ListDeviceRoutes(r.Context(), dongleID, true, 100)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.formatRoutes(r, routes))
}

func (s *Server) handleSetDestination(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	var payload map[string]any
	if !decodeJSON(w, r, &payload) {
		return
	}
	rpc, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  "setNavDestination",
		"params":  payload,
		"id":      time.Now().UnixNano(),
	})
	if _, err := s.store.EnqueueDeviceMessage(r.Context(), dongleID, rpc); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true})
}

func (s *Server) handleGetNextDestination(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	msg, err := s.store.PopNextDeviceMessage(r.Context(), dongleID)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{})
		return
	}
	writeJSON(w, http.StatusOK, msg.Payload)
}

func (s *Server) handleGetLocations(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	d, err := s.store.GetDevice(r.Context(), dongleID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if len(d.SavedLocations) == 0 {
		writeJSON(w, http.StatusOK, []any{})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(d.SavedLocations)
}

func (s *Server) handlePutLocations(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	var body json.RawMessage
	if !decodeJSON(w, r, &body) {
		return
	}
	if err := s.store.UpdateSavedLocations(r.Context(), dongleID, body); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (s *Server) handleDeleteLocation(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	if err := s.store.UpdateSavedLocations(r.Context(), dongleID, json.RawMessage(`[]`)); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (s *Server) handleClearDestination(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	rpc, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"method":  "clearNavDestination",
		"params":  map[string]any{},
		"id":      time.Now().UnixNano(),
	})
	if _, err := s.store.EnqueueDeviceMessage(r.Context(), dongleID, rpc); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (s *Server) handleSetFavorite(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	var body json.RawMessage
	if !decodeJSON(w, r, &body) {
		return
	}
	if err := s.store.UpdateSavedLocations(r.Context(), dongleID, body); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (s *Server) formatDevice(d db.Device, isOwner bool) map[string]any {
	var lastPing int64
	if d.LastPingAt != nil {
		lastPing = d.LastPingAt.Unix()
	}
	return map[string]any{
		"dongle_id":         d.DongleID,
		"alias":             d.Alias,
		"serial":            d.Serial,
		"athena_host":       s.cfg.WSEndpoint,
		"last_athena_ping":  lastPing,
		"ignore_uploads":    !d.UploadsAllowed,
		"is_paired":         d.OwnerID != nil,
		"is_owner":          isOwner,
		"public_key":        d.PublicKey,
		"prime":             true,
		"prime_type":        1,
		"trial_claimed":     false,
		"device_type":       d.DeviceType,
		"openpilot_version": d.OpenpilotVer,
		"online":            d.IsOnline || s.athena.IsOnline(d.DongleID),
		"storage_bytes":     d.StorageBytes,
		"firehose":          d.Firehose,
		"eligible_features": map[string]bool{
			"nav":        true,
			"prime":      true,
			"prime_data": false,
		},
	}
}
