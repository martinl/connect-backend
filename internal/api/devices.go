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

func (s *Server) handleGetMeTurn(w http.ResponseWriter, r *http.Request) {
	u := auth.FromContext(r.Context()).User
	servers := []map[string]any{
		{"urls": []string{s.cfg.StunURL}},
	}
	if s.cfg.TurnURL != "" && s.cfg.TurnSecret != "" {
		username, credential := auth.GenerateTURNCredentials(s.cfg.TurnSecret, u.ID.String(), 24*time.Hour)
		servers = append(servers, map[string]any{
			"urls":       []string{s.cfg.TurnURL},
			"username":   username,
			"credential": credential,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"iceServers": servers})
}

func (s *Server) handleGetAthenaOfflineQueue(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	msgs, err := s.store.ListPendingDeviceMessages(r.Context(), dongleID)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	out := make([]json.RawMessage, 0, len(msgs))
	for _, m := range msgs {
		out = append(out, m.Payload)
	}
	writeJSON(w, http.StatusOK, out)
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
			"distance": st.AllMeters / 1609.344,
			"minutes":  st.AllMinutes,
			"routes":   st.AllRoutes,
		},
		"week": map[string]any{
			"distance": st.WeekMeters / 1609.344,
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
		writeJSON(w, http.StatusOK, map[string]string{"error": "Location unavailable"})
		return
	}
	var loc map[string]any
	if err := json.Unmarshal(d.LastLocation, &loc); err != nil {
		writeJSON(w, http.StatusOK, map[string]string{"error": "Location unavailable"})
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
	writeJSON(w, http.StatusOK, map[string]int{"success": 1})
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
		perm := "read_access"
		if sh.Role == "owner" {
			perm = "owner"
		}
		users = append(users, map[string]string{"email": sh.Email, "permission": perm})
	}
	writeJSON(w, http.StatusOK, users)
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
	writeJSON(w, http.StatusOK, map[string]int{"success": 1})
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
	writeJSON(w, http.StatusOK, map[string]int{"success": 1})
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
	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	routes, err := s.store.ListDeviceRoutes(r.Context(), dongleID, false, limit, offset)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.formatRoutes(r, routes))
}

func (s *Server) handleListPreservedRoutes(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	routes, err := s.store.ListDeviceRoutes(r.Context(), dongleID, true, 100, 0)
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
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "saved_next": true})
}

func unwrapNavDestination(payload json.RawMessage) json.RawMessage {
	var env struct {
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(payload, &env); err == nil && len(env.Params) > 0 && env.Params[0] == '{' {
		return env.Params
	}
	return payload
}

func (s *Server) handleGetNextDestination(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	msg, err := s.store.PopNextDeviceMessage(r.Context(), dongleID)
	if err != nil {
		writeJSON(w, http.StatusOK, "null")
		return
	}
	writeJSON(w, http.StatusOK, unwrapNavDestination(msg.Payload))
}

func (s *Server) handleDeleteNextDestination(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	msg, err := s.store.PopNextDeviceMessage(r.Context(), dongleID)
	deleted := json.RawMessage(`{"place_name":"","place_details":"","latitude":0,"longitude":0}`)
	if err == nil {
		deleted = unwrapNavDestination(msg.Payload)
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "deleted": deleted})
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
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	// #nosec G705 -- response Content-Type is application/json
	_, _ = w.Write(d.SavedLocations)
}

func (s *Server) handlePutLocations(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	var body json.RawMessage
	if !decodeJSON(w, r, &body) {
		return
	}
	trimmed := strings.TrimSpace(string(body))
	var toSave json.RawMessage
	if strings.HasPrefix(trimmed, "[") {
		toSave = body
	} else {
		var item map[string]any
		if err := json.Unmarshal(body, &item); err != nil {
			writeError(w, http.StatusBadRequest, "invalid location payload")
			return
		}
		d, err := s.store.GetDevice(r.Context(), dongleID)
		if err != nil {
			writeStoreError(w, err)
			return
		}
		var existing []map[string]any
		if len(d.SavedLocations) > 0 {
			_ = json.Unmarshal(d.SavedLocations, &existing)
		}
		var maxID float64
		for _, loc := range existing {
			if id, ok := loc["id"].(float64); ok && id > maxID {
				maxID = id
			}
		}
		item["id"] = int64(maxID) + 1
		item["dongle_id"] = dongleID
		if _, ok := item["modified"]; !ok {
			item["modified"] = time.Now().UTC().Format(time.RFC3339)
		}
		existing = append(existing, item)
		encoded, err := json.Marshal(existing)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to encode locations")
			return
		}
		toSave = encoded
	}
	if err := s.store.UpdateSavedLocations(r.Context(), dongleID, toSave); err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"success": true})
}

func (s *Server) handleDeleteLocation(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	var req struct {
		ID *float64 `json:"id"`
	}
	if r.Body != nil && r.ContentLength != 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, defaultMaxJSONBodyBytes)).Decode(&req); err == nil && req.ID != nil {
			d, err := s.store.GetDevice(r.Context(), dongleID)
			if err != nil {
				writeStoreError(w, err)
				return
			}
			var existing []map[string]any
			if len(d.SavedLocations) > 0 {
				_ = json.Unmarshal(d.SavedLocations, &existing)
			}
			filtered := make([]map[string]any, 0, len(existing))
			for _, loc := range existing {
				if id, ok := loc["id"].(float64); ok && id == *req.ID {
					continue
				}
				filtered = append(filtered, loc)
			}
			encoded, _ := json.Marshal(filtered)
			if err := s.store.UpdateSavedLocations(r.Context(), dongleID, encoded); err != nil {
				writeStoreError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]bool{"success": true})
			return
		}
	}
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

func normalizeOpenAPIDeviceType(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "app", "neo", "panda", "two", "freon", "pc", "three":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "three"
	}
}

func (s *Server) formatDevice(d db.Device, isOwner bool) map[string]any {
	var lastPing int64
	if d.LastPingAt != nil {
		lastPing = d.LastPingAt.Unix()
	}
	var lastGPSTime, lastGPSLat, lastGPSLng, lastGPSAcc, lastGPSSpeed, lastGPSBearing any
	if len(d.LastLocation) > 0 {
		var loc map[string]any
		if err := json.Unmarshal(d.LastLocation, &loc); err == nil {
			lastGPSTime = loc["time"]
			lastGPSLat = loc["lat"]
			lastGPSLng = loc["lng"]
			lastGPSAcc = loc["accuracy"]
			lastGPSSpeed = loc["speed"]
			lastGPSBearing = loc["bearing"]
		}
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
		"device_type":       normalizeOpenAPIDeviceType(d.DeviceType),
		"last_gps_time":     lastGPSTime,
		"last_gps_lat":      lastGPSLat,
		"last_gps_lng":      lastGPSLng,
		"last_gps_accuracy": lastGPSAcc,
		"last_gps_speed":    lastGPSSpeed,
		"last_gps_bearing":  lastGPSBearing,
		"sim_id":            nil,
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
