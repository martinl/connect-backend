package api

import "net/http"

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.store.ListUsers(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, users)
}

func (s *Server) handleAdminDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := s.store.ListAllDevices(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, devices)
}

func (s *Server) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.store.GetSystemStats(r.Context())
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleAdminCloudlogs(w http.ResponseWriter, r *http.Request) {
	dongle := r.URL.Query().Get("dongle_id")
	writeJSON(w, http.StatusOK, s.athena.AllCloudlogs(dongle))
}
