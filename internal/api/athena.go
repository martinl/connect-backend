package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"

	"github.com/martinl/connect-backend/internal/db"
	"github.com/martinl/connect-backend/internal/metrics"
)

const maxCloudlogsPerDevice = 200

type deviceConn struct {
	conn    *websocket.Conn
	pending map[string]chan json.RawMessage
	mu      sync.Mutex
}

// AthenaHub tracks live device WebSocket connections and a bounded cloudlog ring buffer.
type AthenaHub struct {
	store     db.Store
	log       *slog.Logger
	mu        sync.RWMutex
	devices   map[string]*deviceConn
	cloudlogs map[string][]json.RawMessage
}

func NewAthenaHub(store db.Store, log *slog.Logger) *AthenaHub {
	if log == nil {
		log = slog.Default()
	}
	return &AthenaHub{
		store:     store,
		log:       log,
		devices:   make(map[string]*deviceConn),
		cloudlogs: make(map[string][]json.RawMessage),
	}
}

func (h *AthenaHub) IsOnline(dongleID string) bool {
	h.mu.RLock()
	_, ok := h.devices[dongleID]
	h.mu.RUnlock()
	return ok
}

func (h *AthenaHub) DeviceCloudlogs(dongleID string) []json.RawMessage {
	h.mu.RLock()
	defer h.mu.RUnlock()
	src := h.cloudlogs[dongleID]
	out := make([]json.RawMessage, len(src))
	copy(out, src)
	return out
}

func (h *AthenaHub) AllCloudlogs(filterDongle string) map[string][]json.RawMessage {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make(map[string][]json.RawMessage)
	for id, logs := range h.cloudlogs {
		if filterDongle != "" && id != filterDongle {
			continue
		}
		cp := make([]json.RawMessage, len(logs))
		copy(cp, logs)
		out[id] = cp
	}
	return out
}

func (h *AthenaHub) appendCloudlog(dongleID string, entry json.RawMessage) {
	h.mu.Lock()
	defer h.mu.Unlock()
	logs := append(h.cloudlogs[dongleID], append(json.RawMessage(nil), entry...))
	if len(logs) > maxCloudlogsPerDevice {
		logs = logs[len(logs)-maxCloudlogsPerDevice:]
	}
	h.cloudlogs[dongleID] = logs
}

func (h *AthenaHub) HandleDeviceWS(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(4 * 1024 * 1024)
	dc := &deviceConn{conn: conn, pending: make(map[string]chan json.RawMessage)}

	h.mu.Lock()
	if old, ok := h.devices[dongleID]; ok {
		_ = old.conn.Close(websocket.StatusNormalClosure, "replaced")
	}
	h.devices[dongleID] = dc
	metrics.SetAthenaDevices(len(h.devices))
	h.mu.Unlock()
	_ = h.store.SetDeviceOnline(r.Context(), dongleID, true)
	defer func() {
		h.mu.Lock()
		if h.devices[dongleID] == dc {
			delete(h.devices, dongleID)
			metrics.SetAthenaDevices(len(h.devices))
		}
		h.mu.Unlock()
		_ = h.store.SetDeviceOnline(context.Background(), dongleID, false)
		_ = conn.Close(websocket.StatusNormalClosure, "bye")
	}()

	for {
		_, data, err := conn.Read(r.Context())
		if err != nil {
			return
		}
		var env struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		if env.Method == "cloudlog" {
			h.appendCloudlog(dongleID, data)
			continue
		}
		if len(env.ID) > 0 {
			idKey := string(env.ID)
			dc.mu.Lock()
			ch, ok := dc.pending[idKey]
			if ok {
				delete(dc.pending, idKey)
			}
			dc.mu.Unlock()
			if ok {
				select {
				case ch <- append(json.RawMessage(nil), data...):
				default:
				}
			}
		}
	}
}

func (h *AthenaHub) HandleCommandPOST(w http.ResponseWriter, r *http.Request) {
	dongleID := chi.URLParam(r, "dongle_id")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, defaultMaxJSONBodyBytes))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid command body")
		return
	}
	var env struct {
		ID     json.RawMessage `json:"id"`
		Expiry *int64          `json:"expiry"`
	}
	if err := json.Unmarshal(body, &env); err != nil || len(env.ID) == 0 {
		writeError(w, http.StatusBadRequest, "invalid JSON-RPC request")
		return
	}

	h.mu.RLock()
	dc, ok := h.devices[dongleID]
	h.mu.RUnlock()
	if !ok {
		if env.Expiry != nil && *env.Expiry > time.Now().Unix() {
			if _, err := h.store.EnqueueDeviceMessage(r.Context(), dongleID, body); err != nil {
				writeStoreError(w, err)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"id":      env.ID,
				"jsonrpc": "2.0",
				"result":  "Device offline, message queued",
			})
			return
		}
		writeError(w, http.StatusNotFound, "device offline")
		return
	}

	respCh := make(chan json.RawMessage, 1)
	idKey := string(env.ID)
	dc.mu.Lock()
	dc.pending[idKey] = respCh
	dc.mu.Unlock()
	defer func() {
		dc.mu.Lock()
		delete(dc.pending, idKey)
		dc.mu.Unlock()
	}()

	writeCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := dc.conn.Write(writeCtx, websocket.MessageText, body); err != nil {
		writeError(w, http.StatusBadGateway, "failed to send command")
		return
	}

	select {
	case reply := <-respCh:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(reply)
	case <-time.After(15 * time.Second):
		writeError(w, http.StatusRequestTimeout, "device response timed out")
	case <-r.Context().Done():
		if errors.Is(r.Context().Err(), context.Canceled) {
			return
		}
		writeError(w, http.StatusRequestTimeout, "request timed out")
	}
}

// RunPingLoop pings connected devices and delivers queued offline messages every 10s.
func (h *AthenaHub) RunPingLoop(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			h.mu.RLock()
			snapshot := make(map[string]*deviceConn, len(h.devices))
			for id, dc := range h.devices {
				snapshot[id] = dc
			}
			h.mu.RUnlock()
			for id, dc := range snapshot {
				pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
				_ = dc.conn.Ping(pctx)
				if msg, err := h.store.PopNextDeviceMessage(pctx, id); err == nil {
					_ = dc.conn.Write(pctx, websocket.MessageText, msg.Payload)
				}
				cancel()
			}
		}
	}
}
