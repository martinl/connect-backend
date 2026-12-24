package api

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/martinl/connect-backend/internal/auth"
)

const (
	maxMapboxLimiters = 10000
	mapboxLimiterTTL  = 24 * time.Hour
)

type userLimiterEntry struct {
	lim      *rate.Limiter
	lastSeen time.Time
}

type mapsProxy struct {
	token      string
	client     *http.Client
	globalMin  *rate.Limiter
	mu         sync.Mutex
	userLimits map[string]*userLimiterEntry
}

func newMapsProxy(token string) *mapsProxy {
	return &mapsProxy{
		token:      token,
		client:     &http.Client{Timeout: 15 * time.Second},
		globalMin:  rate.NewLimiter(rate.Every(time.Minute/100), 100),
		userLimits: make(map[string]*userLimiterEntry),
	}
}

func (m *mapsProxy) getUserLimiter(userID string) *rate.Limiter {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.userLimits[userID]; ok {
		e.lastSeen = now
		return e.lim
	}
	if len(m.userLimits) >= maxMapboxLimiters {
		for k, v := range m.userLimits {
			if now.Sub(v.lastSeen) >= mapboxLimiterTTL {
				delete(m.userLimits, k)
			}
		}
		if len(m.userLimits) >= maxMapboxLimiters {
			clear(m.userLimits)
		}
	}
	lim := rate.NewLimiter(rate.Every(24*time.Hour/200), 200)
	m.userLimits[userID] = &userLimiterEntry{lim: lim, lastSeen: now}
	return lim
}

func (m *mapsProxy) handleProxy(w http.ResponseWriter, r *http.Request) {
	pr := auth.FromContext(r.Context())
	if !m.getUserLimiter(pr.User.ID.String()).Allow() || !m.globalMin.Allow() {
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}
	upstreamPath := strings.TrimPrefix(r.URL.Path, "/maps")
	q := r.URL.Query()
	q.Set("access_token", m.token)
	target := "https://api.mapbox.com" + upstreamPath + "?" + q.Encode()

	req, err := http.NewRequestWithContext(r.Context(), r.Method, target, http.MaxBytesReader(w, r.Body, 10*1024*1024))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid maps request")
		return
	}
	resp, err := m.client.Do(req)
	if err != nil {
		writeError(w, http.StatusBadGateway, "upstream maps error")
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
