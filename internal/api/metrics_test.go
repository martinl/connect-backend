package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/martinl/connect-backend/internal/metrics"
)

// /metrics must never be reachable on the public API router (internal METRICS_PORT only),
// and instrumented requests must be recorded by route pattern without leaking tokens/IDs.
func TestMetricsNotExposedOnPublicRouter(t *testing.T) {
	env := setupTestEnv(t)

	for _, tok := range []string{"", env.adminToken} {
		rec := env.do(http.MethodGet, "/metrics", tok, "")
		// POST /{dongle_id} is registered for Athena commands, so GET /metrics returns 405 (never 200).
		if rec.Code != http.StatusNotFound && rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET /metrics on public router = %d, want 404 or 405", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "http_requests_total") {
			t.Errorf("GET /metrics on public router leaked Prometheus metrics body")
		}
	}

	env.do(http.MethodGet, "/v1/devices/"+env.dongle+"?sig=SUPERSECRET", env.ownerToken, "")

	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	out := rec.Body.String()
	if !strings.Contains(out, `path="/v1/devices/{dongle_id}"`) {
		t.Errorf("expected route-pattern path label in metrics output")
	}
	for _, bad := range []string{"SUPERSECRET", env.dongle, env.ownerToken} {
		if strings.Contains(out, bad) {
			t.Errorf("metrics output leaked %q", bad)
		}
	}
}
