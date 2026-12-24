package metrics

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
)

func scrape(t *testing.T) string {
	t.Helper()
	rec := httptest.NewRecorder()
	Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics status = %d", rec.Code)
	}
	b, _ := io.ReadAll(rec.Body)
	return string(b)
}

func TestHTTPMiddlewareUsesRoutePatternAndRedactsQuery(t *testing.T) {
	r := chi.NewRouter()
	r.Use(HTTPMiddleware)
	r.Get("/v1/devices/{dongle_id}", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	})

	req := httptest.NewRequest(http.MethodGet, "/v1/devices/abc123?sig=SECRET", nil)
	r.ServeHTTP(httptest.NewRecorder(), req)
	r.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/nope", nil))

	out := scrape(t)
	for _, want := range []string{
		`http_requests_total{method="GET",path="/v1/devices/{dongle_id}",status="418"}`,
		`http_requests_total{method="GET",path="unmatched",status="404"}`,
		`http_request_duration_seconds_bucket{method="GET",path="/v1/devices/{dongle_id}"`,
		"http_requests_in_flight 0",
		"go_goroutines",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in metrics output", want)
		}
	}
	for _, bad := range []string{"SECRET", "abc123"} {
		if strings.Contains(out, bad) {
			t.Errorf("metrics leaked %q", bad)
		}
	}
}

func TestRuntimeMetrics(t *testing.T) {
	SetAthenaDevices(3)
	done := UploadStarted()
	if out := scrape(t); !strings.Contains(out, "active_uploads 1") {
		t.Errorf("expected active_uploads 1")
	}
	done(2048)
	ObserveIngestJob("segment_log", nil, 10*time.Millisecond)
	ObserveIngestJob("segment_log", errors.New("boom"), 10*time.Millisecond)

	out := scrape(t)
	for _, want := range []string{
		"athena_connected_devices 3",
		"active_uploads 0",
		"upload_bytes_total 2048",
		`ingest_jobs_total{kind="segment_log",result="ok"} 1`,
		`ingest_jobs_total{kind="segment_log",result="error"} 1`,
		`ingest_job_duration_seconds_bucket{kind="segment_log"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in metrics output", want)
		}
	}
}
