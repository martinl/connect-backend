// Package metrics exposes Prometheus instrumentation for connect-backend.
//
// Metrics are served only on the internal METRICS_PORT listener (never on the
// public API router). Label values are bounded: HTTP paths use chi route
// patterns (never raw URLs), so query strings such as ?sig= are never recorded.
package metrics

import (
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Registry is the process-wide Prometheus registry (Go runtime + process + app metrics).
var Registry = prometheus.NewRegistry()

var durationBuckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

var (
	httpInFlight = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "http_requests_in_flight",
		Help: "Number of HTTP requests currently being served.",
	})
	httpRequests = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "http_requests_total",
		Help: "Total HTTP requests by method, route pattern, and status.",
	}, []string{"method", "path", "status"})
	httpDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "http_request_duration_seconds",
		Help:    "HTTP request latency by method and route pattern.",
		Buckets: durationBuckets,
	}, []string{"method", "path"})

	athenaDevices = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "athena_connected_devices",
		Help: "Devices currently connected to this replica over the Athena WebSocket.",
	})
	activeUploads = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "active_uploads",
		Help: "Device uploads currently streaming to object storage.",
	})
	uploadBytes = prometheus.NewCounter(prometheus.CounterOpts{
		Name: "upload_bytes_total",
		Help: "Total bytes received from devices and streamed to object storage.",
	})
	storageBytes = prometheus.NewGauge(prometheus.GaugeOpts{
		Name: "connect_storage_bytes",
		Help: "Total logical object storage bytes tracked across all devices.",
	})

	ingestJobs = prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "ingest_jobs_total",
		Help: "Ingest jobs processed by kind and result (ok|error).",
	}, []string{"kind", "result"})
	ingestDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{
		Name:    "ingest_job_duration_seconds",
		Help:    "Ingest job processing time by kind.",
		Buckets: []float64{0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60},
	}, []string{"kind"})
)

func init() {
	Registry.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		httpInFlight, httpRequests, httpDuration,
		athenaDevices, activeUploads, uploadBytes, storageBytes,
		ingestJobs, ingestDuration,
	)
}

// Handler serves the Prometheus text exposition format for Registry.
func Handler() http.Handler {
	return promhttp.HandlerFor(Registry, promhttp.HandlerOpts{})
}

// HTTPMiddleware records request count, latency, and in-flight gauge using the
// chi route pattern as the path label ("unmatched" when no route matched).
func HTTPMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		httpInFlight.Inc()
		defer httpInFlight.Dec()

		next.ServeHTTP(ww, r)

		path := "unmatched"
		if rc := chi.RouteContext(r.Context()); rc != nil {
			if p := rc.RoutePattern(); p != "" {
				path = p
			}
		}
		status := ww.Status()
		if status == 0 {
			// Hijacked connections (WebSocket upgrade) never pass through WriteHeader.
			if r.Header.Get("Upgrade") != "" {
				status = http.StatusSwitchingProtocols
			} else {
				status = http.StatusOK
			}
		}
		httpRequests.WithLabelValues(r.Method, path, strconv.Itoa(status)).Inc()
		httpDuration.WithLabelValues(r.Method, path).Observe(time.Since(start).Seconds())
	})
}

// SetAthenaDevices sets the number of live Athena WebSocket connections on this replica.
func SetAthenaDevices(n int) { athenaDevices.Set(float64(n)) }

// SetStorageBytes sets the total logical object storage bytes tracked in Postgres.
func SetStorageBytes(n int64) { storageBytes.Set(float64(n)) }

// UploadStarted marks a streaming upload as active; call the returned func with
// the number of bytes received when it finishes.
func UploadStarted() (done func(bytes int64)) {
	activeUploads.Inc()
	return func(n int64) {
		activeUploads.Dec()
		if n > 0 {
			uploadBytes.Add(float64(n))
		}
	}
}

// ObserveIngestJob records one finished ingest job.
func ObserveIngestJob(kind string, err error, d time.Duration) {
	result := "ok"
	if err != nil {
		result = "error"
	}
	ingestJobs.WithLabelValues(kind, result).Inc()
	ingestDuration.WithLabelValues(kind).Observe(d.Seconds())
}
