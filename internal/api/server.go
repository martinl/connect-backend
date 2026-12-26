package api

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/martinl/connect-backend/internal/auth"
	"github.com/martinl/connect-backend/internal/config"
	"github.com/martinl/connect-backend/internal/db"
	"github.com/martinl/connect-backend/internal/metrics"
	"github.com/martinl/connect-backend/internal/storage"
)

// Server wires dependencies and routes with centralized AuthZ policies.
type Server struct {
	cfg             *config.Config
	store           db.Store
	objects         storage.ObjectStore
	tokens          *auth.TokenService
	policy          *auth.Policy
	athena          *AthenaHub
	log             *slog.Logger
	maps            *mapsProxy
	authRL          *ipRateLimiter
	oauthClient     *http.Client
	githubOAuthBase string
	githubAPIBase   string
}

func NewServer(
	cfg *config.Config,
	store db.Store,
	objects storage.ObjectStore,
	tokens *auth.TokenService,
	athena *AthenaHub,
	log *slog.Logger,
) *Server {
	if log == nil {
		log = slog.Default()
	}
	if athena == nil {
		athena = NewAthenaHub(store, log)
	}
	s := &Server{
		cfg:     cfg,
		store:   store,
		objects: objects,
		tokens:  tokens,
		policy:  auth.NewPolicy(store, tokens, cfg.CookieName),
		athena:  athena,
		log:     log,
		authRL:  newIPRateLimiter(1, 20, cfg.TrustedProxyHeader), // 1 req/s sustained, burst 20 per IP
	}
	if cfg.MapboxToken != "" {
		s.maps = newMapsProxy(cfg.MapboxToken)
	}
	return s
}

// Router builds the complete chi.Router with security headers, query-redacted logs,
// CORS allowlist, and explicit route-group AuthZ policies.
func (s *Server) Router() chi.Router {
	r := chi.NewRouter()

	r.Use(middleware.RequestID)
	r.Use(metrics.HTTPMiddleware)
	r.Use(middleware.Recoverer)
	r.Use(middleware.StripSlashes)
	r.Use(s.securityHeaders)
	r.Use(s.accessLogRedacted)
	r.Use(s.corsMiddleware)
	r.Use(s.policy.Authenticate)

	// --- Public endpoints ---
	r.Get("/healthz", s.handleHealthz)
	r.Get("/readyz", s.handleReadyz)
	r.Get("/openapi.json", s.handleOpenAPISpec)
	r.Get("/", s.handleOpenAPIDocs)

	r.Group(func(pub chi.Router) {
		pub.Use(s.authRL.middleware)
		pub.Post("/v2/pilotauth", s.handlePilotAuth)
		pub.Get("/v2/auth/h/login", s.handleGitHubLogin)
		pub.Get("/v2/auth/h/redirect", s.handleGitHubRedirect)
		pub.Get("/v2/auth", s.handleAuthExchange)
		pub.Post("/v2/auth", s.handleAuthExchange)
	})
	r.Post("/auth/logout", s.handleLogout)

	// --- Authenticated user session only (rejects devices & scoped tokens) ---
	r.Group(func(u chi.Router) {
		u.Use(s.policy.RequireUser)
		u.Post("/v2/pilotpair", s.handlePilotPair)
		u.Get("/v1/me", s.handleGetMe)
		u.Get("/v1/me/devices", s.handleGetMyDevices)
		u.Get("/v1/me/jwt", s.handleGetMeJWT)
		u.Get("/v1/ice_servers", s.handleGetICEServers)
		u.Get("/v1/me/turn", s.handleGetMeTurn)
	})

	// --- Superuser-only admin JSON API ---
	r.Route("/v1/admin", func(adm chi.Router) {
		adm.Use(s.policy.RequireAdmin)
		adm.Get("/users", s.handleAdminUsers)
		adm.Get("/devices", s.handleAdminDevices)
		adm.Get("/stats", s.handleAdminStats)
		adm.Get("/cloudlogs", s.handleAdminCloudlogs)
	})

	// --- Device-scoped READ endpoints (owner/shared viewer, superuser, or matching device JWT) ---
	r.Group(func(dev chi.Router) {
		dev.Use(s.policy.RequireDeviceAccess("dongle_id"))
		dev.Get("/v1/devices/{dongle_id}", s.handleGetDevice)
		dev.Get("/v1.1/devices/{dongle_id}", s.handleGetDevice)
		dev.Get("/v1.1/devices/{dongle_id}/stats", s.handleGetDeviceStats)
		dev.Get("/v1/devices/{dongle_id}/location", s.handleGetDeviceLocation)
		dev.Get("/v1/devices/{dongle_id}/bootlogs", s.handleListDeviceBootlogs)
		dev.Get("/v1/devices/{dongle_id}/cloudlogs", s.handleDeviceCloudlogs)
		dev.Get("/v1/devices/{dongle_id}/routes", s.handleListDeviceRoutes)
		dev.Get("/v1/devices/{dongle_id}/routes_segments", s.handleListDeviceRoutesSegments)
		dev.Get("/v1/devices/{dongle_id}/routes/preserved", s.handleListPreservedRoutes)
		dev.Get("/v1/navigation/{dongle_id}/locations", s.handleGetLocations)
		dev.Get("/connectdata/bootlog/{dongle_id}/{file}", s.handleDownloadBootlog)
		dev.Get("/connectdata/bootlog/{dongle_id}/derived/{file}", s.handleDownloadDerivedBootlog)
	})

	// --- Device or owner endpoints (excludes shared viewers and scoped tokens) ---
	r.Group(func(devOwn chi.Router) {
		devOwn.Use(s.policy.RequireDeviceOwner("dongle_id", true))
		devOwn.Get("/v1.4/{dongle_id}/upload_url", s.handleGetUploadURL)
		devOwn.Get("/ws/v2/{dongle_id}", s.athena.HandleDeviceWS)
		devOwn.Get("/ws/{dongle_id}", s.athena.HandleDeviceWS)
		devOwn.Get("/v1/navigation/{dongle_id}/next", s.handleGetNextDestination)
		devOwn.Delete("/v1/navigation/{dongle_id}/next", s.handleDeleteNextDestination)
	})

	// --- Device owner/superuser-only endpoints (excludes shared viewers, devices, and scoped tokens) ---
	r.Group(func(own chi.Router) {
		own.Use(s.policy.RequireDeviceOwner("dongle_id", false))
		own.Patch("/v1/devices/{dongle_id}", s.handlePatchDevice)
		own.Patch("/v1.1/devices/{dongle_id}", s.handlePatchDevice)
		own.Get("/v1/devices/{dongle_id}/athena_offline_queue", s.handleGetAthenaOfflineQueue)
		own.Post("/v1/devices/{dongle_id}/unpair", s.handleUnpairDevice)
		own.Post("/v1/devices/{dongle_id}/firehose", s.handleSetFirehose)
		own.Get("/v1/devices/{dongle_id}/users", s.handleListDeviceUsers)
		own.Post("/v1/devices/{dongle_id}/add_user", s.handleAddDeviceUser)
		own.Post("/v1/devices/{dongle_id}/del_user", s.handleDelDeviceUser)

		// Batch upload URL minting (used by frontend Athena on-demand uploads)
		own.Post("/v1/{dongle_id}/upload_urls", s.handlePostUploadURLs)

		// Navigation mutations
		own.Post("/v1/navigation/{dongle_id}/set_destination", s.handleSetDestination)
		own.Put("/v1/navigation/{dongle_id}/locations", s.handlePutLocations)
		own.Delete("/v1/navigation/{dongle_id}/locations", s.handleDeleteLocation)
		own.Post("/v1/navigation/{dongle_id}/clear_destination", s.handleClearDestination)
		own.Post("/v1/navigation/{dongle_id}/set_favorite", s.handleSetFavorite)

		// Athena JSON-RPC command bridge
		own.Post("/ws/{dongle_id}", s.athena.HandleCommandPOST)
		own.Post("/{dongle_id}", s.athena.HandleCommandPOST)

		// Full device data delete
		own.Delete("/connectdata/delete/{dongle_id}", s.handleDeleteDeviceData)
	})

	// --- Route metadata & read endpoints ---
	r.With(s.policy.RequireRouteRead("", "", "fullname", true)).
		Get("/v1/route/{fullname}", s.handleGetRoute)
	r.With(s.policy.RequireRouteRead("", "", "fullname", true)).
		Get("/v1/route/{fullname}/files", s.handleGetRouteFiles)
	r.With(s.policy.RequireRouteRead("", "", "fullname", false)).
		Get("/v1/route/{fullname}/segments", s.handleGetRouteSegments)
	r.With(s.policy.RequireRouteRead("", "", "fullname", false)).
		Get("/v1/route/{fullname}/qlog", s.handleInspectRouteQLog)
	r.With(s.policy.RequireRouteRead("", "", "fullname", true)).
		Get("/v1/route/{fullname}/share_signature", s.handleGetShareSignature)
	// qcamera.m3u8 permits scoped media:<dongle> tokens too.
	r.With(s.policy.RequireRouteRead("", "", "fullname", true)).
		Get("/v1/route/{fullname}/qcamera.m3u8", s.handleGetQCamPlaylist)

	// --- Route write/delete endpoints (NEVER public, NEVER scoped tokens) ---
	r.With(s.policy.RequireRouteWrite("", "", "fullname")).
		Patch("/v1/route/{fullname}", s.handlePatchRoute)
	r.With(s.policy.RequireRouteWrite("", "", "fullname")).
		Post("/v1/route/{fullname}/preserve", s.handlePreserveRoute(true))
	r.With(s.policy.RequireRouteWrite("", "", "fullname")).
		Delete("/v1/route/{fullname}/preserve", s.handlePreserveRoute(false))
	r.With(s.policy.RequireRouteWrite("dongle_id", "route_id", "")).
		Delete("/connectdata/delete/{dongle_id}/{route_id}", s.handleDeleteRoute)

	// --- Media downloads (derived assets allow anon when route is public; raw respects is_public) ---
	r.Group(func(m chi.Router) {
		m.Use(s.policy.RequireRouteRead("dongle_id", "route_id", "", true))
		m.Get("/connectdata/{dongle_id}/{route_id}/{segment}/coords.json", s.handleDownloadDerived("coords.json"))
		m.Get("/connectdata/{dongle_id}/{route_id}/{segment}/events.json", s.handleDownloadDerived("events.json"))
		m.Get("/connectdata/{dongle_id}/{route_id}/{segment}/sprite.jpg", s.handleDownloadDerived("sprite.jpg"))
		m.Get("/connectdata/{dongle_id}/{route_id}/{segment}/{file}", s.handleDownloadRawSegment)
		m.Get("/connectdata/download/{dongle_id}/{route_id}/{file_type}", s.handleDownloadStitchedVideo)
	})

	// --- Device streaming uploads to cluster-internal S3 ---
	r.Group(func(up chi.Router) {
		up.Use(s.policy.RequireUploadDevice("dongle_id"))
		up.Put("/connectincoming/{dongle_id}/{route_id}/{segment}/{file}", s.handleUploadDrivingLog)
		up.Put("/connectincoming/{dongle_id}/boot/{file}", s.handleUploadBootlog)
		up.Put("/connectincoming/{dongle_id}/crash/{log_id}/{commit}/{name}", s.handleUploadCrashlog)
	})

	// --- Optional Mapbox proxy (enabled only when MAPBOX_TOKEN is configured) ---
	if s.maps != nil {
		r.With(s.policy.RequireUser).HandleFunc("/maps/*", s.maps.handleProxy)
	}

	return r
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		if h.Get("X-Content-Type-Options") == "" {
			h.Set("X-Content-Type-Options", "nosniff")
		}
		if h.Get("X-Frame-Options") == "" {
			h.Set("X-Frame-Options", "DENY")
		}
		if h.Get("Referrer-Policy") == "" {
			h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		}
		if h.Get("Content-Security-Policy") == "" {
			h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		}
		if strings.HasPrefix(s.cfg.APIEndpoint, "https://") && h.Get("Strict-Transport-Security") == "" {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// accessLogRedacted logs r.URL.Path only — never query strings (?sig=, ?code=, ?register_token=).
func (s *Server) accessLogRedacted(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		start := time.Now()
		next.ServeHTTP(ww, r)
		s.log.Info("http_request",
			"method", r.Method,
			"path", r.URL.Path,
			"status", ww.Status(),
			"bytes", ww.BytesWritten(),
			"duration_ms", time.Since(start).Milliseconds(),
			"request_id", middleware.GetReqID(r.Context()),
		)
	})
}

func (s *Server) corsMiddleware(next http.Handler) http.Handler {
	allowed := make(map[string]struct{})
	for _, o := range s.cfg.AllowedOrigins() {
		allowed[strings.ToLower(o)] = struct{}{}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			if _, ok := allowed[strings.ToLower(strings.TrimRight(origin, "/"))]; ok {
				h := w.Header()
				h.Set("Access-Control-Allow-Origin", origin)
				h.Set("Access-Control-Allow-Credentials", "true")
				h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
				h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Requested-With, X-Request-Id")
				h.Set("Access-Control-Expose-Headers", "X-Request-Id")
				h.Set("Access-Control-Max-Age", "86400")
				h.Add("Vary", "Origin")
			}
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
