package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/martinl/connect-backend/internal/db"
)

type ctxKey struct{}

// Principal holds the verified caller attached by Authenticate.
type Principal struct {
	User   *db.User
	Device *db.Device
	Scope  string
}

// FromContext retrieves the authenticated Principal (or nil if anonymous).
func FromContext(ctx context.Context) *Principal {
	p, _ := ctx.Value(ctxKey{}).(*Principal)
	return p
}

// Policy enforces centralized authentication and object-level authorization.
// Route handlers never hand-roll ownership or superuser checks.
type Policy struct {
	store      db.Store
	tokens     *TokenService
	cookieName string
}

func NewPolicy(store db.Store, tokens *TokenService, cookieName string) *Policy {
	if cookieName == "" {
		cookieName = "jwt"
	}
	return &Policy{store: store, tokens: tokens, cookieName: cookieName}
}

// Authenticate extracts and verifies a JWT from ?sig=, cookie, or Authorization: JWT ...
// Missing or invalid tokens leave Principal nil; downstream Require* policies reject them.
func (p *Policy) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := p.extractToken(r)
		if raw == "" {
			next.ServeHTTP(w, r)
			return
		}
		alg, identity, err := p.tokens.ParseUnverifiedHeader(raw)
		if err != nil || identity == "" {
			next.ServeHTTP(w, r)
			return
		}

		var principal *Principal
		switch alg {
		case "HS256", "HS384", "HS512":
			claims, err := p.tokens.VerifyHS(raw)
			if err != nil || !ScopeAllowsPath(claims.Scope, r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			var iat *time.Time
			if claims.IssuedAt != nil {
				t := claims.IssuedAt.Time
				iat = &t
			}
			principal = p.resolveIdentity(r.Context(), claims.Identity, claims.Scope, iat)
		case "RS256", "RS384", "RS512", "ES256", "ES384":
			dev, err := p.store.GetDevice(r.Context(), identity)
			if err != nil {
				next.ServeHTTP(w, r)
				return
			}
			if _, err := p.tokens.VerifyDeviceJWT(raw, dev.PublicKey); err != nil {
				next.ServeHTTP(w, r)
				return
			}
			principal = &Principal{Device: dev}
		default:
			next.ServeHTTP(w, r)
			return
		}

		if principal != nil {
			ctx := context.WithValue(r.Context(), ctxKey{}, principal)
			r = r.WithContext(ctx)
		}
		next.ServeHTTP(w, r)
	})
}

func (p *Policy) resolveIdentity(ctx context.Context, identity, scope string, issuedAt *time.Time) *Principal {
	if uid, err := uuid.Parse(identity); err == nil {
		if user, err := p.store.GetUserByID(ctx, uid); err == nil {
			if scope == "" && user.TokenValidAfter != nil {
				if issuedAt == nil || issuedAt.Before(*user.TokenValidAfter) {
					return nil
				}
			}
			return &Principal{User: user, Scope: scope}
		}
	}
	if dev, err := p.store.GetDevice(ctx, identity); err == nil {
		return &Principal{Device: dev, Scope: scope}
	}
	return nil
}

func extractAuthHeaderToken(authz string) string {
	authz = strings.TrimSpace(authz)
	if len(authz) == 0 {
		return ""
	}
	lower := strings.ToLower(authz)
	var tok string
	switch {
	case strings.HasPrefix(lower, "jwt "):
		tok = strings.TrimSpace(authz[4:])
	case strings.HasPrefix(lower, "bearer "):
		tok = strings.TrimSpace(authz[7:])
		// Handle users pasting "JWT <token>" into a Bearer input box.
		if strings.HasPrefix(strings.ToLower(tok), "jwt ") {
			tok = strings.TrimSpace(tok[4:])
		}
	default:
		return ""
	}
	if tok == "" || strings.EqualFold(tok, "null") || strings.EqualFold(tok, "undefined") {
		return ""
	}
	return tok
}

func (p *Policy) extractToken(r *http.Request) string {
	if q := strings.TrimSpace(r.URL.Query().Get("sig")); q != "" {
		return q
	}
	if tok := extractAuthHeaderToken(r.Header.Get("Authorization")); tok != "" {
		return tok
	}
	if c, err := r.Cookie(p.cookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		return strings.TrimSpace(c.Value)
	}
	if p.cookieName != "jwt" {
		if c, err := r.Cookie("jwt"); err == nil && strings.TrimSpace(c.Value) != "" {
			return strings.TrimSpace(c.Value)
		}
	}
	return ""
}

// RequireUser allows only authenticated, unscoped user sessions.
func (p *Policy) RequireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pr := FromContext(r.Context())
		if pr == nil || pr.User == nil || pr.Scope != "" {
			writeAuthError(w, http.StatusUnauthorized, "user authentication required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireAdmin allows only unscoped superuser sessions.
func (p *Policy) RequireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pr := FromContext(r.Context())
		if pr == nil || pr.User == nil || pr.Scope != "" {
			writeAuthError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if !pr.User.IsSuperuser {
			writeAuthError(w, http.StatusForbidden, "superuser required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

// RequireDeviceAccess allows superusers, owners/shared users, or the matching device JWT.
// Scoped media/upload tokens are rejected here (use RequireRouteRead / RequireUploadDevice).
func (p *Policy) RequireDeviceAccess(dongleParam string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dongleID := chi.URLParam(r, dongleParam)
			pr := FromContext(r.Context())
			if pr == nil || pr.Scope != "" {
				writeAuthError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			if !p.hasDeviceAccess(r.Context(), pr, dongleID) {
				writeAuthError(w, http.StatusForbidden, "not authorized for this device")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireRouteRead authorizes read access to a route identified by either fullname (`dongle|route`)
// or separate (dongleParam, routeParam) path params.
// Public routes permit anonymous access when allowAnonPublic is true.
// Scoped `media:<dongle>` tokens are accepted ONLY for matching dongle read paths.
func (p *Policy) RequireRouteRead(dongleParam, routeParam, fullnameParam string, allowAnonPublic bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dongleID, fullname := extractRouteIdentity(r, dongleParam, routeParam, fullnameParam)
			if dongleID == "" || fullname == "" {
				writeAuthError(w, http.StatusBadRequest, "invalid route identifier")
				return
			}
			isPublic, err := p.store.IsRoutePublic(r.Context(), fullname)
			if err != nil {
				writeAuthError(w, http.StatusInternalServerError, "failed to check route access")
				return
			}
			pr := FromContext(r.Context())
			if isPublic && (allowAnonPublic || pr != nil) {
				next.ServeHTTP(w, r)
				return
			}
			if pr == nil {
				writeAuthError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			if pr.Scope != "" {
				if pr.Scope == "media:"+fullname {
					next.ServeHTTP(w, r)
					return
				}
				writeAuthError(w, http.StatusForbidden, "token scope does not allow this route")
				return
			}
			if !p.hasDeviceAccess(r.Context(), pr, dongleID) {
				writeAuthError(w, http.StatusForbidden, "not authorized for this route")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireDeviceOwner allows superusers, device owners (owner_id or device_shares.role='owner'),
// and optionally the matching device JWT when allowDevice is true.
// Shared viewer users and scoped tokens are always rejected.
func (p *Policy) RequireDeviceOwner(dongleParam string, allowDevice bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dongleID := chi.URLParam(r, dongleParam)
			pr := FromContext(r.Context())
			if pr == nil || pr.Scope != "" {
				writeAuthError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			if !p.hasDeviceOwnerAccess(r.Context(), pr, dongleID, allowDevice) {
				writeAuthError(w, http.StatusForbidden, "device owner access required")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireRouteWrite authorizes mutating operations (PATCH/DELETE) on a route.
// Public routes are NEVER writable by non-owners; shared viewers, devices, and scoped tokens are always rejected.
func (p *Policy) RequireRouteWrite(dongleParam, routeParam, fullnameParam string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dongleID, fullname := extractRouteIdentity(r, dongleParam, routeParam, fullnameParam)
			if dongleID == "" || fullname == "" {
				writeAuthError(w, http.StatusBadRequest, "invalid route identifier")
				return
			}
			pr := FromContext(r.Context())
			if pr == nil || pr.Scope != "" {
				writeAuthError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			if !p.hasDeviceOwnerAccess(r.Context(), pr, dongleID, false) {
				writeAuthError(w, http.StatusForbidden, "not authorized to modify this route")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireUploadDevice authorizes device uploads for `{dongle_id}`:
// requires matching device identity (or `upload:<dongle>` scoped token) and uploads_allowed=true.
func (p *Policy) RequireUploadDevice(dongleParam string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dongleID := chi.URLParam(r, dongleParam)
			pr := FromContext(r.Context())
			if pr == nil {
				writeAuthError(w, http.StatusUnauthorized, "device authentication required")
				return
			}
			if pr.Device == nil {
				writeAuthError(w, http.StatusForbidden, "only registered devices can upload")
				return
			}
			if pr.Scope != "" && pr.Scope != "upload:"+dongleID {
				writeAuthError(w, http.StatusForbidden, "token scope does not allow this upload")
				return
			}
			if pr.Device.DongleID != dongleID {
				writeAuthError(w, http.StatusForbidden, "dongle_id does not match identity")
				return
			}
			if !pr.Device.UploadsAllowed {
				writeAuthError(w, http.StatusForbidden, "uploads disabled for device")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func (p *Policy) hasDeviceAccess(ctx context.Context, pr *Principal, dongleID string) bool {
	if pr.Device != nil {
		return pr.Device.DongleID == dongleID
	}
	if pr.User != nil {
		if pr.User.IsSuperuser {
			return true
		}
		_, err := p.store.EnsureUserDeviceAccess(ctx, pr.User.ID, dongleID)
		return err == nil && !errors.Is(err, db.ErrForbidden)
	}
	return false
}

func (p *Policy) hasDeviceOwnerAccess(ctx context.Context, pr *Principal, dongleID string, allowDevice bool) bool {
	if pr.Device != nil {
		return allowDevice && pr.Device.DongleID == dongleID
	}
	if pr.User != nil {
		if pr.User.IsSuperuser {
			return true
		}
		_, err := p.store.EnsureUserDeviceOwner(ctx, pr.User.ID, dongleID)
		return err == nil && !errors.Is(err, db.ErrForbidden)
	}
	return false
}

func extractRouteIdentity(r *http.Request, dongleParam, routeParam, fullnameParam string) (dongleID, fullname string) {
	if fullnameParam != "" {
		raw := chi.URLParam(r, fullnameParam)
		raw = strings.ReplaceAll(raw, "%7C", "|")
		raw = strings.ReplaceAll(raw, "%7c", "|")
		d, rt, ok := strings.Cut(raw, "|")
		if !ok || d == "" || rt == "" {
			return "", ""
		}
		return d, d + "|" + rt
	}
	d := chi.URLParam(r, dongleParam)
	rt := chi.URLParam(r, routeParam)
	if d == "" || rt == "" {
		return "", ""
	}
	return d, d + "|" + rt
}

func writeAuthError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
