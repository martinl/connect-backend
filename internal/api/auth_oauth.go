package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/martinl/connect-backend/internal/auth"
	"github.com/martinl/connect-backend/internal/db"
)

const userSessionTTL = 90 * 24 * time.Hour

type ipLimiterEntry struct {
	lim      *rate.Limiter
	lastSeen time.Time
}

type ipRateLimiter struct {
	mu            sync.Mutex
	entries       map[string]*ipLimiterEntry
	r             rate.Limit
	burst         int
	trustedHeader string
}

func newIPRateLimiter(r rate.Limit, burst int, trustedHeader string) *ipRateLimiter {
	return &ipRateLimiter{
		entries:       make(map[string]*ipLimiterEntry),
		r:             r,
		burst:         burst,
		trustedHeader: strings.TrimSpace(trustedHeader),
	}
}

func (l *ipRateLimiter) allow(ip string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.entries) > 10000 {
		for k, v := range l.entries {
			if now.Sub(v.lastSeen) > time.Hour {
				delete(l.entries, k)
			}
		}
		if len(l.entries) > 10000 {
			clear(l.entries)
		}
	}
	e, ok := l.entries[ip]
	if !ok {
		e = &ipLimiterEntry{lim: rate.NewLimiter(l.r, l.burst)}
		l.entries[ip] = e
	}
	e.lastSeen = now
	return e.lim.Allow()
}

func (l *ipRateLimiter) clientIP(r *http.Request) string {
	if l.trustedHeader != "" {
		if raw := r.Header.Get(l.trustedHeader); raw != "" {
			first, _, _ := strings.Cut(raw, ",")
			candidate := strings.TrimSpace(first)
			if ip := net.ParseIP(candidate); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (l *ipRateLimiter) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !l.allow(l.clientIP(r)) {
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handlePilotAuth(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.RegistrationEnabled {
		writeError(w, http.StatusForbidden, "device registration is disabled")
		return
	}
	q := r.URL.Query()
	imei := q.Get("imei")
	imei2 := q.Get("imei2")
	serial := q.Get("serial")
	pubKey := q.Get("public_key")
	regToken := q.Get("register_token")
	if (pubKey == "" || regToken == "") && r.Body != nil {
		var body struct {
			IMEI          string `json:"imei"`
			IMEI2         string `json:"imei2"`
			Serial        string `json:"serial"`
			PublicKey     string `json:"public_key"`
			RegisterToken string `json:"register_token"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, defaultMaxJSONBodyBytes)).Decode(&body); err == nil {
			if imei == "" {
				imei = body.IMEI
			}
			if imei2 == "" {
				imei2 = body.IMEI2
			}
			if serial == "" {
				serial = body.Serial
			}
			if pubKey == "" {
				pubKey = body.PublicKey
			}
			if regToken == "" {
				regToken = body.RegisterToken
			}
		}
	}
	if pubKey == "" || regToken == "" {
		writeError(w, http.StatusBadRequest, "missing public_key or register_token")
		return
	}
	if err := s.tokens.VerifyRegisterToken(regToken, pubKey); err != nil {
		writeError(w, http.StatusUnauthorized, "invalid register_token")
		return
	}
	dongleID := auth.GenerateDongleID(imei, imei2, serial, pubKey)
	if _, err := s.store.RegisterDevice(r.Context(), dongleID, imei, serial, pubKey); err != nil {
		writeStoreError(w, err)
		return
	}
	s.log.Info("device registered", "dongle_id", dongleID)
	writeJSON(w, http.StatusOK, map[string]string{
		"dongle_id":    dongleID,
		"access_token": "",
	})
}

func (s *Server) handlePilotPair(w http.ResponseWriter, r *http.Request) {
	pr := auth.FromContext(r.Context())
	if err := r.ParseForm(); err != nil {
		writeError(w, http.StatusBadRequest, "invalid form body")
		return
	}
	pairToken := r.FormValue("pair_token")
	if pairToken == "" {
		writeError(w, http.StatusBadRequest, "missing pair_token")
		return
	}
	claims, err := s.tokens.VerifyPairToken(pairToken, func(dongleID string) (string, error) {
		dev, err := s.store.GetDevice(r.Context(), dongleID)
		if err != nil {
			return "", err
		}
		return dev.PublicKey, nil
	})
	if err != nil {
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusNotFound, "device not registered")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid pair_token")
		return
	}
	firstPair, err := s.store.PairDevice(r.Context(), claims.Identity, pr.User.ID)
	if errors.Is(err, db.ErrConflict) {
		writeError(w, http.StatusForbidden, "device is already paired")
		return
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"first_pair": firstPair,
		"dongle_id":  claims.Identity,
	})
}

func (s *Server) handleGitHubRedirect(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	if code == "" || state == "" {
		writeError(w, http.StatusBadRequest, "missing code or state")
		return
	}
	target, ok := s.cfg.BuildOAuthRedirectURL(state, code)
	if !ok {
		writeError(w, http.StatusBadRequest, "disallowed oauth redirect target")
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

func (s *Server) handleAuthExchange(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	if code == "" && r.Method == http.MethodPost {
		_ = r.ParseForm()
		code = r.FormValue("code")
	}
	if code == "" {
		writeError(w, http.StatusBadRequest, "missing oauth code")
		return
	}
	if s.cfg.GitHubClientID == "" || s.cfg.GitHubClientSecret == "" {
		writeError(w, http.StatusServiceUnavailable, "github oauth not configured")
		return
	}

	ghUser, err := s.exchangeGitHubCode(r.Context(), code)
	if err != nil {
		s.log.Warn("github oauth exchange failed", "err", err)
		writeError(w, http.StatusUnauthorized, "oauth exchange failed")
		return
	}
	var emailPtr *string
	if ghUser.Email != "" {
		e := ghUser.Email
		emailPtr = &e
	}
	ghID := ghUser.ID
	user, err := s.store.UpsertOAuthUser(r.Context(), &ghID, ghUser.Login, emailPtr)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	token, err := s.tokens.IssueUserSession(user.ID.String(), userSessionTTL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue session token")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.CookieName,
		Value:    token,
		Domain:   s.cfg.CookieDomain,
		Path:     "/",
		MaxAge:   int(userSessionTTL.Seconds()),
		HttpOnly: true,
		Secure:   strings.HasPrefix(s.cfg.APIEndpoint, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
	writeJSON(w, http.StatusOK, map[string]string{"access_token": token})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if pr := auth.FromContext(r.Context()); pr != nil && pr.User != nil && pr.Scope == "" {
		if err := s.store.RevokeUserTokens(r.Context(), pr.User.ID, time.Now().UTC()); err != nil {
			s.log.Warn("failed to revoke user tokens on logout", "user_id", pr.User.ID, "err", err)
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.CookieName,
		Value:    "",
		Domain:   s.cfg.CookieDomain,
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   strings.HasPrefix(s.cfg.APIEndpoint, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
	w.WriteHeader(http.StatusNoContent)
}

type githubUserInfo struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Email string `json:"email"`
}

func (s *Server) exchangeGitHubCode(ctx context.Context, code string) (*githubUserInfo, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	form := url.Values{
		"client_id":     {s.cfg.GitHubClientID},
		"client_secret": {s.cfg.GitHubClientSecret},
		"code":          {code},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://github.com/login/oauth/access_token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token endpoint returned %d", resp.StatusCode)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tok); err != nil || tok.AccessToken == "" {
		return nil, errors.New("invalid github token response")
	}

	userReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/user", nil)
	if err != nil {
		return nil, err
	}
	userReq.Header.Set("Authorization", "Bearer "+tok.AccessToken)
	userReq.Header.Set("Accept", "application/vnd.github+json")
	userResp, err := client.Do(userReq)
	if err != nil {
		return nil, err
	}
	defer userResp.Body.Close()
	if userResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github user endpoint returned %d", userResp.StatusCode)
	}
	var info githubUserInfo
	if err := json.NewDecoder(userResp.Body).Decode(&info); err != nil || info.Login == "" {
		return nil, errors.New("invalid github user response")
	}
	return &info, nil
}
