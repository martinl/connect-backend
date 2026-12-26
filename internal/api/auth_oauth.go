package api

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

const (
	userSessionTTL = 90 * 24 * time.Hour
	oauthCodeTTL   = 60 * time.Second
)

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

const oauthTxCookieName = "oauth_tx"

type oauthTx struct {
	State            string `json:"s"`
	CodeVerifier     string `json:"v"`
	ReturnTo         string `json:"r"`
	AppCodeChallenge string `json:"c,omitempty"`
	Exp              int64  `json:"e"`
}

func (s *Server) oauthTxKey() []byte {
	sum := sha256.Sum256([]byte("oauth-tx:" + s.cfg.ServerSecret))
	return sum[:]
}

func (s *Server) sealOAuthTx(tx oauthTx) (string, error) {
	plain, err := json.Marshal(tx)
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(s.oauthTxKey())
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nonce, nonce, plain, nil)
	return base64.RawURLEncoding.EncodeToString(sealed), nil
}

func (s *Server) openOAuthTx(raw string) (*oauthTx, error) {
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(s.oauthTxKey())
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(data) < gcm.NonceSize() {
		return nil, errors.New("ciphertext too short")
	}
	plain, err := gcm.Open(nil, data[:gcm.NonceSize()], data[gcm.NonceSize():], nil)
	if err != nil {
		return nil, err
	}
	var tx oauthTx
	if err := json.Unmarshal(plain, &tx); err != nil {
		return nil, err
	}
	if tx.State == "" || tx.CodeVerifier == "" || time.Now().Unix() > tx.Exp {
		return nil, errors.New("oauth transaction expired")
	}
	return &tx, nil
}

func randomBase64URL(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashOAuthCode(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func isValidPKCEToken(s string, allowTildeDot bool) bool {
	if len(s) < 43 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		if allowTildeDot && (c == '.' || c == '~') {
			continue
		}
		return false
	}
	return true
}

func (s *Server) validateReturnTo(raw string) (target string, isMobile bool, ok bool) {
	trimmed := strings.TrimSpace(raw)
	if s.cfg != nil && s.cfg.MobileOAuthRedirectURI != "" && trimmed == s.cfg.MobileOAuthRedirectURI {
		return s.cfg.MobileOAuthRedirectURI, true, true
	}
	path, ok := sanitizeReturnTo(trimmed)
	return path, false, ok
}

func sanitizeReturnTo(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "/", true
	}
	if !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") || strings.ContainsAny(trimmed, "\\\r\n") {
		return "", false
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") || strings.HasPrefix(parsed.Path, "//") {
		return "", false
	}
	return trimmed, true
}

func (s *Server) setSessionCookie(w http.ResponseWriter, token string) {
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
}

func (s *Server) clearOAuthTxCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     oauthTxCookieName,
		Value:    "",
		Path:     "/v2/auth/h/redirect",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   strings.HasPrefix(s.cfg.APIEndpoint, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) handleGitHubLogin(w http.ResponseWriter, r *http.Request) {
	if s.cfg.GitHubClientID == "" || s.cfg.GitHubClientSecret == "" {
		writeError(w, http.StatusServiceUnavailable, "github oauth not configured")
		return
	}
	returnTo, isMobile, ok := s.validateReturnTo(r.URL.Query().Get("return_to"))
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid return_to path")
		return
	}
	var appChallenge string
	if isMobile {
		appChallenge = strings.TrimSpace(r.URL.Query().Get("code_challenge"))
		method := strings.TrimSpace(r.URL.Query().Get("code_challenge_method"))
		if method != "S256" || !isValidPKCEToken(appChallenge, false) {
			writeError(w, http.StatusBadRequest, "missing or invalid PKCE code_challenge (S256 required)")
			return
		}
	}
	state, err := randomBase64URL(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to initialize oauth state")
		return
	}
	verifier, err := randomBase64URL(32)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to initialize pkce verifier")
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	sealed, err := s.sealOAuthTx(oauthTx{
		State:            state,
		CodeVerifier:     verifier,
		ReturnTo:         returnTo,
		AppCodeChallenge: appChallenge,
		Exp:              time.Now().Add(10 * time.Minute).Unix(),
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to seal oauth transaction")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     oauthTxCookieName,
		Value:    sealed,
		Path:     "/v2/auth/h/redirect",
		MaxAge:   600,
		HttpOnly: true,
		Secure:   strings.HasPrefix(s.cfg.APIEndpoint, "https://"),
		SameSite: http.SameSiteLaxMode,
	})

	oauthBase := s.githubOAuthBase
	if oauthBase == "" {
		oauthBase = "https://github.com"
	}
	q := url.Values{
		"client_id":             {s.cfg.GitHubClientID},
		"redirect_uri":          {strings.TrimRight(s.cfg.APIEndpoint, "/") + "/v2/auth/h/redirect"},
		"scope":                 {"read:user user:email"},
		"state":                 {state},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, strings.TrimRight(oauthBase, "/")+"/login/oauth/authorize?"+q.Encode(), http.StatusFound)
}

func (s *Server) handleGitHubRedirect(w http.ResponseWriter, r *http.Request) {
	if s.cfg.GitHubClientID == "" || s.cfg.GitHubClientSecret == "" {
		writeError(w, http.StatusServiceUnavailable, "github oauth not configured")
		return
	}
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	if code == "" || state == "" {
		writeError(w, http.StatusBadRequest, "missing code or state")
		return
	}

	c, err := r.Cookie(oauthTxCookieName)
	s.clearOAuthTxCookie(w)
	if err != nil || c.Value == "" {
		writeError(w, http.StatusBadRequest, "missing oauth transaction")
		return
	}
	tx, err := s.openOAuthTx(c.Value)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid or expired oauth transaction")
		return
	}
	if subtle.ConstantTimeCompare([]byte(tx.State), []byte(state)) != 1 {
		writeError(w, http.StatusBadRequest, "invalid oauth state")
		return
	}

	ghUser, err := s.exchangeGitHubCodeWithVerifier(r.Context(), code, tx.CodeVerifier)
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
	returnTo, isMobile, ok := s.validateReturnTo(tx.ReturnTo)
	if !ok {
		returnTo = "/"
		isMobile = false
	}
	if isMobile {
		if !isValidPKCEToken(tx.AppCodeChallenge, false) {
			writeError(w, http.StatusBadRequest, "missing mobile PKCE code_challenge")
			return
		}
		oneTimeCode, err := randomBase64URL(32)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to issue exchange code")
			return
		}
		if err := s.store.CreateOAuthCode(r.Context(), hashOAuthCode(oneTimeCode), user.ID, tx.AppCodeChallenge, time.Now().UTC().Add(oauthCodeTTL)); err != nil {
			writeStoreError(w, err)
			return
		}
		u, err := url.Parse(returnTo)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "invalid mobile redirect uri")
			return
		}
		q := u.Query()
		q.Set("code", oneTimeCode)
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
		return
	}

	token, err := s.tokens.IssueUserSession(user.ID.String(), userSessionTTL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue session token")
		return
	}
	s.setSessionCookie(w, token)
	http.Redirect(w, r, strings.TrimRight(s.cfg.FrontendURL, "/")+returnTo, http.StatusFound)
}

func (s *Server) handleMobileOAuthExchange(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code         string `json:"code"`
		CodeVerifier string `json:"code_verifier"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}
	code := strings.TrimSpace(req.Code)
	verifier := strings.TrimSpace(req.CodeVerifier)
	if code == "" || !isValidPKCEToken(verifier, true) {
		writeError(w, http.StatusBadRequest, "missing or invalid code or code_verifier")
		return
	}
	userID, expectedChallenge, err := s.store.ConsumeOAuthCode(r.Context(), hashOAuthCode(code))
	if errors.Is(err, db.ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "invalid or expired code")
		return
	}
	if err != nil {
		writeStoreError(w, err)
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
	if expectedChallenge == "" || subtle.ConstantTimeCompare([]byte(expectedChallenge), []byte(gotChallenge)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid code_verifier")
		return
	}
	token, err := s.tokens.IssueUserSession(userID.String(), userSessionTTL)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to issue session token")
		return
	}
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

func (s *Server) exchangeGitHubCodeWithVerifier(ctx context.Context, code, codeVerifier string) (*githubUserInfo, error) {
	client := s.oauthClient
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	oauthBase := s.githubOAuthBase
	if oauthBase == "" {
		oauthBase = "https://github.com"
	}
	apiBase := s.githubAPIBase
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}

	form := url.Values{
		"client_id":     {s.cfg.GitHubClientID},
		"client_secret": {s.cfg.GitHubClientSecret},
		"code":          {code},
	}
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
		form.Set("redirect_uri", strings.TrimRight(s.cfg.APIEndpoint, "/")+"/v2/auth/h/redirect")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(oauthBase, "/")+"/login/oauth/access_token", strings.NewReader(form.Encode()))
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

	userReq, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(apiBase, "/")+"/user", nil)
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
