package auth

import (
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rsa"
	// #nosec G505 -- HMAC-SHA1 required by coturn TURN REST credential spec
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// ServerClaims are stored in HS512 JWTs issued by connect-backend.
type ServerClaims struct {
	Identity string `json:"identity"`
	Scope    string `json:"scope,omitempty"`
	jwt.RegisteredClaims
}

// RegisterClaims are stored in device-signed register_token JWTs for /v2/pilotauth.
type RegisterClaims struct {
	Register bool `json:"register"`
	jwt.RegisteredClaims
}

// PairClaims are stored in device-signed pair_token JWTs for /v2/pilotpair.
type PairClaims struct {
	Identity string `json:"identity"`
	Pair     bool   `json:"pair"`
	jwt.RegisteredClaims
}

// DeviceClaims are stored in device-signed auth JWTs (RS/ES).
type DeviceClaims struct {
	Identity string `json:"identity"`
	jwt.RegisteredClaims
}

// TokenService signs and verifies server HS512 JWTs and device RS/ES JWTs.
type TokenService struct {
	secret []byte
}

func NewTokenService(secret string) *TokenService {
	return &TokenService{secret: []byte(secret)}
}

func (s *TokenService) IssueUserSession(identity string, ttl time.Duration) (string, error) {
	return s.issueHS(identity, "", ttl)
}

func (s *TokenService) IssueScopedToken(identity, scope string, ttl time.Duration) (string, error) {
	if scope == "" {
		return "", errors.New("scope must be non-empty")
	}
	return s.issueHS(identity, scope, ttl)
}

func (s *TokenService) issueHS(identity, scope string, ttl time.Duration) (string, error) {
	now := time.Now().UTC()
	claims := ServerClaims{
		Identity: identity,
		Scope:    scope,
		RegisteredClaims: jwt.RegisteredClaims{
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
		},
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS512, claims).SignedString(s.secret)
}

// ParseUnverifiedHeader extracts the alg and identity claim without trusting the signature.
func (s *TokenService) ParseUnverifiedHeader(tokenStr string) (alg string, identity string, err error) {
	parser := jwt.NewParser()
	var claims DeviceClaims
	tok, _, err := parser.ParseUnverified(tokenStr, &claims)
	if err != nil {
		return "", "", err
	}
	return tok.Method.Alg(), claims.Identity, nil
}

// VerifyHS validates an HS256/HS384/HS512 token issued by this server.
func (s *TokenService) VerifyHS(tokenStr string) (*ServerClaims, error) {
	var claims ServerClaims
	tok, err := jwt.ParseWithClaims(tokenStr, &claims, func(t *jwt.Token) (any, error) {
		switch t.Method.Alg() {
		case jwt.SigningMethodHS256.Alg(), jwt.SigningMethodHS384.Alg(), jwt.SigningMethodHS512.Alg():
			return s.secret, nil
		default:
			return nil, fmt.Errorf("unexpected hmac alg: %s", t.Method.Alg())
		}
	}, jwt.WithValidMethods([]string{"HS256", "HS384", "HS512"}))
	if err != nil || !tok.Valid {
		return nil, fmt.Errorf("invalid server token: %w", err)
	}
	if claims.Identity == "" {
		return nil, errors.New("token missing identity")
	}
	return &claims, nil
}

// VerifyDeviceJWT verifies an RS/ES token signed by a device's PEM public key.
func (s *TokenService) VerifyDeviceJWT(tokenStr, publicKeyPEM string) (*DeviceClaims, error) {
	key, alg, err := parsePublicKeyForToken(tokenStr, publicKeyPEM)
	if err != nil {
		return nil, err
	}
	var claims DeviceClaims
	tok, err := jwt.ParseWithClaims(tokenStr, &claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != alg {
			return nil, errors.New("algorithm mismatch")
		}
		return key, nil
	}, jwt.WithValidMethods([]string{alg}))
	if err != nil || !tok.Valid {
		return nil, fmt.Errorf("invalid device token: %w", err)
	}
	return &claims, nil
}

// VerifyRegisterToken cryptographically verifies a /v2/pilotauth register_token and requires register=true.
func (s *TokenService) VerifyRegisterToken(tokenStr, publicKeyPEM string) error {
	key, alg, err := parsePublicKeyForToken(tokenStr, publicKeyPEM)
	if err != nil {
		return err
	}
	var claims RegisterClaims
	tok, err := jwt.ParseWithClaims(tokenStr, &claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != alg {
			return nil, errors.New("algorithm mismatch")
		}
		return key, nil
	}, jwt.WithValidMethods([]string{alg}))
	if err != nil || !tok.Valid || !claims.Register {
		return errors.New("invalid register_token")
	}
	return nil
}

// VerifyPairToken cryptographically verifies a /v2/pilotpair pair_token using a lookup callback.
func (s *TokenService) VerifyPairToken(tokenStr string, lookupPubKey func(dongleID string) (string, error)) (*PairClaims, error) {
	_, dongleID, err := s.ParseUnverifiedHeader(tokenStr)
	if err != nil || dongleID == "" {
		return nil, errors.New("invalid pair_token header")
	}
	pubPEM, err := lookupPubKey(dongleID)
	if err != nil {
		return nil, fmt.Errorf("device lookup failed: %w", err)
	}
	key, alg, err := parsePublicKeyForToken(tokenStr, pubPEM)
	if err != nil {
		return nil, err
	}
	var claims PairClaims
	tok, err := jwt.ParseWithClaims(tokenStr, &claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != alg {
			return nil, errors.New("algorithm mismatch")
		}
		return key, nil
	}, jwt.WithValidMethods([]string{alg}))
	if err != nil || !tok.Valid || !claims.Pair || claims.Identity != dongleID {
		return nil, errors.New("invalid pair_token")
	}
	return &claims, nil
}

func parsePublicKeyForToken(tokenStr, pubPEM string) (any, string, error) {
	parser := jwt.NewParser()
	tok, _, err := parser.ParseUnverified(tokenStr, jwt.MapClaims{})
	if err != nil {
		return nil, "", err
	}
	alg := tok.Method.Alg()
	block, _ := pem.Decode([]byte(pubPEM))
	if block == nil {
		return nil, "", errors.New("invalid PEM public key")
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		if rsaKey, rsaErr := x509.ParsePKCS1PublicKey(block.Bytes); rsaErr == nil {
			pubAny = rsaKey
		} else {
			return nil, "", fmt.Errorf("parse public key: %w", err)
		}
	}
	switch alg {
	case "RS256", "RS384", "RS512":
		if _, ok := pubAny.(*rsa.PublicKey); !ok {
			return nil, "", errors.New("expected RSA public key")
		}
		return pubAny, alg, nil
	case "ES256", "ES384":
		if _, ok := pubAny.(*ecdsa.PublicKey); !ok {
			return nil, "", errors.New("expected ECDSA public key")
		}
		return pubAny, alg, nil
	default:
		return nil, "", fmt.Errorf("disallowed device jwt alg: %s", alg)
	}
}

// ScopeAllowsPath strictly enforces path boundaries for scoped media/upload JWTs.
// Unscoped tokens (empty scope) are allowed everywhere (caller policies still apply).
func ScopeAllowsPath(scope, path string) bool {
	if scope == "" {
		return true
	}
	if target, ok := strings.CutPrefix(scope, "media:"); ok && target != "" {
		dongle, routeID, ok := strings.Cut(target, "|")
		if !ok || dongle == "" || routeID == "" {
			return false
		}
		if strings.HasPrefix(path, "/connectdata/"+dongle+"/"+routeID+"/") ||
			strings.HasPrefix(path, "/connectdata/download/"+dongle+"/"+routeID+"/") {
			return true
		}
		if path == "/v1/route/"+dongle+"|"+routeID+"/qcamera.m3u8" ||
			path == "/v1/route/"+dongle+"%7C"+routeID+"/qcamera.m3u8" ||
			path == "/v1/route/"+dongle+"%7c"+routeID+"/qcamera.m3u8" {
			return true
		}
		return false
	}
	if dongle, ok := strings.CutPrefix(scope, "upload:"); ok && dongle != "" {
		return strings.HasPrefix(path, "/connectincoming/"+dongle+"/")
	}
	return false
}

// GenerateDongleID matches openpilot's SHA-256(imei + imei2 + serial + public_key)[:16].
func GenerateDongleID(imei, imei2, serial, publicKey string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(imei))
	_, _ = h.Write([]byte(imei2))
	_, _ = h.Write([]byte(serial))
	_, _ = h.Write([]byte(publicKey))
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// GenerateTURNCredentials generates ephemeral coturn HMAC-SHA1 credentials.
func GenerateTURNCredentials(secret, userID string, ttl time.Duration) (username, credential string) {
	expiry := time.Now().UTC().Add(ttl).Unix()
	username = fmt.Sprintf("%d:%s", expiry, userID)
	mac := hmac.New(sha1.New, []byte(secret))
	_, _ = mac.Write([]byte(username))
	credential = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return username, credential
}
