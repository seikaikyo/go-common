// Package auth provides Logto JWT authentication middleware.
package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/seikaikyo/go-common/response"
)

type contextKey string

const UserIDKey contextKey = "user_id"

// JWTConfig holds the Logto JWT validation parameters.
type JWTConfig struct {
	LogtoEndpoint    string
	LogtoAPIResource string
}

// jwksCache holds the keys of one JWKS endpoint. The mutex covers only the
// fields; requests to the endpoint run without it.
type jwksCache struct {
	mu        sync.Mutex
	keys      map[string]crypto.PublicKey
	fetched   time.Time
	attempted time.Time
	refresh   *jwksRefresh // nil when no request is in flight
}

// jwksRefresh is one request to the endpoint, shared by every caller that
// needs its result. err is set before done is closed.
type jwksRefresh struct {
	done chan struct{}
	err  error
}

const (
	jwksTTL = time.Hour
	// jwksMaxStale is how old a held key may be and still be used without
	// waiting for the refresh it triggers.
	jwksMaxStale = 2 * jwksTTL
	// jwksMinRefetch caps JWKS requests to one per interval, whatever the
	// tokens presented (unknown kid, expired cache or a failing Logto).
	jwksMinRefetch = time.Minute
	jwksMaxBytes   = 1 << 20
)

var jwksClient = &http.Client{Timeout: 10 * time.Second}

var (
	cachesMu sync.Mutex
	caches   = make(map[string]*jwksCache)
)

// cacheFor returns the cache of one endpoint, so two endpoints in the same
// process never share keys.
func cacheFor(jwksURL string) *jwksCache {
	cachesMu.Lock()
	defer cachesMu.Unlock()
	c, ok := caches[jwksURL]
	if !ok {
		c = &jwksCache{}
		caches[jwksURL] = c
	}
	return c
}

// RequireJWT validates Logto-issued JWT tokens (ES384 on Logto Cloud, RS256
// self-hosted) and answers 401 when the request carries no valid one.
func RequireJWT(cfg JWTConfig) func(http.Handler) http.Handler {
	verify := verifier(cfg)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sub, err := verify(r)
			if err != nil {
				response.Err(w, http.StatusUnauthorized, err.Error())
				return
			}
			next.ServeHTTP(w, withUserID(r, sub))
		})
	}
}

// OptionalJWT accepts the same tokens as RequireJWT but lets every request
// through: without a valid token the request is anonymous and GetUserID
// returns "".
func OptionalJWT(cfg JWTConfig) func(http.Handler) http.Handler {
	verify := verifier(cfg)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if sub, err := verify(r); err == nil {
				r = withUserID(r, sub)
			}
			next.ServeHTTP(w, r)
		})
	}
}

func withUserID(r *http.Request, sub string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), UserIDKey, sub))
}

// verifier returns a function that reads the subject from a request's bearer
// token. Its errors are safe to send to the client.
func verifier(cfg JWTConfig) func(*http.Request) (string, error) {
	jwksURL := strings.TrimRight(cfg.LogtoEndpoint, "/") + "/oidc/jwks"
	cache := cacheFor(jwksURL)
	parseOpts := []jwt.ParserOption{
		jwt.WithAudience(cfg.LogtoAPIResource),
		jwt.WithIssuer(strings.TrimRight(cfg.LogtoEndpoint, "/") + "/oidc"),
		// golang-jwt treats exp as optional; a token without it would never expire.
		jwt.WithExpirationRequired(),
	}
	keyFunc := func(t *jwt.Token) (any, error) {
		switch t.Method.(type) {
		case *jwt.SigningMethodRSA, *jwt.SigningMethodECDSA:
			// Logto Cloud signs with ES384 (EC P-384); self-hosted Logto may use RS256.
			// Accept both so this middleware works against either deployment.
		default:
			return nil, fmt.Errorf("unexpected signing method: %v", t.Header["alg"])
		}
		kid, _ := t.Header["kid"].(string)
		return cache.getKey(jwksURL, kid)
	}

	return func(r *http.Request) (string, error) {
		tokenStr, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			return "", errors.New("missing or invalid Authorization header")
		}
		// No refetch-and-retry here: an unknown kid already triggers a refetch
		// inside getKey, and refetching on any failure let every bad token
		// cost a request to Logto.
		token, err := jwt.Parse(tokenStr, keyFunc, parseOpts...)
		if err != nil || !token.Valid {
			return "", errors.New("invalid token")
		}
		claims, ok := token.Claims.(jwt.MapClaims)
		if !ok {
			return "", errors.New("invalid claims")
		}
		sub, _ := claims["sub"].(string)
		if sub == "" {
			return "", errors.New("missing sub claim")
		}
		return sub, nil
	}
}

// GetUserID extracts the authenticated user ID from request context.
func GetUserID(ctx context.Context) string {
	id, _ := ctx.Value(UserIDKey).(string)
	return id
}

func (c *jwksCache) getKey(jwksURL, kid string) (crypto.PublicKey, error) {
	c.mu.Lock()
	key, held := c.keys[kid]
	age := time.Since(c.fetched)
	if held && age < jwksTTL {
		c.mu.Unlock()
		return key, nil
	}
	if c.refresh == nil && time.Since(c.attempted) >= jwksMinRefetch {
		c.attempted = time.Now()
		c.refresh = &jwksRefresh{done: make(chan struct{})}
		go c.runRefresh(jwksURL, c.refresh)
	}
	refresh := c.refresh
	c.mu.Unlock()

	notFound := fmt.Errorf("kid %q not found in JWKS", kid)
	if refresh == nil || (held && age < jwksMaxStale) {
		if held {
			return key, nil
		}
		return nil, notFound
	}

	<-refresh.done
	// A failed refresh leaves the held keys in place, so users stay logged in
	// while the endpoint is down.
	c.mu.Lock()
	defer c.mu.Unlock()
	if key, ok := c.keys[kid]; ok {
		return key, nil
	}
	if refresh.err != nil {
		return nil, refresh.err
	}
	return nil, notFound
}

func (c *jwksCache) runRefresh(jwksURL string, r *jwksRefresh) {
	keys, err := fetchJWKS(jwksURL)

	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil {
		c.keys = keys
		c.fetched = time.Now()
	} else {
		slog.Warn("JWKS refresh failed", "error", err)
	}
	r.err = err
	c.refresh = nil
	close(r.done)
}

type jwksResponse struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func fetchJWKS(jwksURL string) (map[string]crypto.PublicKey, error) {
	resp, err := jwksClient.Get(jwksURL)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch JWKS: status %d", resp.StatusCode)
	}

	var jwks jwksResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, jwksMaxBytes)).Decode(&jwks); err != nil {
		return nil, fmt.Errorf("decode JWKS: %w", err)
	}

	newKeys := make(map[string]crypto.PublicKey)
	for _, k := range jwks.Keys {
		var (
			pub crypto.PublicKey
			err error
		)
		switch k.Kty {
		case "RSA":
			pub, err = parseRSAKey(k)
		case "EC":
			pub, err = parseECKey(k)
		default:
			slog.Warn("skip JWKS key with unsupported kty", "kid", k.Kid, "kty", k.Kty)
			continue
		}
		if err != nil {
			slog.Warn("skip JWKS key", "kid", k.Kid, "kty", k.Kty, "error", err)
			continue
		}
		newKeys[k.Kid] = pub
	}
	if len(newKeys) == 0 {
		return nil, fmt.Errorf("JWKS has no usable keys")
	}
	return newKeys, nil
}

func parseRSAKey(k jwkKey) (*rsa.PublicKey, error) {
	nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, err
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, err
	}
	return &rsa.PublicKey{
		N: new(big.Int).SetBytes(nBytes),
		E: int(new(big.Int).SetBytes(eBytes).Int64()),
	}, nil
}

func parseECKey(k jwkKey) (*ecdsa.PublicKey, error) {
	var curve elliptic.Curve
	switch k.Crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	case "P-521":
		curve = elliptic.P521()
	default:
		return nil, fmt.Errorf("unsupported EC curve: %q", k.Crv)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, fmt.Errorf("decode x: %w", err)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil {
		return nil, fmt.Errorf("decode y: %w", err)
	}
	return &ecdsa.PublicKey{
		Curve: curve,
		X:     new(big.Int).SetBytes(xBytes),
		Y:     new(big.Int).SetBytes(yBytes),
	}, nil
}
