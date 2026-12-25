package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestOptionalJWT(t *testing.T) {
	resetCache()
	f := newFakeLogto(t)
	other := newFakeLogto(t)
	sub := func(header string) string {
		t.Helper()
		got, reached := "", false
		h := OptionalJWT(JWTConfig{LogtoEndpoint: f.srv.URL, LogtoAPIResource: testAudience})(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got, reached = GetUserID(r.Context()), true }))
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if header != "" {
			req.Header.Set("Authorization", header)
		}
		h.ServeHTTP(httptest.NewRecorder(), req)
		if !reached {
			t.Fatal("request did not reach the handler")
		}
		return got
	}

	good := "Bearer " + f.token(t, "k1")
	for _, tt := range []struct{ name, header, want string }{
		{"valid", good, "user-1"},
		{"none", "", ""},
		{"not bearer", "Basic abc", ""},
		{"garbage", "Bearer garbage.token.value", ""},
		{"unknown kid", "Bearer " + f.token(t, "unknown-kid"), ""},
		{"other issuer", "Bearer " + other.token(t, "k1"), ""},
	} {
		if got := sub(tt.header); got != tt.want {
			t.Errorf("%s: sub = %q, want %q", tt.name, got, tt.want)
		}
	}

	// Expired cache and a failing endpoint: the held key still verifies.
	age(f, 2*time.Hour)
	f.status.Store(http.StatusTooManyRequests)
	if got := sub(good); got != "user-1" {
		t.Errorf("held key during outage: sub = %q", got)
	}
}
