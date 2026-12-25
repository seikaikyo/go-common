package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCORSOrigins(t *testing.T) {
	const site = "https://app.example.test"
	tests := []struct {
		name    string
		origins []string
		want    string
	}{
		{"nil list", nil, ""},
		{"only blanks", []string{"", " "}, ""},
		{"listed origin", []string{site}, site},
		{"listed origin with spaces", []string{" " + site + " "}, site},
		{"other origin", []string{"https://other.example.test"}, ""},
		{"explicit wildcard", []string{"*"}, "*"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reached := false
			h := CORS(tt.origins)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached = true
			}))

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Header.Set("Origin", site)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != tt.want {
				t.Errorf("GET allow origin = %q, want %q", got, tt.want)
			}
			if !reached {
				t.Error("request did not reach the handler")
			}

			req = httptest.NewRequest(http.MethodOptions, "/", nil)
			req.Header.Set("Origin", site)
			req.Header.Set("Access-Control-Request-Method", http.MethodPatch)
			rec = httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != tt.want {
				t.Errorf("preflight allow origin = %q, want %q", got, tt.want)
			}
		})
	}
}
