package auth

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// slowLogto answers the first JWKS request at once and holds later ones
// until release is closed.
func slowLogto(t *testing.T) (f *fakeLogto, started chan struct{}, release func()) {
	t.Helper()
	f = newFakeLogto(t)
	target, err := url.Parse(f.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	backend := f.srv
	started = make(chan struct{}, 100)
	hold := make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(hold) }) }
	var n atomic.Int32
	proxy := httputil.NewSingleHostReverseProxy(target)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) > 1 {
			started <- struct{}{}
			<-hold
		}
		proxy.ServeHTTP(w, r)
	}))
	front := f.srv
	t.Cleanup(func() { release(); front.Close(); backend.Close() })
	return f, started, release
}

func age(f *fakeLogto, fetched time.Duration) {
	c := cacheFor(f.srv.URL + "/oidc/jwks")
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fetched = time.Now().Add(-fetched)
	c.attempted = time.Time{}
}

func wantFast(t *testing.T, h http.Handler, bearer string) {
	t.Helper()
	start := time.Now()
	if code := call(t, h, bearer); code != http.StatusNoContent {
		t.Fatalf("valid token: got %d", code)
	}
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Fatalf("valid token waited %s", d)
	}
}

func TestRefreshDoesNotBlockHeldKeys(t *testing.T) {
	resetCache()
	f, started, release := slowLogto(t)
	h := handlerFor(f)
	good, unknown := f.token(t, "k1"), f.token(t, "unknown-kid")
	if code := call(t, h, good); code != http.StatusNoContent {
		t.Fatalf("warm-up: got %d", code)
	}
	age(f, time.Minute)

	// Ten unknown kids share one request, which is still in flight here.
	codes := make(chan int, 10)
	for range 10 {
		go func() { codes <- call(t, h, unknown) }()
	}
	<-started
	wantFast(t, h, good)
	release()
	for range 10 {
		if code := <-codes; code != http.StatusUnauthorized {
			t.Errorf("unknown kid: got %d", code)
		}
	}
	if got := f.hits.Load(); got != 2 {
		t.Errorf("JWKS fetched %d times, want 2", got)
	}
}

func TestExpiredKeyServedWhileRefreshing(t *testing.T) {
	resetCache()
	f, started, _ := slowLogto(t)
	h := handlerFor(f)
	good := f.token(t, "k1")
	if code := call(t, h, good); code != http.StatusNoContent {
		t.Fatalf("warm-up: got %d", code)
	}
	age(f, jwksTTL+time.Minute)
	wantFast(t, h, good)
	<-started
}

func TestRemovedKeyRejectedAfterLongIdle(t *testing.T) {
	resetCache()
	f := newFakeLogto(t)
	h := handlerFor(f)
	if code := call(t, h, f.token(t, "k1")); code != http.StatusNoContent {
		t.Fatalf("warm-up: got %d", code)
	}
	// The endpoint no longer lists "old", which is still held from before.
	c := cacheFor(f.srv.URL + "/oidc/jwks")
	c.mu.Lock()
	c.keys["old"] = c.keys["k1"]
	c.mu.Unlock()
	age(f, jwksMaxStale+time.Minute)
	if code := call(t, h, f.token(t, "old")); code != http.StatusUnauthorized {
		t.Fatalf("removed key: got %d", code)
	}
}

func TestEndpointsDoNotShareKeys(t *testing.T) {
	resetCache()
	a, b := newFakeLogto(t), newFakeLogto(t)
	ha, hb := handlerFor(a), handlerFor(b)
	// Both endpoints publish a different key under the same kid.
	for range 2 {
		if code := call(t, ha, a.token(t, "k1")); code != http.StatusNoContent {
			t.Fatalf("endpoint a: got %d", code)
		}
		if code := call(t, hb, b.token(t, "k1")); code != http.StatusNoContent {
			t.Fatalf("endpoint b: got %d", code)
		}
	}
}
