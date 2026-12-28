package check

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kauricre/aegis/internal/wba"
)

func TestDownloadSlotsPerHost(t *testing.T) {
	for _, tc := range []struct {
		slots int
		share int64 // the slots that one host gets
	}{
		{0, 16}, // the default of 64 slots
		{1, 1},
		{2, 1},
		{3, 1},
		{4, 1},
		{7, 1},
		{8, 2},
	} {
		t.Run(strconv.Itoa(tc.slots), func(t *testing.T) {
			// The slow host has two ports, and it answers once release is called.
			var running, most atomic.Int64
			unblock := make(chan struct{})
			release := sync.OnceFunc(func() { close(unblock) })
			slow := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := running.Add(1)
				defer running.Add(-1)
				for seen := most.Load(); n > seen && !most.CompareAndSwap(seen, n); {
					seen = most.Load()
				}
				<-unblock
				// Downloads that run at once stay visible to each other.
				time.Sleep(5 * time.Millisecond)
				serveEmptyDirectory(w, r)
			})
			slowServers := []*httptest.Server{httptest.NewTLSServer(slow), httptest.NewTLSServer(slow)}
			other := httptest.NewTLSServer(http.HandlerFunc(serveEmptyDirectory))
			for _, srv := range append(slowServers, other) {
				t.Cleanup(srv.Close)
			}
			t.Cleanup(release)

			r := newTestResolver(t, wba.FetcherOptions{MaxConcurrentFetches: tc.slots, Timeout: time.Minute})
			const lookups = 20
			answers := make([]<-chan error, lookups)
			for i := range answers {
				answers[i] = resolveInBackground(t.Context(), r, lookupOf(t, fmt.Sprintf("%s/%d", slowServers[i%2].URL, i)))
			}
			waitFor(t, "the slow host to fill its share", func() bool { return running.Load() >= tc.share })
			// Any download beyond the share would start in this time.
			time.Sleep(100 * time.Millisecond)
			if n := running.Load(); n != tc.share {
				t.Errorf("%d downloads of the slow host run at once, want %d", n, tc.share)
			}

			if tc.share < int64(cap(r.Slots)) {
				where := lookupOf(t, strings.Replace(other.URL, "127.0.0.1", "localhost", 1)+"/keys")
				select {
				case err := <-resolveInBackground(t.Context(), r, where):
					if err != nil {
						t.Errorf("lookup on another host: %v", err)
					}
				case <-time.After(5 * time.Second):
					t.Error("a lookup on another host waits for the slow host")
				}
			}

			release()
			for i, answer := range answers {
				if err := <-answer; err != nil {
					t.Errorf("lookup %d on the slow host: %v", i, err)
				}
			}
			if n := most.Load(); n != tc.share {
				t.Errorf("at most %d downloads of the slow host ran at once, want %d", n, tc.share)
			}
			waitUntilIdle(t, r)
		})
	}
}

func TestAbandonedLookupsLeaveNothing(t *testing.T) {
	for _, tc := range []struct {
		name    string
		timeout time.Duration
		leave   bool // whether the clients disconnect
	}{
		{"the clients disconnect", time.Minute, true},
		{"the wait runs out", time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int64
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				serveEmptyDirectory(w, r)
			}))
			t.Cleanup(srv.Close)
			r := newTestResolver(t, wba.FetcherOptions{MaxConcurrentFetches: 4, Timeout: tc.timeout})
			release := fillDownloadSlots(t, r)

			// The host's share is one slot, so one of these lookups waits for a
			// slot and the other one for the share.
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			first := resolveInBackground(ctx, r, lookupOf(t, srv.URL+"/1"))
			second := resolveInBackground(ctx, r, lookupOf(t, srv.URL+"/2"))
			if tc.leave {
				waitFor(t, "both lookups", func() bool {
					r.mu.Lock()
					defer r.mu.Unlock()
					return len(r.lookups) == 2
				})
				cancel()
			}
			for _, answer := range []<-chan error{first, second} {
				select {
				case err := <-answer:
					if !errors.Is(err, wba.ErrFetchFailed) {
						t.Errorf("error = %v, want %v", err, wba.ErrFetchFailed)
					}
				case <-time.After(5 * time.Second):
					t.Fatal("a lookup still waits after 5s")
				}
			}

			release()
			waitUntilIdle(t, r)
			if n := requests.Load(); n != 0 {
				t.Errorf("the abandoned lookups sent %d requests, want 0", n)
			}
			if err := <-resolveInBackground(t.Context(), r, lookupOf(t, srv.URL+"/1")); err != nil {
				t.Errorf("a new lookup of the same key directory: %v", err)
			}
			waitUntilIdle(t, r)
		})
	}
}

func TestLookupKeepsItsPlaceForLaterRequests(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		serveEmptyDirectory(w, r)
	}))
	t.Cleanup(srv.Close)
	r := newTestResolver(t, wba.FetcherOptions{MaxConcurrentFetches: 1, Timeout: 2 * time.Second})
	release := fillDownloadSlots(t, r)

	shared, other := lookupOf(t, srv.URL+"/shared"), lookupOf(t, srv.URL+"/other")
	first := resolveInBackground(t.Context(), r, shared)
	time.Sleep(time.Second)
	answers := []<-chan error{resolveInBackground(t.Context(), r, other), resolveInBackground(t.Context(), r, shared)}

	select {
	case err := <-first:
		if !errors.Is(err, wba.ErrFetchFailed) {
			t.Errorf("error of the first request = %v, want %v", err, wba.ErrFetchFailed)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the first request still waits after 5s")
	}
	release()
	for _, answer := range answers {
		if err := <-answer; err != nil {
			t.Errorf("a later request: %v", err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"/shared", "/other"}; !slices.Equal(paths, want) {
		t.Errorf("downloads = %q, want %q", paths, want)
	}
}

func TestStartedLookupOutlastsTheWait(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(1200 * time.Millisecond)
		serveEmptyDirectory(w, r)
	}))
	t.Cleanup(srv.Close)
	r := newTestResolver(t, wba.FetcherOptions{MaxConcurrentFetches: 1, Timeout: 2 * time.Second})
	release := fillDownloadSlots(t, r)

	start := time.Now()
	answer := resolveInBackground(t.Context(), r, lookupOf(t, srv.URL+"/keys"))
	time.Sleep(1200 * time.Millisecond)
	release()
	if err := <-answer; err != nil {
		t.Errorf("error = %v, want none", err)
	}
	if took := time.Since(start); took < 2*time.Second {
		t.Errorf("the lookup took %s, which does not outlast the wait of 2s", took)
	}
}

func TestKeyResolverDefaults(t *testing.T) {
	for _, unset := range []int{0, -1} {
		r := NewKeyResolver(wba.FetcherOptions{MaxConcurrentFetches: unset, Timeout: time.Duration(unset)})
		if n := cap(r.Slots); n != wba.DefaultMaxConcurrentFetches {
			t.Errorf("slots with MaxConcurrentFetches %d = %d, want %d", unset, n, wba.DefaultMaxConcurrentFetches)
		}
		if r.timeout != wba.DefaultFetchTimeout {
			t.Errorf("wait with Timeout %d = %s, want %s", unset, r.timeout, wba.DefaultFetchTimeout)
		}
	}
}

func TestAnswersWithoutDownloadSlot(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/failing" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		serveEmptyDirectory(w, r)
	}))
	t.Cleanup(srv.Close)
	r := newTestResolver(t, wba.FetcherOptions{
		AllowedHosts: []string{srv.Listener.Addr().String()},
		Timeout:      time.Minute,
	})
	fresh, failing := lookupOf(t, srv.URL+"/fresh"), lookupOf(t, srv.URL+"/failing")
	for _, where := range []wba.Lookup{fresh, failing} {
		<-resolveInBackground(t.Context(), r, where)
	}
	fillDownloadSlots(t, r)

	for _, tc := range []struct {
		name  string
		where wba.Lookup
		want  error
	}{
		{"fresh key directory", fresh, nil},
		{"waiting after a failure", failing, wba.ErrFetchFailed},
		{"host not in allowed_hosts", lookupOf(t, "https://example.com/keys"), wba.ErrFetchRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			select {
			case err := <-resolveInBackground(t.Context(), r, tc.where):
				if !errors.Is(err, tc.want) {
					t.Errorf("error = %v, want %v", err, tc.want)
				}
			case <-time.After(5 * time.Second):
				t.Error("the lookup waits for a slot")
			}
		})
	}
}

func TestPanicInALookupCostsThatLookupOnly(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(serveEmptyDirectory))
	t.Cleanup(srv.Close)
	var panicked atomic.Bool
	r := newTestResolver(t, wba.FetcherOptions{Now: func() time.Time {
		if !panicked.Swap(true) {
			panic("clock")
		}
		return time.Now()
	}})
	where := lookupOf(t, srv.URL+"/keys")
	func() {
		defer func() {
			if v := recover(); v != "clock" {
				t.Errorf("the first lookup panicked with %v, want the panic of the clock", v)
			}
		}()
		_, _, _ = r.Resolve(t.Context(), where)
	}()

	select {
	case err := <-resolveInBackground(t.Context(), r, where):
		if err != nil {
			t.Errorf("the lookup after the panic: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the lookup after the panic still waits after 5s")
	}
	waitUntilIdle(t, r)
}

// fillDownloadSlots takes every slot of r until release is called or the test
// ends. Unlike a download, which fetch_timeout ends, it can hold them for any
// time.
func fillDownloadSlots(t *testing.T, r *KeyResolver) (release func()) {
	t.Helper()
	for range cap(r.Slots) {
		r.Slots <- struct{}{}
	}
	release = sync.OnceFunc(func() {
		for range cap(r.Slots) {
			<-r.Slots
		}
	})
	t.Cleanup(release)
	return release
}

// newTestResolver returns a key resolver with opts that also reaches the local
// key directory servers. It checks their certificate for a name of its own, so
// a URL can name them as localhost, which the certificate does not cover.
func newTestResolver(t *testing.T, opts wba.FetcherOptions) *KeyResolver {
	t.Helper()
	// Every httptest TLS server uses the same certificate.
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	opts.AllowPrivateAddresses = true
	opts.TLSConfig = &tls.Config{RootCAs: pool, ServerName: "example.com"}
	return NewKeyResolver(opts)
}

func lookupOf(t *testing.T, rawURL string) wba.Lookup {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	return wba.Lookup{URLs: []*url.URL{u}}
}

// resolveInBackground runs the lookup from another goroutine and returns a
// channel that receives its error.
func resolveInBackground(ctx context.Context, r *KeyResolver, where wba.Lookup) <-chan error {
	answered := make(chan error, 1)
	go func() {
		_, _, err := r.Resolve(ctx, where)
		answered <- err
	}()
	return answered
}

// serveEmptyDirectory answers with a JWK Set without keys, which is a valid key
// directory at any path but the well-known one.
func serveEmptyDirectory(w http.ResponseWriter, _ *http.Request) {
	_, _ = io.WriteString(w, `{"keys":[]}`)
}

// waitUntilIdle waits until no lookup and no host of r is left and every slot
// is free.
func waitUntilIdle(t *testing.T, r *KeyResolver) {
	t.Helper()
	waitFor(t, "every lookup to end", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return len(r.lookups) == 0 && len(r.hosts) == 0 && len(r.Slots) == 0
	})
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !done() {
		if time.Now().After(deadline) {
			t.Fatalf("waited 10s for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
