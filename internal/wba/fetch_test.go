// Copied from github.com/TecharoHQ/samesame v1.0.0 (fetch_test.go), AGPL-3.0, and modified for Aegis from 2026-12-21.

package wba

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/TecharoHQ/samesame"
)

// resolve runs the lookup that fetches only u.
func resolve(ctx context.Context, f *Fetcher, u *url.URL) (*Directory, error) {
	dir, _, err := f.Resolve(ctx, Lookup{URLs: []*url.URL{u}})
	return dir, err
}

// testDirectoryServer serves a switchable handler over TLS and counts
// requests.
type testDirectoryServer struct {
	srv      *httptest.Server
	hits     atomic.Int64
	mu       sync.Mutex
	handler  http.Handler
	lastReqs []*http.Request
}

func newTestDirectoryServer(t *testing.T, h http.Handler) *testDirectoryServer {
	t.Helper()

	s := &testDirectoryServer{handler: h}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		s.mu.Lock()
		h := s.handler
		s.lastReqs = append(s.lastReqs, r.Clone(r.Context()))
		s.mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *testDirectoryServer) set(h http.Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handler = h
}

func (s *testDirectoryServer) lastRequest() *http.Request {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastReqs[len(s.lastReqs)-1]
}

func (s *testDirectoryServer) identifier(t *testing.T) *url.URL {
	t.Helper()
	u, err := url.Parse(s.srv.URL + WellKnownPath)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// fetcherFor returns a Fetcher that trusts srv's certificate and may dial
// loopback, with a controllable clock.
func fetcherFor(t *testing.T, srv *testDirectoryServer, opts FetcherOptions, now *atomic.Pointer[time.Time]) *Fetcher {
	t.Helper()

	pool := x509.NewCertPool()
	pool.AddCert(srv.srv.Certificate())
	opts.TLSConfig = &tls.Config{RootCAs: pool}
	opts.AllowPrivateAddresses = true
	if now != nil {
		opts.Now = func() time.Time { return *now.Load() }
	}
	return NewFetcher(opts)
}

// mustDirectoryHandler returns a directory handler for keys. Test servers
// get random ports, so it builds a real NewDirectoryHandler for each
// request's authority on first use, with Authorities set to exactly that
// host.
func mustDirectoryHandler(t *testing.T, keys ...crypto.Signer) http.Handler {
	t.Helper()

	// Fail fast on bad keys.
	if _, err := samesame.NewDirectoryHandler(keys, samesame.DirectoryHandlerOptions{Authorities: []string{"check.test"}}); err != nil {
		t.Fatalf("NewDirectoryHandler: %v", err)
	}

	var (
		mu       sync.Mutex
		handlers = map[string]http.Handler{}
	)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		h, ok := handlers[r.Host]
		if !ok {
			var err error
			h, err = samesame.NewDirectoryHandler(keys, samesame.DirectoryHandlerOptions{Authorities: []string{r.Host}})
			if err != nil {
				mu.Unlock()
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			handlers[r.Host] = h
		}
		mu.Unlock()
		h.ServeHTTP(w, r)
	})
}

func status(code int) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
	})
}

func TestFetcherCaching(t *testing.T) {
	t.Parallel()

	key, next := mustGenerate(t, "ed25519"), mustGenerate(t, "ed25519")
	keyID, nextID := mustThumbprint(t, key.Public()), mustThumbprint(t, next.Public())

	srv := newTestDirectoryServer(t, mustDirectoryHandler(t, key))
	var now atomic.Pointer[time.Time]
	start := time.Now()
	now.Store(&start)
	advance := func(d time.Duration) {
		n := now.Load().Add(d)
		now.Store(&n)
	}

	f := fetcherFor(t, srv, FetcherOptions{}, &now)
	id := srv.identifier(t)
	ctx := context.Background()

	resolveHas := func(wantID string) {
		t.Helper()
		dir, err := resolve(ctx, f, id)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if _, ok := dir.Key(wantID, *now.Load()); !ok {
			t.Fatalf("directory does not have %s: %+v", wantID, dir.Keys)
		}
	}
	wantHits := func(n int64) {
		t.Helper()
		if got := srv.hits.Load(); got != n {
			t.Fatalf("want %d fetches, got %d", n, got)
		}
	}

	resolveHas(keyID)
	wantHits(1)

	// Fresh for max-age=3600: no refetch.
	advance(30 * time.Minute)
	resolveHas(keyID)
	wantHits(1)

	// Stale: revalidated with If-None-Match and a 304.
	advance(time.Hour)
	resolveHas(keyID)
	wantHits(2)
	if srv.lastRequest().Header.Get("If-None-Match") == "" {
		t.Error("revalidation did not send If-None-Match")
	}

	// Stale and the server is down: the cached directory is kept
	// (Section 6.10), and the failure is not retried immediately.
	advance(2 * time.Hour)
	srv.set(status(http.StatusServiceUnavailable))
	resolveHas(keyID)
	wantHits(3)
	resolveHas(keyID)
	wantHits(3)

	// Back up with a rotated directory: the new one replaces the old,
	// even though it drops the old key.
	advance(MaxNegativeTTL + time.Second)
	srv.set(mustDirectoryHandler(t, next))
	resolveHas(nextID)
	wantHits(4)
	dir, _ := resolve(ctx, f, id)
	if _, ok := dir.Key(keyID, *now.Load()); ok {
		t.Error("rotated-out key is still served")
	}
}

// An origin's lookup asks the well-known path, then the origin itself after a
// 404. The cache holds the outcome of both requests under the lookup, so a
// fresh lookup asks neither again, and a failed one keeps the directory and
// identifier it had.
func TestFetcherTwoStepLookup(t *testing.T) {
	t.Parallel()

	key, next := mustGenerate(t, "ed25519"), mustGenerate(t, "ed25519")
	keyID, nextID := mustThumbprint(t, key.Public()), mustThumbprint(t, next.Public())
	var wellKnown, atOrigin atomic.Pointer[http.Handler]
	notFound := http.Handler(http.NotFoundHandler())
	wellKnown.Store(&notFound)
	jwks := jwkSetHandler(t, key, "application/jwk-set+json")
	atOrigin.Store(&jwks)
	srv := newTestDirectoryServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == WellKnownPath {
			(*wellKnown.Load()).ServeHTTP(w, r)
			return
		}
		(*atOrigin.Load()).ServeHTTP(w, r)
	}))
	var now atomic.Pointer[time.Time]
	start := time.Now()
	now.Store(&start)
	advance := func(d time.Duration) {
		n := now.Load().Add(d)
		now.Store(&n)
	}
	f := fetcherFor(t, srv, FetcherOptions{}, &now)

	origin, err := url.Parse(srv.srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	lookup := Lookup{URLs: []*url.URL{{Scheme: "https", Host: origin.Host, Path: WellKnownPath}, origin}}
	// resolveFrom checks that the lookup finds a directory with exactly the key
	// wantKeyID, from wantID, after wantHits requests in all.
	resolveFrom := func(wantKeyID, wantID string, wantHits int64) {
		t.Helper()
		dir, id, err := f.Resolve(context.Background(), lookup)
		if err != nil {
			t.Fatalf("Resolve: %v", err)
		}
		if len(dir.Keys) != 1 || dir.Keys[0].ID != wantKeyID {
			t.Errorf("directory: want only %s, got %+v", wantKeyID, dir.Keys)
		}
		if id.String() != wantID {
			t.Errorf("identifier: want %s, got %s", wantID, id)
		}
		if got := srv.hits.Load(); got != wantHits {
			t.Fatalf("want %d requests, got %d", wantHits, got)
		}
	}

	resolveFrom(keyID, srv.srv.URL, 2)
	resolveFrom(keyID, srv.srv.URL, 2)

	// Stale, and the well-known path now fails with 500, which is no reason
	// to ask the origin. The directory and identifier from before stay.
	advance(2 * time.Hour)
	failing := http.Handler(status(http.StatusInternalServerError))
	wellKnown.Store(&failing)
	resolveFrom(keyID, srv.srv.URL, 3)
	resolveFrom(keyID, srv.srv.URL, 3)

	// Once the well-known directory exists, it replaces the origin's.
	advance(MaxNegativeTTL + time.Second)
	directory := mustDirectoryHandler(t, key)
	wellKnown.Store(&directory)
	resolveFrom(keyID, srv.srv.URL+WellKnownPath, 4)

	// Once it is gone again, the origin's directory replaces it, and the
	// identifier moves with the directory.
	advance(2 * time.Hour)
	wellKnown.Store(&notFound)
	nextJWKS := jwkSetHandler(t, next, "application/jwk-set+json")
	atOrigin.Store(&nextJWKS)
	resolveFrom(nextID, srv.srv.URL, 6)
}

// Away from the well-known path, a JWK Set needs no particular media type and
// its kids are labels, so a key whose kid is not its thumbprint is kept.
func TestFetcherJWKSetURL(t *testing.T) {
	t.Parallel()

	key := mustGenerate(t, "ed25519")
	srv := newTestDirectoryServer(t, jwkSetHandler(t, key, "text/plain"))
	f := fetcherFor(t, srv, FetcherOptions{}, nil)
	u, err := url.Parse(srv.srv.URL + "/keys/jwks.json?v=2")
	if err != nil {
		t.Fatal(err)
	}

	dir, id, err := f.Resolve(context.Background(), Lookup{URLs: []*url.URL{u}})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if _, ok := dir.Key(mustThumbprint(t, key.Public()), time.Now()); !ok {
		t.Errorf("key with an operator kid was dropped: %v", dir.Invalid)
	}
	if want := srv.srv.URL + "/keys/jwks.json"; id.String() != want {
		t.Errorf("identifier: want %s, got %s", want, id)
	}
	if got := srv.lastRequest().URL.RequestURI(); got != "/keys/jwks.json?v=2" {
		t.Errorf("request: want /keys/jwks.json?v=2, got %s", got)
	}
}

// A path that only decodes to the well-known path is fetched with its escape,
// so it names another resource and gets the rules of a JWK Set URL.
func TestFetcherEscapedWellKnownPath(t *testing.T) {
	t.Parallel()

	key := mustGenerate(t, "ed25519")
	srv := newTestDirectoryServer(t, jwkSetHandler(t, key, "application/jwk-set+json"))
	f := fetcherFor(t, srv, FetcherOptions{}, nil)
	const escaped = "/.well-known%2Fhttp-message-signatures-directory"
	u, err := url.Parse(srv.srv.URL + escaped)
	if err != nil {
		t.Fatal(err)
	}

	dir, id, err := f.Resolve(context.Background(), Lookup{URLs: []*url.URL{u}})
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if _, ok := dir.Key(mustThumbprint(t, key.Public()), time.Now()); !ok {
		t.Errorf("key with an operator kid was dropped: %v", dir.Invalid)
	}
	if want := srv.srv.URL + escaped; id.String() != want {
		t.Errorf("identifier: want %s, got %s", want, id)
	}
	if got := srv.lastRequest().URL.EscapedPath(); got != escaped {
		t.Errorf("request: want %s, got %s", escaped, got)
	}

	// The same JWK Set at the well-known path itself is refused.
	if _, err := resolve(context.Background(), f, srv.identifier(t)); !errors.Is(err, ErrNotADirectory) {
		t.Errorf("well-known path: want %v, got %v", ErrNotADirectory, err)
	}
}

// A fetch at the well-known path asks for a key directory only. Any other
// fetch, the origin of an origin-only lookup included, asks for a JWK Set, so a
// server that negotiates content does not answer 406.
func TestFetcherAccept(t *testing.T) {
	t.Parallel()

	key := mustGenerate(t, "ed25519")
	keyID := mustThumbprint(t, key.Public())
	jwks := jwkSetHandler(t, key, "application/jwk-set+json")
	const jwkSetAccept = "application/jwk-set+json, application/json;q=0.9, */*;q=0.8"

	for _, tt := range []struct {
		name      string
		wellKnown http.Handler // serves the well-known path
		paths     []string     // the lookup's URLs, as paths on the server
		want      []string     // the Accept header of each request
	}{
		{
			name:      "JWK Set URL",
			wellKnown: http.NotFoundHandler(),
			paths:     []string{"/keys/jwks.json"},
			want:      []string{jwkSetAccept},
		},
		{
			name:      "well-known URL",
			wellKnown: mustDirectoryHandler(t, key),
			paths:     []string{WellKnownPath},
			want:      []string{MediaTypeDirectory},
		},
		{
			name:      "origin without a well-known directory",
			wellKnown: http.NotFoundHandler(),
			paths:     []string{WellKnownPath, ""},
			want:      []string{MediaTypeDirectory, jwkSetAccept},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			srv := newTestDirectoryServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == WellKnownPath:
					tt.wellKnown.ServeHTTP(w, r)
				case !strings.Contains(r.Header.Get("Accept"), "application/jwk-set+json"):
					w.WriteHeader(http.StatusNotAcceptable)
				default:
					jwks.ServeHTTP(w, r)
				}
			}))
			f := fetcherFor(t, srv, FetcherOptions{}, nil)
			var lookup Lookup
			for _, p := range tt.paths {
				u, err := url.Parse(srv.srv.URL + p)
				if err != nil {
					t.Fatal(err)
				}
				lookup.URLs = append(lookup.URLs, u)
			}

			dir, _, err := f.Resolve(context.Background(), lookup)
			if err != nil {
				t.Errorf("Resolve: %v", err)
			} else if _, ok := dir.Key(keyID, time.Now()); !ok {
				t.Errorf("directory does not have %s: %v", keyID, dir.Invalid)
			}

			srv.mu.Lock()
			defer srv.mu.Unlock()
			var got []string
			for _, r := range srv.lastReqs {
				got = append(got, r.Header.Get("Accept"))
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("Accept:\nwant %q\ngot  %q", tt.want, got)
			}
		})
	}
}

func TestFetcherNegativeCache(t *testing.T) {
	t.Parallel()

	srv := newTestDirectoryServer(t, status(http.StatusInternalServerError))
	var now atomic.Pointer[time.Time]
	start := time.Now()
	now.Store(&start)

	f := fetcherFor(t, srv, FetcherOptions{NegativeTTL: 10 * time.Second}, &now)
	id := srv.identifier(t)

	for range 3 {
		if _, err := resolve(context.Background(), f, id); !errors.Is(err, ErrFetchFailed) {
			t.Fatalf("want %v, got %v", ErrFetchFailed, err)
		}
	}
	if got := srv.hits.Load(); got != 1 {
		t.Fatalf("failure was not negatively cached: %d fetches", got)
	}

	later := start.Add(MaxNegativeTTL + time.Second)
	now.Store(&later)
	srv.set(mustDirectoryHandler(t, mustGenerate(t, "ed25519")))
	if _, err := resolve(context.Background(), f, id); err != nil {
		t.Fatalf("after backoff: %v", err)
	}
}

func TestFetcherCached(t *testing.T) {
	t.Parallel()

	good := mustDirectoryHandler(t, mustGenerate(t, "ed25519"))
	srv := newTestDirectoryServer(t, good)
	var now atomic.Pointer[time.Time]
	start := time.Now()
	now.Store(&start)
	advance := func(d time.Duration) {
		n := now.Load().Add(d)
		now.Store(&n)
	}

	id := srv.identifier(t)
	f := fetcherFor(t, srv, FetcherOptions{AllowedHosts: []string{id.Host}}, &now)
	at := func(rawURL string) Lookup {
		t.Helper()
		u, err := url.Parse(rawURL)
		if err != nil {
			t.Fatal(err)
		}
		return Lookup{URLs: []*url.URL{u}}
	}
	directory, failing := at(id.String()), at(srv.srv.URL+"/failing")
	download := func(lookup Lookup, h http.Handler) {
		srv.set(h)
		_, _, _ = f.Resolve(context.Background(), lookup)
	}

	for _, step := range []struct {
		name   string
		before func()
		lookup Lookup
		dir    bool
		final  bool
		err    error
	}{
		{name: "nothing cached", lookup: directory},
		{name: "not https", lookup: at("http://" + id.Host), final: true, err: ErrFetchRefused},
		{name: "host not allowed", lookup: at("https://bot.test"), final: true, err: ErrFetchRefused},
		{
			name:   "fresh directory",
			before: func() { download(directory, good) },
			lookup: directory, dir: true, final: true,
		},
		{
			name:   "stale directory",
			before: func() { advance(2 * time.Hour) },
			lookup: directory, dir: true,
		},
		{
			name:   "stale directory waiting after a failure",
			before: func() { download(directory, status(http.StatusInternalServerError)) },
			lookup: directory, dir: true, final: true,
		},
		{
			name:   "stale directory after that wait",
			before: func() { advance(MaxNegativeTTL + time.Second) },
			lookup: directory, dir: true,
		},
		{
			name:   "no directory and waiting after a failure",
			before: func() { download(failing, status(http.StatusInternalServerError)) },
			lookup: failing, final: true, err: ErrFetchFailed,
		},
		{
			name:   "no directory after that wait",
			before: func() { advance(MaxNegativeTTL + time.Second) },
			lookup: failing,
		},
	} {
		if step.before != nil {
			step.before()
		}
		srv.set(good)
		hits := srv.hits.Load()
		dir, identifier, final, err := f.Cached(step.lookup)
		if (dir != nil) != step.dir || (identifier != nil) != step.dir {
			t.Errorf("%s: want a directory and identifier: %t, got %v and %v", step.name, step.dir, dir, identifier)
		}
		if identifier != nil && identifier.String() != id.String() {
			t.Errorf("%s: want identifier %s, got %s", step.name, id, identifier)
		}
		if final != step.final {
			t.Errorf("%s: want final %t, got %t", step.name, step.final, final)
		}
		if !errors.Is(err, step.err) {
			t.Errorf("%s: want %v, got %v", step.name, step.err, err)
		}
		if !step.final {
			if got := srv.hits.Load(); got != hits {
				t.Errorf("%s: want no download, got %d", step.name, got-hits)
			}
			continue
		}

		resolvedDir, _, resolvedErr := f.Resolve(context.Background(), step.lookup)
		if resolvedDir != dir || fmt.Sprint(resolvedErr) != fmt.Sprint(err) {
			t.Errorf("%s: Resolve returned %v and %v, Cached %v and %v", step.name, resolvedDir, resolvedErr, dir, err)
		}
		if got := srv.hits.Load(); got != hits {
			t.Errorf("%s: want no download, got %d", step.name, got-hits)
		}
	}
}

func TestFetcherFailures(t *testing.T) {
	t.Parallel()

	key := mustGenerate(t, "ed25519")
	good := mustDirectoryHandler(t, key)

	for _, tt := range []struct {
		name    string
		handler http.Handler
		opts    FetcherOptions
		err     error
	}{
		{
			name: "redirect is not followed",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == WellKnownPath {
					http.Redirect(w, r, "/elsewhere", http.StatusFound)
					return
				}
				good.ServeHTTP(w, r)
			}),
			err: ErrFetchFailed,
		},
		{
			name:    "not found",
			handler: status(http.StatusNotFound),
			err:     ErrFetchFailed,
		},
		{
			name: "wrong content type",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"keys":[]}`)
			}),
			err: ErrNotADirectory,
		},
		{
			name:    "too large",
			handler: good,
			opts:    FetcherOptions{MaxBodySize: 10},
			err:     ErrDirectoryTooBig,
		},
		{
			name: "malformed directory",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", MediaTypeDirectory)
				_, _ = io.WriteString(w, `{"keys":`)
			}),
			err: ErrMalformedDirectory,
		},
		{
			name: "too slow",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-time.After(2 * time.Second):
				case <-r.Context().Done():
				}
			}),
			opts: FetcherOptions{Timeout: 100 * time.Millisecond},
			err:  ErrFetchFailed,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			srv := newTestDirectoryServer(t, tt.handler)
			f := fetcherFor(t, srv, tt.opts, nil)

			_, err := resolve(context.Background(), f, srv.identifier(t))
			if !errors.Is(err, tt.err) {
				t.Logf("want: %v", tt.err)
				t.Logf("got:  %v", err)
				t.Error("got wrong error")
			}
		})
	}
}

func TestFetcherRefusals(t *testing.T) {
	t.Parallel()

	srv := newTestDirectoryServer(t, mustDirectoryHandler(t, mustGenerate(t, "ed25519")))
	pool := x509.NewCertPool()
	pool.AddCert(srv.srv.Certificate())

	for _, tt := range []struct {
		name string
		opts FetcherOptions
		id   string
		err  error
	}{
		{
			// httptest listens on loopback, which the default dialer
			// refuses (Section 6.7).
			name: "loopback blocked by default",
			opts: FetcherOptions{TLSConfig: &tls.Config{RootCAs: pool}},
			id:   srv.srv.URL + WellKnownPath,
			err:  ErrBlockedAddress,
		},
		{
			name: "plain http",
			opts: FetcherOptions{AllowPrivateAddresses: true},
			id:   "http://bot.test" + WellKnownPath,
			err:  ErrFetchRefused,
		},
		{
			name: "host not in allow-list",
			opts: FetcherOptions{AllowPrivateAddresses: true, AllowedHosts: []string{"bot.test"}},
			id:   srv.srv.URL + WellKnownPath,
			err:  ErrFetchRefused,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			u, err := url.Parse(tt.id)
			if err != nil {
				t.Fatal(err)
			}
			_, err = resolve(context.Background(), NewFetcher(tt.opts), u)
			if !errors.Is(err, tt.err) {
				t.Logf("want: %v", tt.err)
				t.Logf("got:  %v", err)
				t.Error("got wrong error")
			}
		})
	}
}

func TestFetcherVerifyDirectorySignatures(t *testing.T) {
	t.Parallel()

	key := mustGenerate(t, "ed25519")
	keyID := mustThumbprint(t, key.Public())
	good := mustDirectoryHandler(t, key)

	for _, tt := range []struct {
		name     string
		handler  http.Handler
		wantKeys int
	}{
		{name: "signed by the handler", handler: good, wantKeys: 1},
		{
			name: "signatures stripped",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rec := httptest.NewRecorder()
				good.ServeHTTP(rec, r)
				for k, v := range rec.Header() {
					if k != "Signature" && k != "Signature-Input" {
						w.Header()[k] = v
					}
				}
				_, _ = w.Write(rec.Body.Bytes())
			}),
		},
		{
			name: "body changed after signing",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rec := httptest.NewRecorder()
				good.ServeHTTP(rec, r)
				maps.Copy(w.Header(), rec.Header())
				w.Header().Del("Content-Length")
				_, _ = w.Write([]byte(strings.Replace(rec.Body.String(), `"keys":[`, `"keys":[`+`{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},`, 1)))
			}),
		},
		{
			name: "signed by another key",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Serve key's directory with signatures made by a
				// different key that claims key's keyid.
				rec := httptest.NewRecorder()
				good.ServeHTTP(rec, r)
				forged := httptest.NewRecorder()
				mustDirectoryHandler(t, mustGenerate(t, "ed25519")).ServeHTTP(forged, r)
				maps.Copy(w.Header(), rec.Header())
				w.Header()["Signature"] = forged.Header()["Signature"]
				_, _ = w.Write(rec.Body.Bytes())
			}),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			srv := newTestDirectoryServer(t, tt.handler)
			f := fetcherFor(t, srv, FetcherOptions{VerifyDirectorySignatures: true}, nil)

			dir, err := resolve(context.Background(), f, srv.identifier(t))
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if len(dir.Keys) != tt.wantKeys {
				t.Fatalf("want %d keys, got %d", tt.wantKeys, len(dir.Keys))
			}
			if dir.Invalid != nil {
				t.Errorf("want no key errors, got %v", dir.Invalid)
			}
			if tt.wantKeys == 1 && dir.Keys[0].ID != keyID {
				t.Errorf("wrong key %s", dir.Keys[0].ID)
			}
		})
	}
}

// Appendix B.1: a directory response signature created in the future MUST
// be rejected. httpsign cannot sign with a future created, so the signature
// base is built by hand.
func TestDirectorySignatureCreatedInFuture(t *testing.T) {
	t.Parallel()

	_, priv := loadEd25519(t)
	const (
		body   = `{"keys":[` + testEd25519JWK + `]}`
		digest = "sha-256=:CADMT2aBdV/rqQr/NIru64ERQkCobVvllA4V0fLFDu0=:"
	)
	now := time.Now()

	for _, tt := range []struct {
		name     string
		created  time.Time
		wantKeys int
	}{
		{name: "created in the past", created: now.Add(-time.Hour), wantKeys: 1},
		{name: "created in the future", created: now.Add(time.Hour), wantKeys: 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			params := fmt.Sprintf(`("@authority";req "content-digest");created=%d;expires=%d;keyid="%s";tag="%s"`,
				tt.created.Unix(), now.Add(48*time.Hour).Unix(), testEd25519KeyID, TagDirectory)
			base := "\"@authority\";req: signature-agent.test\n" +
				"\"content-digest\": " + digest + "\n" +
				"\"@signature-params\": " + params
			sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(base)))

			req := httptest.NewRequest(http.MethodGet, "https://signature-agent.test"+WellKnownPath, nil)
			resp := &http.Response{
				StatusCode: http.StatusOK,
				Header: http.Header{
					"Content-Type":    {MediaTypeDirectory},
					"Content-Digest":  {digest},
					"Signature-Input": {"binding=" + params},
					"Signature":       {"binding=:" + sig + ":"},
				},
				Body:    io.NopCloser(strings.NewReader(body)),
				Request: req,
			}

			dir, err := ParseDirectory([]byte(body), DirectoryOptions{AllowTestKeys: true})
			if err != nil {
				t.Fatalf("ParseDirectory: %v", err)
			}

			NewFetcher(FetcherOptions{}).dropUnboundKeys(dir, resp, req, []byte(body))
			if len(dir.Keys) != tt.wantKeys {
				t.Errorf("want %d keys, got %d: %v", tt.wantKeys, len(dir.Keys), dir.Invalid)
			}
			if tt.wantKeys == 0 && !errors.Is(errors.Join(dir.Invalid...), ErrDirectoryUnbound) {
				t.Errorf("dropped key not reported as unbound: %v", dir.Invalid)
			}
		})
	}
}

func TestFetcherCoalescesConcurrentFetches(t *testing.T) {
	t.Parallel()

	good := mustDirectoryHandler(t, mustGenerate(t, "ed25519"))
	release := make(chan struct{})
	srv := newTestDirectoryServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		good.ServeHTTP(w, r)
	}))
	f := fetcherFor(t, srv, FetcherOptions{}, nil)
	id := srv.identifier(t)

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			if _, err := resolve(context.Background(), f, id); err != nil {
				t.Error(err)
			}
		})
	}
	time.Sleep(100 * time.Millisecond)
	close(release)
	wg.Wait()

	if got := srv.hits.Load(); got != 1 {
		t.Errorf("want 1 fetch, got %d", got)
	}
}

func TestFetcherTTL(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)
	f := NewFetcher(FetcherOptions{Now: func() time.Time { return now }})

	for _, tt := range []struct {
		name   string
		header http.Header
		want   time.Duration
	}{
		{name: "no caching headers", header: http.Header{}, want: DefaultTTL},
		{name: "max-age", header: http.Header{"Cache-Control": {"public, max-age=7200"}}, want: 2 * time.Hour},
		{name: "max-age below floor", header: http.Header{"Cache-Control": {"max-age=1"}}, want: DefaultMinTTL},
		{name: "max-age above ceiling", header: http.Header{"Cache-Control": {"max-age=99999999999"}}, want: DefaultMaxTTL},
		{name: "no-store", header: http.Header{"Cache-Control": {"no-store"}}, want: DefaultMinTTL},
		{
			name: "expires",
			header: http.Header{
				"Date":    {now.Format(http.TimeFormat)},
				"Expires": {now.Add(3 * time.Hour).Format(http.TimeFormat)},
			},
			want: 3 * time.Hour,
		},
		{name: "invalid expires", header: http.Header{"Expires": {"0"}}, want: DefaultMinTTL},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := f.ttl(tt.header); got != tt.want {
				t.Errorf("want %s, got %s", tt.want, got)
			}
		})
	}
}

// serveBody answers every request with body as contentType.
func serveBody(contentType, body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		_, _ = io.WriteString(w, body)
	})
}

func TestFetcherCachedError(t *testing.T) {
	t.Parallel()

	packageErrors := []error{ErrFetchFailed, ErrNotADirectory, ErrDirectoryTooBig, ErrMalformedDirectory, ErrTooManyKeys, ErrBlockedAddress}
	empty := serveBody(MediaTypeDirectory, `{"keys":[]}`)

	for _, tt := range []struct {
		name    string
		handler http.Handler
		// A nil fetcher stands for one that trusts the server.
		fetcher *Fetcher
		// The error must wrap these package errors and no others.
		want     []error
		wantText string
		wantHits int64
	}{
		{
			name:     "untrusted certificate",
			handler:  empty,
			fetcher:  NewFetcher(FetcherOptions{AllowPrivateAddresses: true}),
			want:     []error{ErrFetchFailed},
			wantText: "failed to verify certificate",
		},
		{
			name:     "blocked address",
			handler:  empty,
			fetcher:  NewFetcher(FetcherOptions{}),
			want:     []error{ErrFetchFailed, ErrBlockedAddress},
			wantText: ErrFetchFailed.Error(),
		},
		{
			name:     "long content type",
			handler:  serveBody(strings.Repeat("\xff", 60_000), `{"keys":[]}`),
			want:     []error{ErrNotADirectory},
			wantText: `content type "\xff`,
			wantHits: 1,
		},
		{
			name: "long malformed status line",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				conn, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 "+strings.Repeat("x", 60_000)+"\r\n\r\n")
				_ = conn.Close()
			}),
			want:     []error{ErrFetchFailed},
			wantText: "malformed HTTP",
			wantHits: 1,
		},
		{
			name:     "malformed JSON",
			handler:  serveBody(MediaTypeDirectory, `{"keys":`),
			want:     []error{ErrMalformedDirectory},
			wantText: "unexpected end of JSON input",
			wantHits: 1,
		},
		{
			name:     "too many keys",
			handler:  serveBody(MediaTypeDirectory, `{"keys":[`+strings.Repeat("0,", DefaultMaxKeys)+`0]}`),
			want:     []error{ErrTooManyKeys},
			wantText: "33 keys",
			wantHits: 1,
		},
		{
			name:     "too large",
			handler:  serveBody(MediaTypeDirectory, strings.Repeat(" ", DefaultMaxDirectorySize+1)),
			want:     []error{ErrDirectoryTooBig},
			wantText: "over 65536 bytes",
			wantHits: 1,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			srv := newTestDirectoryServer(t, tt.handler)
			f := tt.fetcher
			if f == nil {
				f = fetcherFor(t, srv, FetcherOptions{}, nil)
			}

			_, err := resolve(context.Background(), f, srv.identifier(t))
			if err == nil {
				t.Fatal("Resolve succeeded")
			}
			if _, cached := resolve(context.Background(), f, srv.identifier(t)); cached != err {
				t.Errorf("second request got another error: %v", cached)
			}
			if got := srv.hits.Load(); got != tt.wantHits {
				t.Errorf("want %d fetches, got %d", tt.wantHits, got)
			}

			if n := len(err.Error()); n > 256 {
				t.Errorf("message has %d bytes, want at most 256", n)
			}
			if !strings.Contains(err.Error(), tt.wantText) {
				t.Errorf("want %q in the message, got %.300s", tt.wantText, err)
			}
			for _, e := range packageErrors {
				if want := slices.Contains(tt.want, e); errors.Is(err, e) != want {
					t.Errorf("errors.Is(err, %q): want %v", e, want)
				}
			}
			var (
				certErr   *tls.CertificateVerificationError
				urlErr    *url.Error
				syntaxErr *json.SyntaxError
			)
			if errors.As(err, &certErr) {
				t.Error("error holds the certificate error")
			}
			if errors.As(err, &urlErr) {
				t.Error("error holds the HTTP client's error")
			}
			if errors.As(err, &syntaxErr) {
				t.Error("error holds the JSON error")
			}
		})
	}
}

func TestTruncate(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, in string
		n        int
		want     string
	}{
		{name: "shorter", in: "abc", n: 4, want: "abc"},
		{name: "exact", in: "abcd", n: 4, want: "abcd"},
		{name: "longer", in: "abcde", n: 4, want: "abcd"},
		{name: "between runes", in: "abéc", n: 4, want: "abé"},
		{name: "inside a two-byte rune", in: "abcé", n: 4, want: "abc"},
		{name: "inside a four-byte rune", in: "a\U0001f600", n: 4, want: "a"},
		{name: "no rune starts", in: strings.Repeat("\x80", 9), n: 8, want: strings.Repeat("\x80", 5)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := truncate(tt.in, tt.n)
			if got != tt.want {
				t.Errorf("want %q, got %q", tt.want, got)
			}
			if len(tt.in) > tt.n && unsafe.StringData(got) == unsafe.StringData(tt.in) {
				t.Error("the result shares memory with the input")
			}
		})
	}
}

func TestFetcherLongKeyMembers(t *testing.T) {
	t.Parallel()

	key := jwkJSON(t, mustGenerate(t, "ed25519").Public())

	for _, member := range []string{"use", "kid"} {
		t.Run(member, func(t *testing.T) {
			t.Parallel()

			// Quoting writes this byte as four.
			long := strings.Repeat("\x7f", 60_000)
			body := `{"keys":[` + strings.Replace(key, "{", `{"`+member+`":"`+long+`",`, 1) + `,` + key + `]}`

			dir, err := ParseDirectory([]byte(body), DirectoryOptions{})
			if err != nil {
				t.Fatalf("ParseDirectory: %v", err)
			}
			if len(dir.Invalid) != 1 || !errors.Is(dir.Invalid[0], ErrInvalidKey) {
				t.Fatalf("want one %v, got %d errors", ErrInvalidKey, len(dir.Invalid))
			}
			msg := dir.Invalid[0].Error()
			if len(msg) >= 1<<10 {
				t.Errorf("message has %d bytes, want under 1 KiB", len(msg))
			}
			if !strings.Contains(msg, member) {
				t.Errorf("want %q in the message, got %.300s", member, msg)
			}

			srv := newTestDirectoryServer(t, serveBody(MediaTypeDirectory, body))
			f := fetcherFor(t, srv, FetcherOptions{}, nil)
			for range 2 {
				dir, err := resolve(context.Background(), f, srv.identifier(t))
				if err != nil {
					t.Fatalf("Resolve: %v", err)
				}
				if len(dir.Keys) != 1 {
					t.Errorf("want 1 key, got %d", len(dir.Keys))
				}
				if dir.Invalid != nil {
					t.Errorf("want no key errors, got %d", len(dir.Invalid))
				}
			}
			if got := srv.hits.Load(); got != 1 {
				t.Errorf("want 1 fetch, got %d", got)
			}
		})
	}
}

func TestFetcherValidatorLength(t *testing.T) {
	t.Parallel()

	body := `{"keys":[` + jwkJSON(t, mustGenerate(t, "ed25519").Public()) + `]}`
	validators := []struct{ response, request string }{
		{"ETag", "If-None-Match"},
		{"Last-Modified", "If-Modified-Since"},
	}

	for i, v := range validators {
		other := validators[1-i]
		for _, tt := range []struct {
			length int
			kept   bool
		}{
			{60_000, false},
			{257, false},
			{256, true},
		} {
			t.Run(fmt.Sprintf("%s of %d bytes", v.response, tt.length), func(t *testing.T) {
				t.Parallel()

				value := strings.Repeat("v", tt.length)
				srv := newTestDirectoryServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", MediaTypeDirectory)
					w.Header().Set(v.response, value)
					w.Header().Set(other.response, "other")
					_, _ = io.WriteString(w, body)
				}))
				var now atomic.Pointer[time.Time]
				start := time.Now()
				now.Store(&start)
				f := fetcherFor(t, srv, FetcherOptions{}, &now)
				wantHits := func(n int64) {
					t.Helper()
					dir, err := resolve(context.Background(), f, srv.identifier(t))
					if err != nil {
						t.Fatalf("Resolve: %v", err)
					}
					if len(dir.Keys) != 1 {
						t.Errorf("want 1 key, got %d", len(dir.Keys))
					}
					if got := srv.hits.Load(); got != n {
						t.Fatalf("want %d fetches, got %d", n, got)
					}
				}

				wantHits(1)
				wantHits(1)
				later := start.Add(2 * time.Hour)
				now.Store(&later)
				wantHits(2)

				want := ""
				if tt.kept {
					want = value
				}
				if got := srv.lastRequest().Header.Get(v.request); got != want {
					t.Errorf("%s: want %d bytes, got %d", v.request, len(want), len(got))
				}
				if got := srv.lastRequest().Header.Get(other.request); got != "other" {
					t.Errorf("%s: want %q, got %q", other.request, "other", got)
				}
			})
		}
	}
}

func TestFetcherEvictionOrder(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 9, 28, 12, 0, 0, 0, time.UTC)
	past, future := now.Add(-time.Hour), now.Add(time.Hour)
	fresh := cacheEntry{dir: &Directory{}, freshUntil: future}
	stale := cacheEntry{dir: &Directory{}, freshUntil: past}
	staleWaiting := cacheEntry{dir: &Directory{}, freshUntil: past, failures: 1, retryAfter: future}
	failed := cacheEntry{failures: 1, retryAfter: past}
	failedWaiting := cacheEntry{failures: 1, retryAfter: future}

	for _, tt := range []struct {
		name    string
		entries map[string]cacheEntry
		// Exactly one of these entries goes.
		evicted []string
	}{
		{
			name:    "no directory and waiting before stale",
			entries: map[string]cacheEntry{"stale": stale, "failed 1": failedWaiting, "failed 2": failedWaiting},
			evicted: []string{"failed 1", "failed 2"},
		},
		{
			name:    "no directory and not waiting before stale",
			entries: map[string]cacheEntry{"stale 1": stale, "stale 2": stale, "failed": failed},
			evicted: []string{"failed"},
		},
		{
			name:    "stale before fresh and before stale and waiting",
			entries: map[string]cacheEntry{"stale": stale, "waiting": staleWaiting, "fresh": fresh},
			evicted: []string{"stale"},
		},
		{
			name:    "any when all are fresh",
			entries: map[string]cacheEntry{"fresh 1": fresh, "fresh 2": fresh, "fresh 3": fresh},
			evicted: []string{"fresh 1", "fresh 2", "fresh 3"},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Map order is random, so one run proves nothing.
			for range 100 {
				f := NewFetcher(FetcherOptions{MaxCacheEntries: len(tt.entries)})
				for k, e := range tt.entries {
					f.cache[k] = &e
				}
				f.evictLocked(now)

				var evicted []string
				for k := range tt.entries {
					if f.cache[k] == nil {
						evicted = append(evicted, k)
					}
				}
				if len(evicted) != 1 || !slices.Contains(tt.evicted, evicted[0]) {
					t.Fatalf("want one of %q evicted, got %q", tt.evicted, evicted)
				}
			}
		})
	}
}

// Failed lookups in a full cache take each other's place, and a stale
// directory still answers once its server is down.
func TestFetcherFullCacheKeepsDirectory(t *testing.T) {
	t.Parallel()

	good := mustDirectoryHandler(t, mustGenerate(t, "ed25519"))
	srv := newTestDirectoryServer(t, good)
	var now atomic.Pointer[time.Time]
	start := time.Now()
	now.Store(&start)
	f := fetcherFor(t, srv, FetcherOptions{MaxCacheEntries: 3}, &now)
	at := func(path string) *url.URL {
		t.Helper()
		u, err := url.Parse(srv.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}

	if _, err := resolve(context.Background(), f, srv.identifier(t)); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	later := start.Add(2 * time.Hour)
	now.Store(&later)
	srv.set(status(http.StatusInternalServerError))
	for i := range 10 {
		if _, err := resolve(context.Background(), f, at(fmt.Sprintf("/failing/%d", i))); !errors.Is(err, ErrFetchFailed) {
			t.Fatalf("want %v, got %v", ErrFetchFailed, err)
		}
	}
	dir, err := resolve(context.Background(), f, srv.identifier(t))
	if err != nil {
		t.Fatalf("stale directory is gone: %v", err)
	}
	if len(dir.Keys) != 1 {
		t.Errorf("want 1 key, got %d", len(dir.Keys))
	}

	// New directories still find room once every entry holds a fresh one.
	srv.set(good)
	for i := range 5 {
		before := srv.hits.Load()
		for range 2 {
			if _, err := resolve(context.Background(), f, at(fmt.Sprintf("/good/%d", i))); err != nil {
				t.Fatalf("Resolve: %v", err)
			}
		}
		if got := srv.hits.Load() - before; got != 1 {
			t.Errorf("directory %d: want 1 fetch, got %d", i, got)
		}
		if len(f.cache) != 3 {
			t.Errorf("want 3 entries, got %d", len(f.cache))
		}
	}
}

func TestFetcherLeavesNoConnectionOpen(t *testing.T) {
	t.Parallel()

	good := mustDirectoryHandler(t, mustGenerate(t, "ed25519"))

	for _, tt := range []struct {
		name  string
		http2 bool
		proto string
	}{
		{name: "HTTP/1.1", proto: "HTTP/1.1"},
		{name: "HTTP/2", http2: true, proto: "HTTP/2.0"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			const servers = 5
			var (
				mu     sync.Mutex
				opened int
				open   = map[net.Conn]bool{}
			)
			pool := x509.NewCertPool()
			f := NewFetcher(FetcherOptions{TLSConfig: &tls.Config{RootCAs: pool}, AllowPrivateAddresses: true})
			for range servers {
				srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Proto != tt.proto {
						t.Errorf("want %s, got %s", tt.proto, r.Proto)
					}
					good.ServeHTTP(w, r)
				}))
				srv.EnableHTTP2 = tt.http2
				srv.Config.ConnState = func(c net.Conn, state http.ConnState) {
					mu.Lock()
					defer mu.Unlock()
					switch state {
					case http.StateNew:
						opened++
						open[c] = true
					case http.StateClosed:
						delete(open, c)
					}
				}
				srv.StartTLS()
				t.Cleanup(srv.Close)
				pool.AddCert(srv.Certificate())

				u, err := url.Parse(srv.URL + WellKnownPath)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := resolve(context.Background(), f, u); err != nil {
					t.Fatalf("Resolve: %v", err)
				}
			}

			deadline := time.Now().Add(5 * time.Second)
			for {
				mu.Lock()
				gotOpened, gotOpen := opened, len(open)
				mu.Unlock()
				if gotOpened != servers {
					t.Fatalf("want %d connections, got %d", servers, gotOpened)
				}
				if gotOpen == 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("%d of %d connections are still open", gotOpen, gotOpened)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

func TestFetcherBackoff(t *testing.T) {
	t.Parallel()

	f := NewFetcher(FetcherOptions{NegativeTTL: 10 * time.Second})

	for failures := 1; failures <= 20; failures++ {
		d := f.backoff(failures, 0)
		if d <= 0 || d > MaxNegativeTTL {
			t.Errorf("failure %d: backoff %s out of (0, %s]", failures, d, MaxNegativeTTL)
		}
	}
	if d := f.backoff(1, 2*time.Minute); d != 2*time.Minute {
		t.Errorf("Retry-After not honored: %s", d)
	}
	if d := f.backoff(1, time.Hour); d != MaxNegativeTTL {
		t.Errorf("Retry-After not capped: %s", d)
	}
}

func TestCheckPublicAddress(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		address string
		allowed bool
	}{
		{"93.184.216.34:443", true},
		{"[2606:2800:220:1:248:1893:25c8:1946]:443", true},
		{"127.0.0.1:443", false},
		{"[::1]:443", false},
		{"10.1.2.3:443", false},
		{"172.16.0.1:443", false},
		{"192.168.1.1:443", false},
		{"169.254.169.254:80", false},
		{"100.64.0.1:443", false},
		{"0.0.0.0:443", false},
		{"[fd00::1]:443", false},
		{"[fe80::1]:443", false},
		{"[fec0::1]:443", false},
		{"[2001::1]:443", false},
		{"[::ffff:127.0.0.1]:443", false},
		{"[64:ff9b::a00:1]:443", false},
		{"[2002:a00:1::]:443", false},
		{"224.0.0.1:443", false},
		{"not-an-ip:443", false},
	} {
		t.Run(tt.address, func(t *testing.T) {
			t.Parallel()

			err := checkPublicAddress(tt.address)
			if (err == nil) != tt.allowed {
				t.Errorf("want allowed=%v, got %v", tt.allowed, err)
			}
		})
	}
}

func TestFetcherCallerCancellation(t *testing.T) {
	t.Parallel()

	good := mustDirectoryHandler(t, mustGenerate(t, "ed25519"))
	release := make(chan struct{})
	srv := newTestDirectoryServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		good.ServeHTTP(w, r)
	}))
	f := fetcherFor(t, srv, FetcherOptions{}, nil)
	id := srv.identifier(t)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	if _, err := resolve(ctx, f, id); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want %v, got %v", context.DeadlineExceeded, err)
	}
	if waited := time.Since(start); waited > time.Second {
		t.Errorf("cancelled caller waited %s for the fetch", waited)
	}

	// The shared fetch keeps going and fills the cache.
	close(release)
	deadline := time.Now().Add(5 * time.Second)
	for {
		dir, err := resolve(context.Background(), f, id)
		if err == nil && len(dir.Keys) == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("background fetch never completed: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := srv.hits.Load(); got != 1 {
		t.Errorf("want 1 fetch, got %d", got)
	}
}

func TestFetcherConcurrencyLimit(t *testing.T) {
	t.Parallel()

	good := mustDirectoryHandler(t, mustGenerate(t, "ed25519"))
	release := make(chan struct{})
	slow := newTestDirectoryServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		good.ServeHTTP(w, r)
	}))
	fast := newTestDirectoryServer(t, good)
	defer close(release)

	pool := x509.NewCertPool()
	pool.AddCert(slow.srv.Certificate())
	pool.AddCert(fast.srv.Certificate())
	f := NewFetcher(FetcherOptions{
		TLSConfig:             &tls.Config{RootCAs: pool},
		AllowPrivateAddresses: true,
		MaxConcurrentFetches:  1,
	})

	go func() { _, _ = resolve(context.Background(), f, slow.identifier(t)) }()
	for slow.hits.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}

	// The only slot is taken, so another origin's fetch must wait.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := resolve(ctx, f, fast.identifier(t)); err == nil {
		t.Fatal("fetch ran while the only slot was taken")
	}
	if got := fast.hits.Load(); got != 0 {
		t.Errorf("want 0 fetches of the second origin, got %d", got)
	}
}

// Directory signature expiry must use the Fetcher's clock, not the wall
// clock.
func TestFetcherDirectorySignatureExpiryUsesClock(t *testing.T) {
	t.Parallel()

	key := mustGenerate(t, "ed25519")
	srv := newTestDirectoryServer(t, mustDirectoryHandler(t, key))

	for _, tt := range []struct {
		name     string
		offset   time.Duration
		wantKeys int
	}{
		{name: "now", offset: 0, wantKeys: 1},
		{name: "after the signatures expire", offset: samesame.DefaultDirectorySignatureLifetime + time.Hour, wantKeys: 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var now atomic.Pointer[time.Time]
			n := time.Now().Add(tt.offset)
			now.Store(&n)

			f := fetcherFor(t, srv, FetcherOptions{VerifyDirectorySignatures: true}, &now)
			dir, err := resolve(context.Background(), f, srv.identifier(t))
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if len(dir.Keys) != tt.wantKeys {
				t.Errorf("want %d keys, got %d: %v", tt.wantKeys, len(dir.Keys), dir.Invalid)
			}
		})
	}
}

// A directory at the default key limit, all RSA, has more than 16 KiB of
// signature headers.
func TestFetcherLargeSignedDirectory(t *testing.T) {
	t.Parallel()

	keys := make([]crypto.Signer, DefaultMaxKeys)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Go(func() { keys[i] = mustGenerate(t, "rsa") })
	}
	wg.Wait()

	srv := newTestDirectoryServer(t, mustDirectoryHandler(t, keys...))
	f := fetcherFor(t, srv, FetcherOptions{VerifyDirectorySignatures: true}, nil)

	dir, err := resolve(context.Background(), f, srv.identifier(t))
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(dir.Keys) != len(keys) {
		t.Errorf("want %d keys, got %d: %v", len(keys), len(dir.Keys), dir.Invalid)
	}
}
