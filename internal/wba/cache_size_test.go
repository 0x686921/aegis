package wba

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// repeatedKeyDirectory returns the JSON of a key directory with n keys of one type.
func repeatedKeyDirectory(t *testing.T, key string, n int) string {
	t.Helper()

	var pub any
	if bits := map[string]int{"rsa2048": 2048, "rsa8192": 8192}[key]; bits != 0 {
		// The key only has to parse, and generating one of 8192 bits is slow.
		m := make([]byte, bits/8)
		_, _ = rand.Read(m)
		m[0] |= 0x80
		m[len(m)-1] |= 1
		pub = &rsa.PublicKey{N: new(big.Int).SetBytes(m), E: 65537}
	} else {
		pub = mustGenerate(t, key).Public()
	}
	return `{"keys":[` + strings.TrimSuffix(strings.Repeat(jwkJSON(t, pub)+",", n), ",") + `]}`
}

func mustParseDirectory(t *testing.T, data string) *Directory {
	t.Helper()

	dir, err := parseDirectory([]byte(data), DirectoryOptions{}, false)
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// checkCacheSize fails when the size f keeps is not that of its entries or is
// over its limit.
func checkCacheSize(t *testing.T, f *Fetcher) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()
	var sum int
	for key, e := range f.cache {
		if want := entrySize(key, e.dir); e.size != want {
			t.Errorf("entry %.40s: want size %d, got %d", key, want, e.size)
		}
		sum += e.size
	}
	if f.size != sum {
		t.Errorf("want size %d, the sum of all entries, got %d", sum, f.size)
	}
	if f.size > f.maxSize {
		t.Errorf("cache holds %d bytes, limit is %d", f.size, f.maxSize)
	}
}

// A size below what an entry takes would let the cache grow past its limit.
//
// This test does not run in parallel, because it reads the size of the heap.
func TestEntrySizeCoversHeap(t *testing.T) {
	heapSize := func() int {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int(m.HeapAlloc)
	}
	for _, tt := range []struct {
		key       string // no key directory when empty
		urlLength int
		entries   int
	}{
		{"", 64, 500},
		{"", maxAgentValueBytes, 500},
		{"ed25519", 64, 20},
		{"p256", 64, 20},
		{"p384", 64, 20},
		{"rsa2048", 64, 20},
		{"rsa8192", 64, 20},
		{"mldsa44", 64, 20},
	} {
		t.Run(fmt.Sprintf("key %q, %d-byte URL", tt.key, tt.urlLength), func(t *testing.T) {
			var data string
			if tt.key != "" {
				data = repeatedKeyDirectory(t, tt.key, DefaultMaxKeys)
			}
			cache := make(map[string]*cacheEntry, tt.entries)
			var size int
			before := heapSize()
			for i := range tt.entries {
				value := fmt.Sprintf("https://agent.example/%d/", i)
				value += strings.Repeat("a", tt.urlLength-len(value))
				m, err := newAgentMember("", value, false)
				if err != nil {
					t.Fatal(err)
				}
				e := &cacheEntry{source: m.Lookup.URLs[0]}
				if data != "" {
					e.dir = mustParseDirectory(t, data)
					if len(e.dir.Keys) != DefaultMaxKeys {
						t.Fatalf("want %d keys, got %d", DefaultMaxKeys, len(e.dir.Keys))
					}
				}
				cache[m.Lookup.Key()] = e
				size += entrySize(m.Lookup.Key(), e.dir)
			}
			if used := heapSize() - before; size < used {
				t.Errorf("entries count as %d bytes and take %d", size/tt.entries, used/tt.entries)
			}
			runtime.KeepAlive(cache)
		})
	}
}

func TestDefaultCacheSize(t *testing.T) {
	t.Parallel()

	origin := func(i int) string {
		m, err := newAgentMember("", fmt.Sprintf("https://agent-%d.example.com", i), false)
		if err != nil {
			t.Fatal(err)
		}
		return m.Lookup.Key()
	}

	t.Run("holds the default number of ordinary directories", func(t *testing.T) {
		t.Parallel()

		size := entrySize(origin(DefaultMaxCacheEntries), mustParseDirectory(t, repeatedKeyDirectory(t, "ed25519", 2)))
		if total := DefaultMaxCacheEntries * size; total > maxCacheSize {
			t.Errorf("%d directories count as %d bytes, limit is %d", DefaultMaxCacheEntries, total, maxCacheSize)
		}
	})

	t.Run("limits large directories", func(t *testing.T) {
		t.Parallel()

		f := NewFetcher(FetcherOptions{})
		dir := mustParseDirectory(t, repeatedKeyDirectory(t, "mldsa44", DefaultMaxKeys))
		for i := range 400 {
			key := origin(i)
			f.cache[key] = &cacheEntry{dir: dir}
			f.resizeLocked(key)
		}
		checkCacheSize(t, f)
		if f.maxSize != maxCacheSize {
			t.Errorf("want limit %d, got %d", maxCacheSize, f.maxSize)
		}
	})
}

func TestFetcherCacheSize(t *testing.T) {
	t.Parallel()

	small, large := repeatedKeyDirectory(t, "ed25519", 1), repeatedKeyDirectory(t, "mldsa44", DefaultMaxKeys)
	serve := func(body string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })
	}
	setup := func(t *testing.T, maxSize int) (*testDirectoryServer, *Fetcher, func(path string, keys int)) {
		srv := newTestDirectoryServer(t, serve(small))
		var now atomic.Pointer[time.Time]
		start := time.Now()
		now.Store(&start)
		f := fetcherFor(t, srv, FetcherOptions{}, &now)
		f.maxSize = maxSize
		// A lookup at a later time than the one before finds every
		// directory stale.
		return srv, f, func(path string, keys int) {
			t.Helper()
			u, err := url.Parse(srv.srv.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			dir, err := resolve(context.Background(), f, u)
			if keys == 0 {
				if err == nil {
					t.Fatalf("%.40s: want an error", path)
				}
				return
			}
			if err != nil {
				t.Fatalf("%.40s: %v", path, err)
			}
			if len(dir.Keys) != keys {
				t.Fatalf("%.40s: want %d keys, got %d", path, keys, len(dir.Keys))
			}
		}
	}

	t.Run("large directories push out each other", func(t *testing.T) {
		t.Parallel()

		srv, f, lookup := setup(t, 1<<20)
		lookup("/small", 1)
		srv.set(serve(large))
		for i := range 20 {
			lookup(fmt.Sprintf("/large/%d", i), DefaultMaxKeys)
			checkCacheSize(t, f)
		}
		before := srv.hits.Load()
		lookup("/small", 1)
		lookup("/large/19", DefaultMaxKeys)
		if got := srv.hits.Load() - before; got != 0 {
			t.Errorf("want the small and the newest directory cached, got %d fetches", got)
		}
	})

	t.Run("failed lookups count", func(t *testing.T) {
		t.Parallel()

		srv, f, lookup := setup(t, 1<<16)
		srv.set(status(http.StatusInternalServerError))
		for i := range 50 {
			lookup(fmt.Sprintf("/%d/%s", i, strings.Repeat("a", 1900)), 0)
			checkCacheSize(t, f)
		}
	})

	t.Run("failed lookups go before a larger directory", func(t *testing.T) {
		t.Parallel()

		srv, f, lookup := setup(t, 1<<19)
		srv.set(serve(large))
		lookup("/large/0", DefaultMaxKeys)
		srv.set(status(http.StatusInternalServerError))
		f.mu.Lock()
		for _, e := range f.cache {
			e.freshUntil = time.Time{}
		}
		f.mu.Unlock()
		// The download fails, and the stale directory must still not count
		// as a failed lookup.
		lookup("/large/0", DefaultMaxKeys)
		// Failed lookups go in random order, so a directory counted as one
		// could outlast a short run.
		for i := range 600 {
			entries := len(f.cache)
			// All paths have the same length, so one failed lookup makes
			// room for the next.
			lookup(fmt.Sprintf("/%03d/%s", i, strings.Repeat("a", 1900)), 0)
			checkCacheSize(t, f)
			if len(f.cache) < entries {
				t.Errorf("failed lookup %d pushed out %d entries, want at most 1", i, entries+1-len(f.cache))
			}
		}
		srv.set(serve(large))
		lookup("/large/1", DefaultMaxKeys)
		checkCacheSize(t, f)

		srv.set(status(http.StatusInternalServerError))
		lookup("/large/0", DefaultMaxKeys)
		lookup("/large/1", DefaultMaxKeys)
	})

	t.Run("failed lookups push out one of many directories", func(t *testing.T) {
		t.Parallel()

		srv, f, lookup := setup(t, 1<<20)
		srv.set(serve(large))
		for i := range 5 {
			lookup(fmt.Sprintf("/large/%d", i), DefaultMaxKeys)
		}
		// The directories now fill the cache.
		f.maxSize = f.size
		srv.set(status(http.StatusInternalServerError))
		before := srv.hits.Load()
		for i := range 100 {
			path := fmt.Sprintf("/%d/%s", i, strings.Repeat("a", 1900))
			lookup(path, 0)
			lookup(path, 0)
			checkCacheSize(t, f)
		}
		if got := srv.hits.Load() - before; got != 100 {
			t.Errorf("want each failed lookup cached, got %d fetches for 100", got)
		}
		directories := 0
		for _, e := range f.cache {
			if e.dir != nil {
				directories++
			}
		}
		if directories != 4 {
			t.Errorf("want 4 of 5 directories left, got %d", directories)
		}
	})

	t.Run("entries over the number limit stop counting", func(t *testing.T) {
		t.Parallel()

		_, f, lookup := setup(t, 1<<20)
		f.opts.MaxCacheEntries = 3
		for i := range 10 {
			lookup(fmt.Sprintf("/%d", i), 1)
			checkCacheSize(t, f)
		}
	})

	t.Run("a directory that grows counts again", func(t *testing.T) {
		t.Parallel()

		srv, f, lookup := setup(t, 1<<20)
		for i := range 20 {
			lookup(fmt.Sprintf("/%d", i), 1)
		}
		srv.set(serve(large))
		for i := range 20 {
			f.mu.Lock()
			for _, e := range f.cache {
				e.freshUntil = time.Time{}
			}
			f.mu.Unlock()
			lookup(fmt.Sprintf("/%d", i), DefaultMaxKeys)
			checkCacheSize(t, f)
		}
	})

	t.Run("a directory over the limit is used", func(t *testing.T) {
		t.Parallel()

		srv, f, lookup := setup(t, 1)
		lookup("/small", 1)
		srv.set(serve(large))
		lookup("/large", DefaultMaxKeys)
		if len(f.cache) != 1 {
			t.Errorf("want only the newest entry, got %d", len(f.cache))
		}
	})
}
