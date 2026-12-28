//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/0x686921/aegis/internal/wba"
)

// The files of the differential test in the root of the repository, whose
// README.md describes them.
const (
	corpusFile = "../../testdata/differential/corpus.json"
	aegisFile  = "../../testdata/differential/aegis.json"
)

// corpusCase is what this test reads of one request of corpusFile.
type corpusCase struct {
	Name       string      `json:"name"`
	Method     string      `json:"method"`
	URL        string      `json:"url"`
	Headers    [][2]string `json:"headers"`
	Keys       []servedKey `json:"keys"`
	Now        int64       `json:"now"`
	Algorithms []string    `json:"algorithms"`
	Digest     string      `json:"digest"`
}

type servedKey struct {
	URL string          `json:"url"`
	JWK json.RawMessage `json:"jwk"`
}

// aegisResult is one line of aegisFile.
type aegisResult struct {
	Name    string `json:"name"`
	Digest  string `json:"digest"`
	Outcome string `json:"outcome"`
	Reason  string `json:"reason"`
}

// TestDifferentialSocket asks the checker about every request of corpusFile and
// compares the answers with those of the Caddy module in aegisFile. Each case
// is a site of its own, with its algorithms, its time and its key directories.
// The sites share their nonces, so the case that is sent again is a replay. The
// corpus has old signatures, so their store began before all of them.
func TestDifferentialSocket(t *testing.T) {
	setStoreStart(t, func() time.Time { return time.Unix(0, 0) })
	var cases []corpusCase
	b, err := os.ReadFile(corpusFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	want := readAegisResults(t, cases)

	sites := make([]struct {
		Algorithms []string `json:"algorithms,omitempty"`
	}, len(cases))
	for i, c := range cases {
		sites[i].Algorithms = c.Algorithms
	}
	hello, err := json.Marshal(sites)
	if err != nil {
		t.Fatal(err)
	}
	// The checker calls this once for each site, in order.
	site := 0
	checker := startChecker(t, func(o *wba.VerifierOptions) {
		c := cases[site]
		site++
		o.Now = func() time.Time { return time.Unix(c.Now, 0) }
		o.Resolver = caseKeys{o.Resolver, t, c.Keys}
		o.NonceStore = caseClockNonces{o.NonceStore, o.Now}
	})
	w := checker.connect(t, string(hello))

	equal := 0
	for i, c := range cases {
		u, err := url.Parse(c.URL)
		if err != nil {
			t.Fatal(err)
		}
		var head strings.Builder
		fmt.Fprintf(&head, "%s %s HTTP/1.1\r\nHost: %s\r\n", c.Method, u.RequestURI(), u.Host)
		for _, h := range c.Headers {
			fmt.Fprintf(&head, "%s: %s\r\n", h[0], h[1])
		}
		head.WriteString("\r\n")
		b := checkOf(uint64(i), uint32(i), uint32(1+len(c.Headers)), head.String())
		if u.Scheme == "http" {
			b[9] = 0 // the https byte
		}
		w.send(t, b)

		id, fields, ok := w.next(t)
		if !ok || id != uint64(i) || len(fields) != 7 {
			t.Fatalf("%s: answer for %d = %q, %t, want one for %d", c.Name, id, fields, ok, i)
		}
		if fields[0] != want[i].Outcome || fields[1] != want[i].Reason {
			t.Errorf("%s: the program gives %q and the Caddy module %q", c.Name, fields[:2], []string{want[i].Outcome, want[i].Reason})
			continue
		}
		equal++
	}
	t.Logf("%d of %d answers equal those of the Caddy module", equal, len(cases))
	checker.log.wantEmpty(t)
}

// readAegisResults reads aegisFile, which must answer the cases in their order,
// each as it is now, and nothing else.
func readAegisResults(t *testing.T, cases []corpusCase) []aegisResult {
	t.Helper()
	b, err := os.ReadFile(aegisFile)
	if err != nil {
		t.Fatal(err)
	}
	var results []aegisResult
	for line := range strings.Lines(string(b)) {
		var r aegisResult
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("%s: %v", aegisFile, err)
		}
		results = append(results, r)
	}
	if len(results) != len(cases) {
		t.Fatalf("%s answers %d cases and the corpus has %d, regenerate it", aegisFile, len(results), len(cases))
	}
	for i, c := range cases {
		if r := results[i]; r.Name != c.Name || r.Digest != c.Digest {
			t.Fatalf("line %d of %s answers %q with digest %s, and the corpus has %q with digest %s, regenerate it", i+1, aegisFile, r.Name, r.Digest, c.Name, c.Digest)
		}
	}
	return results
}

// caseKeys is the program's own wba.KeyResolver, sent to a local server with
// the keys of one case instead of to the host of each lookup. The identifier
// gets its host back.
type caseKeys struct {
	wba.KeyResolver
	t    *testing.T
	keys []servedKey
}

func (k caseKeys) Resolve(ctx context.Context, where wba.Lookup) (*wba.Directory, *url.URL, error) {
	// All URLs of a lookup are on one host.
	host := where.URLs[0].Host
	served := make(map[string][]json.RawMessage)
	for _, key := range k.keys {
		u, err := url.Parse(key.URL)
		if err != nil {
			return nil, nil, err
		}
		if u.Host == host {
			served[u.RequestURI()] = append(served[u.RequestURI()], key.JWK)
		}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keys, ok := served[r.URL.RequestURI()]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", wba.MediaTypeDirectory)
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	}))
	// The sites share one cache of key directories. A server that closed before
	// the test ends could leave its port, and so its cached keys, to another case.
	k.t.Cleanup(srv.Close)

	local := wba.Lookup{URLs: make([]*url.URL, len(where.URLs))}
	for i, u := range where.URLs {
		c := *u
		c.Host = srv.Listener.Addr().String()
		local.URLs[i] = &c
	}
	dir, id, err := k.KeyResolver.Resolve(ctx, local)
	if id != nil {
		c := *id
		c.Host = host
		id = &c
	}
	return dir, id, err
}

// caseClockNonces is a nonce store that keeps each nonce for as long, by the
// store's own clock, as it would at the case's time. The store forgets a nonce
// once the real time passes its deadline, and the corpus's deadlines are in the
// past.
type caseClockNonces struct {
	store wba.NonceStore
	now   func() time.Time
}

func (s caseClockNonces) CheckAndRecord(ctx context.Context, scope, nonce string, until time.Time) (bool, error) {
	return s.store.CheckAndRecord(ctx, scope, nonce, until.Add(time.Since(s.now())))
}
