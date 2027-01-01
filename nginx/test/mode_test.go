//go:build linux && nginx

package test

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/0x686921/aegis/internal/check"
	"github.com/0x686921/aegis/internal/wba"
)

var modes = []string{"off", "observe", "enforce", "require"}

// secret is in each page that a block has to hold back.
const secret = "the secret page"

// refusal403 is in the page that nginx makes for a block.
const refusal403 = "<h1>403 Forbidden</h1>"

// eachMode returns a server block for each mode, with the name observe.example
// and so on.
func eachMode(directives string) string {
	var conf strings.Builder
	for _, mode := range modes {
		fmt.Fprintf(&conf, "    server { %%%%HTTP%%%% %%%%HTTPS%%%% server_name %[1]s.example; web_bot_auth %[1]s; %[2]s }\n", mode, directives)
	}
	return conf.String()
}

// challenge is the value with which the Caddy module asks for a signature.
func challenge(t *testing.T) string {
	t.Helper()
	w := httptest.NewRecorder()
	if err := wba.WriteChallenge(w, wba.ChallengeOptions{}); err != nil {
		t.Fatal(err)
	}
	return w.Header().Get("Accept-Signature")
}

// only returns the response to a request that asks nginx to close the connection.
// The test fails when more than one comes.
func (c *client) only() (*http.Response, string) {
	c.t.Helper()
	if err := c.conn.SetReadDeadline(time.Now().Add(patience)); err != nil {
		c.t.Fatal(err)
	}
	all, err := io.ReadAll(c.answers)
	// nginx can close before it has read all of a request that it rejects.
	if err != nil && !errors.Is(err, syscall.ECONNRESET) {
		c.t.Fatalf("%v after %q", err, all)
	}
	answers := bufio.NewReader(bytes.NewReader(all))
	resp, err := http.ReadResponse(answers, nil)
	if err != nil {
		c.t.Fatalf("%v in %q", err, all)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatalf("%v in %q", err, all)
	}
	if more, _ := io.ReadAll(answers); len(more) > 0 {
		c.t.Errorf("nginx sent more than one response:\n%s", all)
	}
	return resp, string(body)
}

// What the program says about a request. An unsigned one never reaches it.
const (
	unsigned = ""
	invalid  = "invalid"
	genuine  = "verified"
)

// visit sends a GET request and returns the only response.
func (s *server) visit(w *worker, host, path, outcome string) (*http.Response, string) {
	s.t.Helper()
	head := "GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n"
	if outcome == unsigned {
		return s.ask(head).only()
	}
	c := s.ask(head + "Signature: a\r\n")
	w.judge(w.check().id, outcome)
	return c.only()
}

func (w *worker) judge(id uint64, outcome string) {
	w.t.Helper()
	if outcome == genuine {
		w.answer(id, verified("https://agent.example")...)
		return
	}
	w.answer(id, outcome, "bad_signature", "", "", "", "403", "403")
}

// wantBlock fails the test unless nginx kept the page back, with this status and
// this many challenges.
func wantBlock(t *testing.T, what string, resp *http.Response, body string, status, challenges int) {
	t.Helper()
	if resp.StatusCode != status || strings.Contains(body, secret) {
		t.Errorf("%s: got status %d and %q, want a block with %d", what, resp.StatusCode, body, status)
	}
	wantChallenges(t, what, resp, challenges)
}

func wantChallenges(t *testing.T, what string, resp *http.Response, n int) {
	t.Helper()
	if got, want := resp.Header.Values("Accept-Signature"), slices.Repeat([]string{challenge(t)}, n); !slices.Equal(got, want) {
		t.Errorf("%s: got the challenges %q, want %q", what, got, want)
	}
}

// wantPage fails the test unless nginx served the page with this status.
func wantPage(t *testing.T, what string, resp *http.Response, body string, status int) {
	t.Helper()
	if resp.StatusCode != status || !strings.Contains(body, secret) {
		t.Errorf("%s: got status %d and %q, want %d and the page", what, resp.StatusCode, body, status)
	}
}

// TestStatus compares nginx with the rules of the Caddy module.
func TestStatus(t *testing.T) {
	t.Parallel()
	s := start(t, "fake", "http { access_log off;\n"+eachMode(`location / { return 200 "`+secret+`"; }`)+"}")
	f := fake(t, s)
	w := f.ready(t)

	compare := func(what, mode string, err error, resp *http.Response, body string) {
		t.Helper()
		status, asks := check.BlockStatus(mode, err)
		if status == 0 {
			wantPage(t, what, resp, body, 200)
			wantChallenges(t, what, resp, 0)
			return
		}
		challenges := 0
		if asks {
			challenges = 1
		}
		wantBlock(t, what, resp, body, status, challenges)
	}

	results := []error{nil}
	for _, err := range []error{
		wba.ErrNoSignature, wba.ErrMalformedSignature, wba.ErrMalformedSignatureAgent, wba.ErrInsecureTransport, wba.ErrProfile,
		wba.ErrNotYetValid, wba.ErrExpired, wba.ErrValidityTooLong, wba.ErrBadSignature, wba.ErrKeyUnknown, wba.ErrDiscovery,
		wba.ErrNonceRequired, wba.ErrReplay, wba.ErrNonceStore, wba.ErrTooManySignatures, wba.ErrAmbiguous,
		wba.ErrUnsupportedAlgorithm, errors.New("an error without a reason of its own"),
	} {
		results = append(results, &wba.VerifyError{Outcome: wba.OutcomeUnverified, Err: err}, &wba.VerifyError{Outcome: wba.OutcomeInvalid, Err: err})
	}
	for _, err := range results {
		enforce, _ := check.BlockStatus("enforce", err)
		require, _ := check.BlockStatus("require", err)
		fields := []string{wba.OutcomeOf(err).String(), check.ReasonOf(err), "", "", "", strconv.Itoa(enforce), strconv.Itoa(require)}
		if err == nil {
			fields = verified("https://agent.example")
		}
		for _, mode := range modes[1:] {
			c := s.ask("GET / HTTP/1.1\r\nHost: " + mode + ".example\r\nSignature: a\r\nConnection: close\r\n")
			w.answer(w.check().id, fields...)
			resp, body := c.only()
			compare(fmt.Sprintf("%s with %v", mode, err), mode, err, resp, body)
		}
	}

	// Had the program got a message about one of these, the next check would fail.
	unverified := &wba.VerifyError{Outcome: wba.OutcomeUnverified, Err: wba.ErrNoSignature}
	malformed := &wba.VerifyError{Outcome: wba.OutcomeInvalid, Err: wba.ErrMalformedSignature}
	for _, mode := range modes {
		host := mode + ".example"
		resp, body := s.ask("GET http://" + host + "/ HTTP/1.1\r\nHost: other.example\r\nSignature: a\r\nConnection: close\r\n").only()
		compare(mode+" with two hosts", mode, malformed, resp, body)
		for _, proto := range []string{"h1", "h2", "h3"} {
			resp, body := s.do(request(t, "GET", "https://"+host+"/", nil), proto)
			compare(mode+" without a signature over "+proto, mode, unverified, resp, body)
		}
	}
	resp, body := s.visit(w, "require.example", "/", genuine)
	compare("the last request with an answer", "require", nil, resp, body)

	f.end()
	_ = w.conn.Close()
	for _, mode := range modes[1:] {
		resp, body := s.ask("GET / HTTP/1.1\r\nHost: " + mode + ".example\r\nSignature: a\r\nConnection: close\r\n").only()
		compare(mode+" without the program", mode, unverified, resp, body)
	}
}

// appLog is an app that remembers which paths it got for which host.
type appLog struct {
	*httptest.Server
	mu    sync.Mutex
	asked []string
}

func newApp(t *testing.T) *appLog {
	app := new(appLog)
	app.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		app.mu.Lock()
		app.asked = append(app.asked, r.Host+r.URL.Path)
		app.mu.Unlock()
		if r.URL.Path == "/accel" {
			w.Header().Set("X-Accel-Redirect", "/strict/return")
		}
		fmt.Fprint(w, secret)
	}))
	t.Cleanup(app.Close)
	return app
}

// got returns how often the app was asked for a host and a path.
func (a *appLog) got(target string) (n int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, asked := range a.asked {
		if asked == target {
			n++
		}
	}
	return n
}

// TestBlockHolds asks for the same pages on sites that differ only in the mode of
// the site and in that of the locations under /strict/.
func TestBlockHolds(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	site := func(name, mode, strict string) string {
		return strings.NewReplacer("%APP%", app.URL, "%STRICT%", "web_bot_auth "+strict+";").Replace(`
    server {
        %%HTTP%%
        server_name ` + name + `;
        web_bot_auth ` + mode + `;
        root files;
        default_type text/html;
        proxy_set_header Host $host;

        location /strict/ { %STRICT% }
        location = /strict/return { %STRICT% return 200 "` + secret + `"; }
        location = /strict/app { %STRICT% proxy_pass %APP%/app; }
        location = /strict/cached { %STRICT% proxy_cache pages; proxy_cache_key page; proxy_cache_valid 200 1h; add_header X-Cache $upstream_cache_status; proxy_pass %APP%/cached; }
        location @strict { %STRICT% return 200 "` + secret + `"; }

        location = /try { try_files /none /strict/return; }
        location = /named { try_files /none @strict; }
        location = /rewrite { rewrite ^ /strict/return last; }
        location = /index/ { index /strict/return; }
        location = /accel { proxy_pass %APP%/accel; }
        location = /error { error_page 404 /strict/return; return 404; }
        location = /auth { auth_request /strict/return; auth_request_set $asked $sent_http_accept_signature; add_header X-Asked $asked always; }
        location = /auth-error { auth_request /strict/return; error_page 403 /strict/return; }
        location = /mirror { mirror /strict/app; proxy_pass %APP%/accel; }

        location = /ssi { ssi on; return 200 '<!--# include virtual="/strict/return" --><!--# include virtual="/strict/return" -->'; }
        location = /before { add_before_body /strict/return; return 200 " and more"; }
        location = /mirrored { mirror /strict/app; }
        location = /post { post_action /strict/app; return 200 "` + secret + `"; }
    }
`)
	}
	s := newServer(t, "fake", strings.Replace(checkConf, "web_bot_auth observe;", "proxy_cache_path cache keys_zone=pages:1m;", 1)+
		site("open.example", "observe", "observe")+
		site("enforce.example", "enforce", "enforce")+
		site("require.example", "require", "require")+
		site("enforce-there.example", "observe", "enforce")+
		site("require-there.example", "observe", "require")+"}")
	if err := os.MkdirAll(filepath.Join(s.dir, "files/strict"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"strict/file", "auth", "auth-error", "mirrored"} {
		if err := os.WriteFile(filepath.Join(s.dir, "files", name), []byte(secret), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	s.run(s.command())
	w := fake(t, s).ready(t)

	s.wait("a page in the cache", func() bool {
		resp, _ := s.visit(w, "open.example", "/strict/cached", unsigned)
		return resp.Header.Get("X-Cache") == "HIT"
	})
	// How many pages have the secret when nothing blocks.
	pages := map[string]int{
		"/strict/file": 1, "/strict/return": 1, "/strict/app": 1, "/strict/cached": 1,
		"/try": 1, "/named": 1, "/rewrite": 1, "/index/": 1, "/accel": 1, "/error": 1,
		"/auth": 1, "/auth-error": 1, "/mirror": 1,
		"/ssi": 2, "/before": 1, "/mirrored": 1, "/post": 1,
	}
	// The pages of these requests are not in a strict location, only their
	// subrequests or what follows them are.
	parts := map[string]string{"/ssi": refusal403 + "|" + refusal403, "/before": refusal403, "/mirrored": secret, "/post": secret}

	for path, n := range pages {
		for _, outcome := range []string{unsigned, invalid} {
			resp, body := s.visit(w, "open.example", path, outcome)
			status := 200
			if path == "/error" {
				status = 404
			}
			if resp.StatusCode != status || strings.Count(body, secret) != n {
				t.Errorf("%s without a block: got status %d and %q, want %d and %d pages", path, resp.StatusCode, body, status, n)
			}
			wantChallenges(t, path+" without a block", resp, 0)
		}
		for host, outcome := range map[string]string{"enforce": invalid, "require": unsigned} {
			challenges := 0
			if outcome == unsigned {
				challenges = 1
			}
			resp, body := s.visit(w, host+".example", path, outcome)
			wantBlock(t, path+" on a site with "+host, resp, body, 403, challenges)

			for _, host := range []string{host + ".example", host + "-there.example"} {
				status := 200
				if path == "/error" {
					status = 404
				}
				resp, body := s.visit(w, host, path, genuine)
				if resp.StatusCode != status || strings.Count(body, secret) != n {
					t.Errorf("%s of %s for a verified agent: got status %d and %q, want %d and %d pages", path, host, resp.StatusCode, body, status, n)
				}
				wantChallenges(t, path+" of "+host+" for a verified agent", resp, 0)
			}

			what := path + " with " + host + " only there"
			resp, body = s.visit(w, host+"-there.example", path, outcome)
			want, isPart := parts[path]
			if !isPart {
				if path == "/auth" {
					// The 403 is that of auth_request.
					challenges = 0
					if got := resp.Header.Values("X-Asked"); len(got) != 0 {
						t.Errorf("%s: the subrequest has the challenges %q", what, got)
					}
				}
				wantBlock(t, what, resp, body, 403, challenges)
				continue
			}
			rest := body
			for _, part := range strings.Split(want, "|") {
				_, after, found := strings.Cut(rest, part)
				if !found {
					t.Errorf("%s: got %q, want %q in it", what, body, want)
				}
				rest = after
			}
			if resp.StatusCode != 200 || want != secret && strings.Contains(body, secret) {
				t.Errorf("%s: got status %d and %q, want 200 without the page", what, resp.StatusCode, body)
			}
			wantChallenges(t, what, resp, 0)
		}
	}

	// The requests of mirror and post_action are over when nginx has ended.
	s.quit()
	for _, host := range []string{"open", "enforce", "require", "enforce-there", "require-there"} {
		// /strict/app, /mirror, /mirrored and /post lead there. Two requests for each
		// went through on the open site, and one from a verified agent on the others.
		want := 4
		if host == "open" {
			want = 8
		}
		if got := app.got(host + ".example/app"); got != want {
			t.Errorf("the app got %d requests from the strict location of %s, want %d", got, host, want)
		}
		if got := app.got(host + ".example/cached"); host != "open" && got != 0 {
			t.Errorf("the app got %d requests for the cached page from %s, want none", got, host)
		}
	}
}

func TestErrorPages(t *testing.T) {
	t.Parallel()
	for _, recursive := range []string{"off", "on"} {
		t.Run("recursive_error_pages "+recursive, func(t *testing.T) {
			t.Parallel()
			app := newApp(t)
			rejected := func(mode string) string {
				return `
    server { %%HTTP%% server_name rejected-` + mode + `.example; web_bot_auth ` + mode + `; proxy_set_header Host $host; error_page 400 /page; location = /page { proxy_pass ` + app.URL + `; } }`
			}
			s := start(t, "fake", `
http {
    access_log off;
    recursive_error_pages `+recursive+`;
    default_type text/html;
    server {
        %%HTTP%%
        server_name enforce.example;
        web_bot_auth enforce;
        error_page 403 /denied;
        location / { return 200 "`+secret+`"; }
        location = /denied { web_bot_auth require; return 200 "`+secret+`"; }
    }
    server {
        %%HTTP%%
        server_name require.example;
        web_bot_auth require;
        error_page 403 /denied;
        location / { return 200 "`+secret+`"; }
        location = /denied { return 200 "the error page"; }
    }
    server {
        %%HTTP%%
        server_name named.example;
        web_bot_auth require;
        error_page 403 @denied;
        location / { return 200 "`+secret+`"; }
        location @denied { return 200 "the error page"; }
    }
    server {
        %%HTTP%%
        server_name there.example;
        web_bot_auth observe;
        location / { return 200 "`+secret+`"; }
        location /strict { web_bot_auth require; error_page 403 /strict/denied; return 200 "`+secret+`"; }
        location = /strict/denied { web_bot_auth require; return 200 "the error page"; }
    }
    server {
        %%HTTP%%
        server_name ssi.example;
        web_bot_auth observe;
        location = /strict { web_bot_auth require; error_page 403 /denied; return 200 "`+secret+`"; }
        location = /denied { ssi on; return 200 'the error page <!--# include virtual="/strict/part" -->'; }
        location = /strict/part { web_bot_auth require; return 200 "`+secret+`"; }
    }`+rejected("observe")+rejected("enforce")+rejected("require")+`
}`)
			w := fake(t, s).ready(t)

			for _, path := range []string{"/", "/denied"} {
				resp, body := s.visit(w, "enforce.example", path, genuine)
				wantPage(t, "a verified agent at "+path, resp, body, 200)
			}
			resp, body := s.visit(w, "enforce.example", "/", invalid)
			if recursive == "off" {
				wantBlock(t, "an error page with require", resp, body, 403, 0)
			} else {
				// The block of the error page has the same error page.
				wantPage(t, "an error page with require", resp, body, 403)
				wantChallenges(t, "an error page with require", resp, 0)
			}

			for host, path := range map[string]string{"require": "/", "named": "/", "there": "/strict"} {
				resp, body := s.visit(w, host+".example", path, genuine)
				wantPage(t, "a verified agent at "+host, resp, body, 200)
				resp, body = s.visit(w, host+".example", path, unsigned)
				wantBlock(t, host, resp, body, 403, 1)
				if body != "the error page" {
					t.Errorf("%s: got %q, want the error page", host, body)
				}
			}

			// A subrequest starts as not blocked, whatever happened to its main request.
			resp, body = s.visit(w, "ssi.example", "/denied", genuine)
			wantPage(t, "a part of the error page for a verified agent", resp, body, 200)
			resp, body = s.visit(w, "ssi.example", "/strict", unsigned)
			wantBlock(t, "a part of the error page", resp, body, 403, 1)
			if !strings.Contains(body, "the error page") || !strings.Contains(body, refusal403) {
				t.Errorf("got %q, want the error page with a block in it", body)
			}

			for _, mode := range []string{"observe", "enforce", "require"} {
				what, host := "a rejected request with "+mode, "rejected-"+mode+".example"
				resp, body := s.ask("GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\nHost: " + host + "\r\n").only()
				asked := 1
				if mode == "require" {
					asked = 0
					wantBlock(t, what, resp, body, 403, 1)
				} else {
					wantPage(t, what, resp, body, 400)
					wantChallenges(t, what, resp, 0)
				}
				if got := app.got(host + "/page"); got != asked {
					t.Errorf("%s: the app got %d requests, want %d", what, got, asked)
				}
			}
		})
	}
}

// TestPostAction has sites where nginx sends each request to the app after its
// response. It repeats that, because the location inherits post_action, and the
// site that is off shows how often.
func TestPostAction(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	site := func(name, mode, directives string) string {
		return `
    server {
        %%HTTP%%
        server_name ` + name + `.example;
        web_bot_auth ` + mode + `;
        proxy_set_header Host $host;
        location / { return 200 "` + secret + `"; }
        ` + strings.ReplaceAll(directives, "%APP%", "proxy_pass "+app.URL+"/app;") + `
    }`
	}
	s := start(t, "fake", `
http {
    log_format challenge escape=none "$sent_http_accept_signature";
    access_log access.log challenge;
    default_type text/html;`+
		site("off", "off", `post_action /strict; location = /strict { %APP% }`)+
		site("observe", "observe", `post_action /strict; location = /strict { web_bot_auth require; %APP% }`)+
		site("named", "observe", `post_action @strict; location @strict { web_bot_auth require; rewrite ^ /app break; proxy_pass `+app.URL+`; }`)+
		site("enforce", "enforce", `post_action /strict; location = /strict { %APP% }`)+
		site("require", "require", `post_action /strict; location = /strict { %APP% } error_page 403 /denied; location = /denied { return 200 "the error page"; }`)+
		// Here only a subrequest of the request for post_action is blocked.
		site("part", "observe", `post_action /part;
        location = /part { auth_request /strict; %APP% }
        location = /strict { web_bot_auth require; error_page 403 /strict/page; %APP% }
        location = /strict/page { web_bot_auth require; %APP% }`)+`
}`)
	w := fake(t, s).ready(t)
	lines := 0
	// visit returns how often the app was asked. nginx closes the connection only
	// after the last time.
	visit := func(host, outcome string) (resp *http.Response, body string, asked int, challenges string) {
		t.Helper()
		before := app.got(host + "/app")
		resp, body = s.visit(w, host, "/", outcome)
		lines++
		return resp, body, app.got(host+"/app") - before, s.accessLog(lines)
	}

	_, _, often, _ := visit("off.example", unsigned)
	if often < 2 {
		t.Fatalf("the app of the site that is off got %d requests, so the test is wrong", often)
	}
	for _, tt := range []struct {
		host, outcome string
		blocked       bool // the request itself, before post_action
	}{
		{host: "observe", outcome: unsigned},
		{host: "observe", outcome: invalid},
		{host: "named", outcome: unsigned},
		{host: "enforce", outcome: invalid, blocked: true},
		{host: "require", outcome: unsigned, blocked: true},
		{host: "require", outcome: invalid, blocked: true},
		{host: "part", outcome: unsigned},
	} {
		what, host := fmt.Sprintf("%s with the outcome %q", tt.host, tt.outcome), tt.host+".example"
		resp, body, asked, logged := visit(host, tt.outcome)
		want := ""
		if !tt.blocked {
			wantPage(t, what, resp, body, 200)
			wantChallenges(t, what, resp, 0)
		} else {
			challenges := 0
			if tt.outcome == unsigned {
				challenges, want = 1, challenge(t)
			}
			wantBlock(t, what, resp, body, 403, challenges)
			if tt.host == "require" && body != "the error page" {
				t.Errorf("%s: got %q, want the error page", what, body)
			}
		}
		if asked != 0 {
			t.Errorf("%s: the app got %d requests, want none", what, asked)
		}
		if logged != want {
			t.Errorf("%s: the access log has the challenges %q, want %q", what, logged, want)
		}
	}
	for _, host := range []string{"observe.example", "named.example", "enforce.example", "require.example"} {
		resp, body, asked, _ := visit(host, genuine)
		wantPage(t, "a verified agent at "+host, resp, body, 200)
		if asked != often {
			t.Errorf("a verified agent at %s: the app got %d requests, want %d as on the site that is off", host, asked, often)
		}
	}
}

// TestPostActionOfSubrequest has a client that leaves while a subrequest waits for
// its error page. nginx then runs post_action for that subrequest and not for the
// main request.
func TestPostActionOfSubrequest(t *testing.T) {
	t.Parallel()
	slow := make(chan string, 1)
	var asked atomic.Int64
	app := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			slow <- r.Host
			<-r.Context().Done()
			return
		}
		asked.Add(1)
	}))
	defer app.Close()
	site := func(name, mode, strict, first string) string {
		return `
    server {
        %%HTTP%%
        server_name ` + name + `;
        web_bot_auth ` + mode + `;
        default_type text/html;
        proxy_set_header Host $host;
        error_page 403 /slow;
        location = / { ssi on; return 200 '<!--# include virtual="/strict" -->'; }
        location = /strict { ` + strict + ` ` + first + ` }
        location = /slow { proxy_pass ` + app.URL + `; post_action /strict/app; }
        location = /strict/app { ` + strict + ` proxy_pass ` + app.URL + `; }
    }`
	}
	s := start(t, "fake", checkConf+
		site("off.example", "off", "", "return 403;")+
		site("observe.example", "observe", "web_bot_auth require;", `return 200 "`+secret+`";`)+`
}`)
	fake(t, s).ready(t)
	for i, tt := range []struct {
		host string
		want int64
	}{{"off.example", 1}, {"observe.example", 0}} {
		asked.Store(0)
		c := s.ask("GET / HTTP/1.1\r\nHost: " + tt.host + "\r\n")
		select {
		case <-slow:
		case <-time.After(patience):
			t.Fatalf("%s: the app got no request for the error page within %s", tt.host, patience)
		}
		_ = c.conn.Close()
		// nginx writes the line when all requests have ended.
		s.accessLog(i + 1)
		if got := asked.Load(); got != tt.want {
			t.Errorf("%s: the app got %d requests from post_action, want %d", tt.host, got, tt.want)
		}
	}
}

// TestClientAddressInLog has a front server that names the client in a header. A
// block must come after nginx has read it, or a tool that bans the addresses of
// blocked requests would ban the front server.
func TestClientAddressInLog(t *testing.T) {
	t.Parallel()
	pages := map[string]string{
		"own":    `location / { return 200 "` + secret + `"; }`,
		"return": `error_page 403 /denied; location / { return 200 "` + secret + `"; } location = /denied { return 200 "denied to $remote_addr"; }`,
		// The server block would answer before nginx looks for a location.
		"server": `return 200 "` + secret + `";`,
	}
	bodies := map[string]string{"own": refusal403, "return": "denied to 192.0.2.7", "server": refusal403}
	var sites strings.Builder
	for name, directives := range pages {
		for _, mode := range []string{"enforce", "require"} {
			fmt.Fprintf(&sites, "\n    server { %%%%HTTP%%%% server_name %[1]s.%[2]s.example; web_bot_auth %[2]s; %[3]s }", name, mode, directives)
		}
	}
	s := start(t, "fake", `
http {
    log_format address "$host $status $remote_addr";
    access_log access.log address;
    default_type text/html;
    set_real_ip_from 127.0.0.1;
    real_ip_header X-Forwarded-For;`+sites.String()+`
}`)
	w := fake(t, s).ready(t)
	lines := 0
	for name, want := range bodies {
		for mode, outcome := range map[string]string{"enforce": invalid, "require": unsigned} {
			host := name + "." + mode + ".example"
			head := "GET / HTTP/1.1\r\nHost: " + host + "\r\nX-Forwarded-For: 192.0.2.7\r\nConnection: close\r\n"
			challenges := 1
			if outcome != unsigned {
				head += "Signature: a\r\n"
				challenges = 0
			}
			c := s.ask(head)
			if outcome != unsigned {
				w.judge(w.check().id, outcome)
			}
			resp, body := c.only()
			wantBlock(t, host, resp, body, 403, challenges)
			if !strings.Contains(body, want) {
				t.Errorf("%s: got %q, want %q in it", host, body, want)
			}
			lines++
			if got, want := s.accessLog(lines), host+" 403 192.0.2.7"; got != want {
				t.Errorf("the access log has %q, want %q", got, want)
			}
		}
	}
}

// TestServerBlock has responses that the server block makes before nginx has
// chosen a location, and one from a named location, which skips that step. A
// request with two Host lines is one that nginx rejects itself.
func TestServerBlock(t *testing.T) {
	t.Parallel()
	for name, directives := range map[string]string{
		"return":         `error_page 400 /page; return 200 "` + secret + `";`,
		"if":             `error_page 400 /page; if ($uri = /page) { return 200 "` + secret + `"; }`,
		"rewrite":        `error_page 400 /page; rewrite ^ /other last; location = /other { return 200 "` + secret + `"; }`,
		"named location": `error_page 400 @page; location @page { return 200 "` + secret + `"; }`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, "fake", "http { access_log off;\n"+eachMode(directives)+"}")
			w := fake(t, s).ready(t)
			compare := func(what, mode string, status int, resp *http.Response, body string) {
				t.Helper()
				if mode == "require" {
					wantBlock(t, what, resp, body, 403, 1)
					return
				}
				wantPage(t, what, resp, body, status)
				wantChallenges(t, what, resp, 0)
			}
			for _, mode := range modes {
				host := "Host: " + mode + ".example\r\n"
				resp, body := s.ask("GET / HTTP/1.1\r\n" + host + "Connection: close\r\n" + host).only()
				compare("rejected with "+mode, mode, 400, resp, body)
				if name != "named location" {
					resp, body = s.visit(w, mode+".example", "/page", unsigned)
					compare("unsigned with "+mode, mode, 200, resp, body)
				}
			}
			if name != "named location" {
				resp, body := s.visit(w, "require.example", "/page", genuine)
				compare("verified", "", 200, resp, body)
			}
		})
	}
}

// TestModuleChangesNothing runs the same sites without the module, with it on
// sites that are off and with it on sites that observe. nginx runs the directives
// of a server block once for each request, and each of these shows a second time.
func TestModuleChangesNothing(t *testing.T) {
	t.Parallel()
	directives := map[string]string{
		"rewrite":  `rewrite ^/old/(.*)$ /$1;`,
		"each":     `rewrite ^/(.*)$ /app/$1;`,
		"last":     `rewrite ^/old/(.*)$ /$1 last;`,
		"break":    `rewrite ^/old/(.*)$ /$1 break;`,
		"redirect": `rewrite ^/old/file$ /file redirect; rewrite ^/old/(.*)$ /$1;`,
		"set":      `set $n "${n}s";`,
		"if":       `if ($uri ~ ^/old/) { set $n "${n}i"; rewrite ^/old/(.*)$ /$1; }`,
		"return":   `set $n "${n}r"; if ($uri = /old/file) { return 200 "returned $n"; } rewrite ^/old/(.*)$ /$1;`,
	}
	locations := map[string]string{
		"none":       ``,
		"error_page": `error_page 404 /old/old/file;`,
		"named":      `error_page 404 @named; location @named { set $n "${n}n"; return 200 "named $n $uri"; }`,
		"subrequest": `add_before_body /old/old/file;`,
		"matching": `
            location / { set $n "${n}l"; }
            location = /redirect { try_files /none /old/old/file; }
            location = /named { try_files /none @named; }
            location = /again { rewrite ^ /old/old/file last; }
            location = /parts { ssi on; return 200 '<!--# include virtual="/old/old/file" --> $n'; }
            location @named { set $n "${n}n"; return 200 "named $n $uri"; }`,
	}
	var hosts []string
	var sites strings.Builder
	for directive := range directives {
		for location := range locations {
			host := directive + "." + location + ".example"
			hosts = append(hosts, host)
			fmt.Fprintf(&sites, `
        server {
            %%%%HTTP%%%%
            server_name %s;
            %%MODE%%
            root files;
            %s
            %s
        }`, host, directives[directive], locations[location])
		}
	}
	slices.Sort(hosts)
	conf := `
    http {
        access_log off;
        absolute_redirect off;
        default_type text/html;
        server_names_hash_bucket_size 128;
        set_real_ip_from 127.0.0.1;
        real_ip_header X-Real-IP;
        add_header X-N "$n $remote_addr" always;` + sites.String() + `
    }`

	answers := func(s *server) map[string]string {
		for name, content := range map[string]string{"file": "the file", "old/file": "the old file", "old/old/file": "the older file", "app/file": "the file of the app", "app/app/file": "the wrong file"} {
			path := filepath.Join(s.dir, "files", name)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			// Last-Modified and ETag come from this time.
			if err := os.Chtimes(path, time.Time{}, time.Unix(1e9, 0)); err != nil {
				t.Fatal(err)
			}
		}
		s.run(s.command())
		got := make(map[string]string)
		for _, host := range hosts {
			for _, path := range []string{"/file", "/old/old/file", "/none", "/redirect", "/named", "/again", "/parts"} {
				resp, body := s.ask("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nX-Real-IP: 192.0.2.7\r\nConnection: close\r\n").only()
				resp.Header.Del("Date")
				got[host+path] = fmt.Sprintf("%d %q %q", resp.StatusCode, resp.Header, body)
			}
		}
		return got
	}
	s := newServer(t, "fake", strings.ReplaceAll(conf, "%MODE%", ""))
	s.configure("load_module "+built+"/fake.so;", "")
	plain := answers(s)
	for _, mode := range []string{"off", "observe"} {
		s := newServer(t, "fake", strings.ReplaceAll(conf, "%MODE%", "web_bot_auth "+mode+";"))
		got := answers(s)
		for _, target := range slices.Sorted(maps.Keys(plain)) {
			if got[target] != plain[target] {
				t.Errorf("%s with %s: got %s, want %s as without the module", target, mode, got[target], plain[target])
			}
		}
	}
}

func TestLocationIsStricter(t *testing.T) {
	t.Parallel()
	app := newApp(t)
	const page = `return 200 "` + secret + `";`
	s := start(t, "fake", `
http {
    access_log off;
    server {
        %%HTTP%%
        server_name observe.example;
        web_bot_auth observe;
        location / { `+page+` }
        location /enforce {
            web_bot_auth enforce;
            `+page+`
            location /enforce/same { `+page+` }
            location /enforce/require { web_bot_auth require; `+page+` location /enforce/require/same { `+page+` } }
        }
        location /require { web_bot_auth require; `+page+` }
        location ~ ^/regex { web_bot_auth require; `+page+` }
        location /if/enforce { web_bot_auth enforce; if ($arg_a) { `+page+` } if ($arg_b) { proxy_pass `+app.URL+`; } return 404; }
        location /if/require { web_bot_auth require; if ($arg_a) { `+page+` } if ($arg_b) { proxy_pass `+app.URL+`; } return 404; }
    }
    server {
        %%HTTP%%
        server_name enforce.example;
        web_bot_auth enforce;
        location / { `+page+` }
        location /require { web_bot_auth require; `+page+` }
    }
}`)
	w := fake(t, s).ready(t)
	for target, mode := range map[string]string{
		"observe.example/":                     "observe",
		"observe.example/enforce":              "enforce",
		"observe.example/enforce/same":         "enforce",
		"observe.example/enforce/require":      "require",
		"observe.example/enforce/require/same": "require",
		"observe.example/require":              "require",
		"observe.example/regex":                "require",
		"observe.example/if/enforce?a=1":       "enforce",
		"observe.example/if/require?a=1":       "require",
		"enforce.example/":                     "enforce",
		"enforce.example/require":              "require",
	} {
		host, path, _ := strings.Cut(target, "/")
		for _, outcome := range []string{unsigned, invalid, genuine} {
			what := fmt.Sprintf("%s with the outcome %q", target, outcome)
			resp, body := s.visit(w, host, "/"+path, outcome)
			switch {
			case outcome == unsigned && mode == "require":
				wantBlock(t, what, resp, body, 403, 1)
			case outcome == invalid && mode != "observe":
				wantBlock(t, what, resp, body, 403, 0)
			default:
				wantPage(t, what, resp, body, 200)
				wantChallenges(t, what, resp, 0)
			}
		}
	}
}

// TestBlockWithBody sends requests with a body, and another one on the same
// connection.
func TestBlockWithBody(t *testing.T) {
	t.Parallel()
	const page = `return 200 "` + secret + `";`
	sent := numbers(256 << 10)
	for _, tt := range []struct{ name, host, path, outcome string }{
		{"require in the site", "require.example", "/", unsigned},
		{"enforce in the site", "enforce.example", "/", invalid},
		{"require in the location", "observe.example", "/strict", unsigned},
	} {
		for _, proto := range []string{"h1", "h2", "h3"} {
			t.Run(tt.name+" over "+proto, func(t *testing.T) {
				t.Parallel()
				s := start(t, "fake", `
http {
    access_log off;
    server { %%HTTP%% %%HTTPS%% server_name observe.example; web_bot_auth observe; location / { `+page+` } location = /strict { web_bot_auth require; `+page+` } }
    server { %%HTTP%% %%HTTPS%% server_name enforce.example; web_bot_auth enforce; location / { `+page+` } }
    server { %%HTTP%% %%HTTPS%% server_name require.example; web_bot_auth require; location / { `+page+` } }
}`)
				w := fake(t, s).ready(t)
				// exchange sends one request on the connection that all of them share.
				var exchange func(method, path, outcome, body string) (*http.Response, string)
				if proto == "h1" {
					c := s.ask("GET / HTTP/1.1\r\nHost: observe.example\r\n")
					c.want(secret)
					exchange = func(method, path, outcome, body string) (*http.Response, string) {
						head := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\n", method, path, tt.host, len(body))
						if outcome != unsigned {
							head += "Signature: a\r\n"
						}
						c.ask(head)
						written := make(chan error, 1)
						go func() {
							_, err := io.WriteString(c.conn, body)
							written <- err
						}()
						if outcome != unsigned {
							w.judge(w.check().id, outcome)
						}
						if err := <-written; err != nil {
							t.Fatal(err)
						}
						if err := c.conn.SetReadDeadline(time.Now().Add(patience)); err != nil {
							t.Fatal(err)
						}
						resp, err := http.ReadResponse(c.answers, nil)
						if err != nil {
							t.Fatal(err)
						}
						got, err := io.ReadAll(resp.Body)
						if err != nil {
							t.Fatal(err)
						}
						return resp, string(got)
					}
				} else {
					transport, end := s.transport(proto, s.tls)
					defer end()
					exchange = func(method, path, outcome, body string) (*http.Response, string) {
						r := request(t, method, "https://"+tt.host+path, strings.NewReader(body))
						if outcome != unsigned {
							r.Header.Set("Signature", "a")
						}
						type result struct {
							resp *http.Response
							body []byte
							err  error
						}
						results := make(chan result, 1)
						go func() {
							resp, err := transport.RoundTrip(r)
							if err != nil {
								results <- result{err: err}
								return
							}
							defer resp.Body.Close()
							got, err := io.ReadAll(resp.Body)
							results <- result{resp, got, err}
						}()
						if outcome != unsigned {
							w.judge(w.check().id, outcome)
						}
						select {
						case got := <-results:
							if got.err != nil {
								t.Fatal(got.err)
							}
							return got.resp, string(got.body)
						case <-time.After(patience):
							t.Fatalf("no response within %s", patience)
						}
						return nil, ""
					}
				}

				challenges := 0
				if tt.outcome == unsigned {
					challenges = 1
				}
				for range 2 {
					resp, body := exchange("POST", tt.path, tt.outcome, sent)
					wantBlock(t, "a request with a body", resp, body, 403, challenges)
					resp, body = exchange("GET", tt.path, genuine, "")
					wantPage(t, "the request after it", resp, body, 200)
				}
				if n := s.dialed.Load(); proto != "h1" && n != 1 {
					t.Errorf("the requests used %d connections, want 1", n)
				}
			})
		}
	}
}
