//go:build linux && nginx

package test

import (
	"net/http"
	"slices"
	"strings"
	"testing"
)

const pageConf = `
http {
    server {
        %%HTTP%%
        %%HTTPS%%
        location / { return 200 "page"; }
    }
}`

func TestModuleLoads(t *testing.T) {
	t.Parallel()
	s := start(t, "shipped", pageConf)
	for proto, want := range map[string]string{"h1": "HTTP/1.1", "h2": "HTTP/2.0", "h3": "HTTP/3.0"} {
		r, err := http.NewRequest("GET", "https://example.com/", nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, body := s.do(r, proto)
		if resp.Proto != want || resp.StatusCode != 200 || body != "page" {
			t.Errorf("%s: got %s, status %d and %q, want %s, status 200 and the page", proto, resp.Proto, resp.StatusCode, body, want)
		}
	}
}

func TestVariantsLoad(t *testing.T) {
	t.Parallel()
	for _, module := range []string{"shipped", "hooked", "fake", "other", "missing"} {
		if output, ok := configTest(t, module, pageConf); !ok {
			t.Errorf("%s: nginx -t refused the config:\n%s", module, output)
		}
	}
}

// The tests below show that the bench itself does what later tests rely on.

func TestConfigTestNamesTheLine(t *testing.T) {
	t.Parallel()
	output, ok := configTest(t, "shipped", "\nhttp {\n    no_such_directive;\n}")
	if want := `unknown directive "no_such_directive"`; ok || !strings.Contains(output, want) || !strings.Contains(output, "nginx.conf:3") {
		t.Errorf("ok = %t and output = %q, want a refusal with %q in line 3", ok, output, want)
	}
}

func TestConfigFaults(t *testing.T) {
	t.Parallel()
	const (
		refusal = "nginx: [emerg] unknown directive in nginx.conf:3"
		alert   = "nginx: [alert] something is wrong"
		asan    = "==2==ERROR: AddressSanitizer: heap-use-after-free"
		ubsan   = "a.c:1:2: runtime error: signed integer overflow"
	)
	for _, tt := range []struct {
		name   string
		output string
		code   int
		want   []string
	}{
		{name: "accepted", output: "nginx: [warn] a warning\nnginx: test is successful"},
		{name: "refused", output: refusal, code: 1},
		{name: "accepted with emerg", output: refusal, want: []string{refusal}},
		{name: "accepted with a UBSan report", output: ubsan, want: []string{ubsan}},
		{name: "refused with other faults", output: refusal + "\n" + alert + "\n" + asan + "\n" + ubsan, code: 1, want: []string{alert, asan, ubsan}},
		{name: "ended by a signal", output: refusal, code: -1, want: []string{refusal, "exit code -1"}},
		{name: "another exit code", code: 2, want: []string{"exit code 2"}},
	} {
		if got := configFaults(tt.output, tt.code); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestPlainAndRawRequests(t *testing.T) {
	t.Parallel()
	s := start(t, "shipped", pageConf)
	r, err := http.NewRequest("GET", "http://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, body := s.do(r, "h1"); resp.TLS != nil || body != "page" {
		t.Errorf("over http: TLS = %v and body = %q, want the page without TLS", resp.TLS, body)
	}
	got := s.raw("GET / HTTP/1.1\r\nHost: example.com\r\n\r\nGET / HTTP/1.0\r\n\r\n")
	if n := strings.Count(got, "HTTP/1.1 200 OK"); n != 2 {
		t.Errorf("%d responses to two raw requests, want 2:\n%s", n, got)
	}
}

func TestReloadReopenQuit(t *testing.T) {
	t.Parallel()
	s := start(t, "shipped", "worker_processes 2;"+pageConf)
	old := s.running()
	s.reload()
	now := s.running()
	if len(old) != 2 || len(now) != 2 || slices.ContainsFunc(now, func(pid string) bool { return slices.Contains(old, pid) }) {
		t.Errorf("workers = %q before the reload and %q after it, want two and two others", old, now)
	}
	if !strings.Contains(s.log(), "reconfiguring") {
		t.Error("the log has nothing about the reload")
	}
	s.reopen()
	if log := s.log(); strings.Contains(log, "reconfiguring") {
		t.Errorf("the log after a rotation still has old lines:\n%s", log)
	}
	s.quit()
	if !strings.Contains(s.log(), "gracefully shutting down") {
		t.Error("the new log has nothing about the end of nginx")
	}
}

func TestUnexpected(t *testing.T) {
	t.Parallel()
	const log = `2026/01/01 00:00:00 [notice] 1#1: worker process 2 exited with code 0
2026/01/01 00:00:00 [alert] 1#1: worker process 2 exited on signal 11
2026/01/01 00:00:00 [emerg] 1#1: unknown directive
==2==ERROR: AddressSanitizer: heap-use-after-free
a.c:1:2: runtime error: signed integer overflow
`
	lines := strings.Split(strings.TrimSpace(log), "\n")
	if got := unexpected(log, nil); !slices.Equal(got, lines[1:]) {
		t.Errorf("without allowed text: %q, want %q", got, lines[1:])
	}
	if got := unexpected(log, []string{"signal 11", "unknown"}); !slices.Equal(got, lines[3:]) {
		t.Errorf("with allowed text: %q, want %q", got, lines[3:])
	}
}
