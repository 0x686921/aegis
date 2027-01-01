//go:build linux && nginx

package test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// startWithNeighbor runs a site in front of app with the module variant fake and
// with the module in the folder neighbor. That one reads all variables before the
// check, and after it adds a header with the outcome that it read.
func startWithNeighbor(t *testing.T, app *rawApp) *server {
	t.Helper()
	s := newServer(t, "fake", checkConf+`
    server {
        %%HTTP%%
        server_name example.com;
        web_bot_auth_identity_header `+identityHeader+`;
        location / { `+app.pass+` }
        location = /variables { `+app.pass+` proxy_set_header X-Variables "`+outcome+`"; }
    }
}`)
	s.configure("daemon off;", "load_module "+built+"/neighbor.so; daemon off;")
	s.run(s.command())
	return s
}

func TestVariablesReadBeforeTheCheck(t *testing.T) {
	t.Parallel()
	app := newRawApp(t, "proxy")
	s := startWithNeighbor(t, app)
	w := fake(t, s).ready(t)
	for _, tt := range []struct {
		want   string
		answer []string
	}{
		{want: fromAgent("https://agent.example"), answer: verified("https://agent.example")},
		// Only this answer changes the variable for signed.
		{want: noSignature, answer: []string{"unverified", "no_signature", "", "", "", "0", "403"}},
	} {
		s.ask("GET /variables HTTP/1.1\r\nHost: example.com\r\nSignature: a\r\n")
		w.answer(w.check().id, tt.answer...)
		lines := app.next(tt.want)
		if !slices.Contains(lines, "X-Neighbor: unverified") {
			t.Errorf("nobody read the variables before the check, so the test is wrong. The app got\n%s", strings.Join(lines, "\n"))
		}
		if want := "X-Variables: " + tt.want; !slices.Contains(lines, want) {
			t.Errorf("the app got\n%s\nwant %s in it", strings.Join(lines, "\n"), want)
		}
	}
}

// TestBlockBeforeNeighbor has a path for which the other module answers before
// nginx looks for a location. That module is loaded last, so its handlers run
// first in each phase.
func TestBlockBeforeNeighbor(t *testing.T) {
	t.Parallel()
	s := newServer(t, "fake", "http { access_log off;\n"+eachMode("")+"}")
	s.configure("daemon off;", "load_module "+built+"/neighbor.so; daemon off;")
	s.run(s.command())
	w := fake(t, s).ready(t)
	for _, tt := range []struct {
		mode, outcome      string
		status, challenges int
	}{
		{mode: "observe", outcome: unsigned, status: 204},
		{mode: "observe", outcome: invalid, status: 204},
		{mode: "enforce", outcome: unsigned, status: 204},
		{mode: "enforce", outcome: invalid, status: 403},
		{mode: "enforce", outcome: genuine, status: 204},
		{mode: "require", outcome: unsigned, status: 403, challenges: 1},
		{mode: "require", outcome: invalid, status: 403},
		{mode: "require", outcome: genuine, status: 204},
	} {
		what := fmt.Sprintf("%s with the outcome %q", tt.mode, tt.outcome)
		resp, _ := s.visit(w, tt.mode+".example", "/neighbor", tt.outcome)
		if resp.StatusCode != tt.status {
			t.Errorf("%s: got status %d, want %d", what, resp.StatusCode, tt.status)
		}
		wantChallenges(t, what, resp, tt.challenges)
	}
}

func TestHeaderAddedAfterTheCheck(t *testing.T) {
	t.Parallel()
	app := newRawApp(t, "proxy")
	s := startWithNeighbor(t, app)
	// A is the identity header, and a dot is any other header. A request in
	// HTTP/1.0 needs no Host, so it can have the identity header alone. nginx
	// keeps up to 20 headers in each part of its list.
	for _, pattern := range []string{"A", strings.Repeat("A", 20), strings.Repeat("A", 21), "A.", ".A", ".A.", strings.Repeat(".", 20) + "A"} {
		head := "GET http://example.com/page HTTP/1.0\r\n"
		want := []string{"GET /page HTTP/1.1"}
		for _, c := range pattern {
			if c == 'A' {
				head += identityHeader + ": client\r\n"
				continue
			}
			head += "X-Other: 1\r\n"
			want = append(want, "X-Other: 1")
		}
		want = append(want, "X-Neighbor: unverified")
		s.ask(head)
		// Without a Host from the client, nginx 1.31 sends one of its own and nginx
		// 1.30 sends none.
		got := slices.DeleteFunc(app.next(pattern), func(line string) bool { return strings.HasPrefix(line, "Host: ") })
		if !slices.Equal(got, want) {
			t.Errorf("%s: the app got\n%s\nwant\n%s", pattern, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
}
