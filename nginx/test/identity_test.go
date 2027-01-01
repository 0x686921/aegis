//go:build linux && nginx

package test

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TecharoHQ/samesame"
)

// identityHeader is the header in which the apps of these tests trust.
const identityHeader = "Web-Bot-Auth-Agent"

// rawApp is an app that keeps each request as it came. The parsers of Go sort
// headers and join those with one name.
type rawApp struct {
	t    *testing.T
	pass string // the directives that send a request to the app
	got  chan []string
}

// field is a header, or a parameter of FastCGI.
type field struct{ name, value string }

func (f field) String() string { return f.name + ": " + f.value }

// newRawApp starts an app behind proxy_pass or fastcgi_pass, as kind says. Both
// also get what nginx has in $http_host and $http_user_agent. They get no
// Content-Length, because over HTTP/3 nginx adds one only when it starts with a
// request before the client has ended it.
func newRawApp(t *testing.T, kind string) *rawApp {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	app := &rawApp{t: t, got: make(chan []string, 100)}
	read := readProxied
	switch kind {
	case "proxy":
		app.pass = fmt.Sprintf(`proxy_pass http://%s; proxy_http_version 1.1; proxy_set_header Connection ""; proxy_set_header Content-Length "";
            proxy_set_header Host $http_host; proxy_set_header X-Seen $http_user_agent;`, l.Addr())
	case "fastcgi":
		read = readFastCGI
		app.pass = fmt.Sprintf(`fastcgi_pass %s; fastcgi_param REQUEST_URI $uri; fastcgi_param SEEN "$http_host $http_user_agent";`, l.Addr())
	default:
		t.Fatalf("no app has the name %q", kind)
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(patience))
				lines, err := read(conn)
				if err != nil {
					lines = []string{"a broken request: " + err.Error()}
				}
				app.got <- lines
			}()
		}
	}()
	return app
}

// readProxied returns the lines of the head of a request, and answers it.
func readProxied(conn net.Conn) (lines []string, err error) {
	r := bufio.NewReader(conn)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if line == "\r\n" {
			break
		}
		lines = append(lines, strings.TrimSuffix(line, "\r\n"))
	}
	_, err = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	return lines, err
}

// readFastCGI returns the parameters of a request, and answers it.
func readFastCGI(conn net.Conn) (lines []string, err error) {
	const (
		endRequest = 3
		params     = 4
		stdin      = 5
		stdout     = 6
	)
	var packed []byte
	for {
		head := make([]byte, 8)
		if _, err := io.ReadFull(conn, head); err != nil {
			return nil, err
		}
		size := int(binary.BigEndian.Uint16(head[4:]))
		content := make([]byte, size+int(head[6]))
		if _, err := io.ReadFull(conn, content); err != nil {
			return nil, err
		}
		if head[1] == params {
			packed = append(packed, content[:size]...)
		}
		if head[1] == stdin && size == 0 {
			break
		}
	}
	length := func() (n int) {
		if packed[0] < 128 {
			n, packed = int(packed[0]), packed[1:]
			return n
		}
		n, packed = int(binary.BigEndian.Uint32(packed)&0x7fffffff), packed[4:]
		return n
	}
	for len(packed) > 0 {
		name, value := length(), length()
		lines = append(lines, field{string(packed[:name]), string(packed[name : name+value])}.String())
		packed = packed[name+value:]
	}
	const page = "Content-Type: text/plain\r\n\r\nok"
	answer := append([]byte{1, stdout, 0, 1, 0, byte(len(page)), 0, 0}, page...)
	answer = append(answer, 1, endRequest, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
	_, err = conn.Write(answer)
	return lines, err
}

// next returns the next request that the app gets.
func (a *rawApp) next(what string) []string {
	a.t.Helper()
	select {
	case lines := <-a.got:
		return lines
	case <-time.After(patience):
		a.t.Fatalf("%s: the app got no request within %s", what, patience)
		return nil
	}
}

// identities returns the headers in lines that a CGI app can take for the
// identity header.
func identities(lines []string) []string {
	plain := func(name string) string {
		return strings.Map(func(c rune) rune {
			if c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
				return c
			}
			return '_'
		}, strings.ToUpper(name))
	}
	return slices.DeleteFunc(slices.Clone(lines), func(line string) bool {
		name, _, _ := strings.Cut(line, ": ")
		return strings.TrimPrefix(plain(name), "HTTP_") != plain(identityHeader)
	})
}

// wantIdentity fails the test unless the app got the identity header once with
// the agent, or not at all when agent is empty.
func wantIdentity(t *testing.T, what string, lines []string, agent string) {
	t.Helper()
	var want []string
	if agent != "" {
		want = []string{identityHeader + ": " + agent}
		if strings.HasPrefix(lines[0], "REQUEST_URI: ") {
			want = []string{"HTTP_WEB_BOT_AUTH_AGENT: " + agent}
		}
	}
	if got := identities(lines); !slices.Equal(got, want) {
		t.Errorf("%s: the app got %q, want %q. The whole request:\n%s", what, got, want, strings.Join(lines, "\n"))
	}
}

// sendFields sends a GET request with exactly these headers in this order. One of
// them is Host. HTTP/2 and HTTP/3 have names in lower case.
func (s *server) sendFields(proto, path string, fields []field) {
	s.t.Helper()
	if proto == "h1" {
		var head strings.Builder
		fmt.Fprintf(&head, "GET %s HTTP/1.1\r\n", path)
		for _, f := range fields {
			head.WriteString(f.String() + "\r\n")
		}
		s.ask(head.String())
		return
	}
	host := fields[slices.IndexFunc(fields, func(f field) bool { return f.name == "Host" })].value
	all := []string{":method", "GET", ":scheme", "https", ":path", path, ":authority", host}
	for _, f := range fields {
		all = append(all, strings.ToLower(f.name), f.value)
	}
	s.stream(proto, all...)
}

// passedOn returns what an app gets for a request with these headers. nginx itself
// makes the one for Host.
func passedOn(kind, proto, path string, fields []field) []string {
	value := func(name string) string {
		for _, f := range fields {
			if f.name == name {
				return f.value
			}
		}
		return ""
	}
	lines := []string{"GET " + path + " HTTP/1.1", "Host: " + value("Host"), "X-Seen: " + value("User-Agent")}
	if kind == "fastcgi" {
		lines = []string{"REQUEST_URI: " + path, "SEEN: " + value("Host") + " " + value("User-Agent"), "HTTP_HOST: " + value("Host")}
	}
	for _, f := range fields {
		switch {
		case f.name == "Host":
			continue
		case kind == "fastcgi":
			f.name = "HTTP_" + strings.ReplaceAll(strings.ToUpper(f.name), "-", "_")
		case proto != "h1":
			f.name = strings.ToLower(f.name)
		}
		lines = append(lines, f.String())
	}
	return lines
}

func TestIdentityHeader(t *testing.T) {
	t.Parallel()
	proxy, fastCGI := newRawApp(t, "proxy"), newRawApp(t, "fastcgi")
	apps := map[string]*rawApp{"/proxy": proxy, "/fastcgi": fastCGI}
	locations := fmt.Sprintf(`
        location /proxy { %s proxy_set_header X-Outcome $web_bot_auth_outcome; }
        location /fastcgi { %s fastcgi_param OUTCOME $web_bot_auth_outcome; }`, proxy.pass, fastCGI.pass)
	s := start(t, "hooked", checkConf+`
    underscores_in_headers on;
    ignore_invalid_headers off;
    server { %%HTTP%% %%HTTPS%% server_name example.com other.example; web_bot_auth_identity_header `+identityHeader+`;`+answering+locations+`}
    server { %%HTTP%% %%HTTPS%% server_name require.example; web_bot_auth require; web_bot_auth_identity_header `+identityHeader+`;
        error_page 400 403 $uri;`+locations+`}
    server { %%HTTP%% %%HTTPS%% server_name unset.example;`+locations+`}
}`)
	a := agent(t)
	s.programReady(a)
	nobody := a
	nobody.origin = "https://127.0.0.1:1"
	names := []string{identityHeader, "web-bot-auth-agent", "WEB-BOT-auth-agent", "Web_Bot_Auth_Agent", "Web.Bot.Auth.Agent", "Web_Bot-Auth.Agent", "Web~Bot!Auth-Agent"}

	for _, proto := range []string{"h1", "h2", "h3"} {
		for path, app := range apps {
			for _, host := range []string{"example.com", "require.example", "unset.example"} {
				for outcome, sign := range map[string]func(*http.Request){
					"verified": func(r *http.Request) { sign(r, a) },
					"invalid": func(r *http.Request) {
						r.Host = "signed.example"
						sign(r, a)
						r.Host = ""
					},
					"unverified": func(r *http.Request) { sign(r, nobody) },
					"unsigned":   func(*http.Request) {},
				} {
					what := fmt.Sprintf("%s request over %s to %s%s", outcome, proto, host, path)
					r := request(t, "GET", "https://"+host+path, nil)
					sign(r)
					for i, name := range names {
						r.Header[name] = []string{fmt.Sprintf("client-%d", i)}
					}
					s.do(r, proto)
					lines := app.next(what)
					if outcome == "unsigned" {
						outcome = "unverified"
					}
					if !slices.ContainsFunc(lines, func(line string) bool {
						return strings.EqualFold(line, "X-Outcome: "+outcome) || line == "OUTCOME: "+outcome
					}) {
						t.Errorf("%s: the app got another outcome in\n%s", what, strings.Join(lines, "\n"))
					}
					own := a.origin + samesame.WellKnownPath
					if host == "unset.example" {
						all := strings.Join(lines, "\n")
						for i, name := range names {
							if value := fmt.Sprintf("client-%d", i); !strings.Contains(all, value) {
								t.Errorf("%s: the app did not get %s on a site without an identity header", what, name)
							}
						}
						if strings.Contains(all, own) {
							t.Errorf("%s: the app got the agent on a site without an identity header in\n%s", what, all)
						}
						continue
					}
					want := ""
					if outcome == "verified" {
						want = own
					}
					wantIdentity(t, what, lines, want)
					if strings.Contains(strings.Join(lines, "\n"), "client-") {
						t.Errorf("%s: the app got a value of the client in\n%s", what, strings.Join(lines, "\n"))
					}
				}
			}
		}
	}
}

// TestOtherHeadersStay puts the identity header in different places among other
// headers. nginx keeps up to 20 headers in each part of its list.
func TestOtherHeadersStay(t *testing.T) {
	t.Parallel()
	// A is the identity header, H is Host, U is User-Agent, S is Signature, and a
	// dot is any other header.
	patterns := map[string]string{
		"first":                         "AHUS..",
		"before Host":                   "U.AHS.",
		"in the middle":                 "HU.A.S.",
		"last":                          "HUS..A",
		"25 times first":                strings.Repeat("A", 25) + "HUS.",
		"25 times in the middle":        "HU" + strings.Repeat("A", 25) + "S.",
		"25 times last":                 "HUS." + strings.Repeat("A", 25),
		"each odd one of 60":            "AHAUASA." + strings.Repeat("A.", 26),
		"each even one of 60":           "HAUASA.A" + strings.Repeat(".A", 26),
		"first of 20":                   "AHUS" + strings.Repeat(".", 16),
		"last of 20":                    "HUS" + strings.Repeat(".", 16) + "A",
		"20th of 21":                    "HUS" + strings.Repeat(".", 16) + "A.",
		"21st of 21":                    "HUS" + strings.Repeat(".", 17) + "A",
		"21st of 23":                    "HUS" + strings.Repeat(".", 17) + "A..",
		"all of the first part":         strings.Repeat("A", 20) + "HUS.",
		"all of the second part":        "HUS" + strings.Repeat(".", 17) + strings.Repeat("A", 20) + ".",
		"all of the last of three":      "HUS" + strings.Repeat(".", 37) + "AA",
		"at both sides of a part's end": "HUS" + strings.Repeat(".", 16) + "AA.",
	}
	for _, kind := range []string{"proxy", "fastcgi"} {
		for _, proto := range []string{"h1", "h2", "h3"} {
			t.Run(kind+" over "+proto, func(t *testing.T) {
				t.Parallel()
				app := newRawApp(t, kind)
				s := start(t, "fake", checkConf+`
    server { %%HTTP%% %%HTTPS%% server_name example.com; web_bot_auth_identity_header `+identityHeader+`; location / { `+app.pass+` } }
}`)
				w := fake(t, s).ready(t)
				for name, pattern := range patterns {
					for _, signed := range []bool{true, false} {
						var sent, others []field
						for i, c := range pattern {
							f := field{fmt.Sprintf("X-Other-%d", i), fmt.Sprint(i)}
							switch c {
							case 'A':
								sent = append(sent, field{identityHeader, "client"})
								continue
							case 'H':
								f = field{"Host", "example.com"}
							case 'U':
								f = field{"User-Agent", "the client's program"}
							case 'S':
								if signed {
									f = field{"Signature", "a"}
								}
							}
							sent, others = append(sent, f), append(others, f)
						}
						what := fmt.Sprintf("%s, signed = %t", name, signed)
						s.sendFields(proto, "/page", sent)
						want := passedOn(kind, proto, "/page", others)
						if signed {
							m := w.check()
							var head strings.Builder
							head.WriteString("GET /page HTTP/1.1\r\n")
							for _, f := range others {
								if proto != "h1" {
									f.name = strings.ToLower(f.name)
								}
								head.WriteString(f.String() + "\r\n")
							}
							if m.head != head.String()+"\r\n" || int(m.lines) != len(others) {
								t.Errorf("%s: the program got %d lines in\n%s\nwant\n%s", what, m.lines, m.head, head.String())
							}
							w.answer(m.id, verified("https://agent.example")...)
							own := field{identityHeader, "https://agent.example"}
							if kind == "fastcgi" {
								own.name = "HTTP_WEB_BOT_AUTH_AGENT"
							}
							want = append(want, own.String())
						}
						if got := app.next(what); !slices.Equal(got, want) {
							t.Errorf("%s: the app got\n%s\nwant\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
						}
					}
				}
			})
		}
	}
}

// TestIdentityHeaderAfterRejection sends requests that nginx rejects before it
// runs the handler that removes the header from all others. A site that is off
// shows what nginx had read by then.
func TestIdentityHeaderAfterRejection(t *testing.T) {
	t.Parallel()
	const mine = identityHeader + ": client\r\n"
	const host = "Host: example.com\r\n"
	rejections := []struct {
		name, head string
		tls        bool // it goes without TLS to the port that expects it
		unread     bool // nginx stops before the headers
	}{
		{name: "a header that is too large", head: "GET / HTTP/1.1\r\n" + host + mine + "X-Long: " + strings.Repeat("a", 9<<10) + "\r\n"},
		{name: "two Host lines", head: "GET / HTTP/1.1\r\n" + mine + host + host},
		{name: "a bad Host", head: "GET / HTTP/1.1\r\n" + mine + "Host: a/b\r\n"},
		{name: "no Host", head: "GET / HTTP/1.1\r\n" + mine},
		{name: "a bad Content-Length", head: "GET / HTTP/1.1\r\n" + host + mine + "Content-Length: 1x\r\n"},
		{name: "a bad header after 20 others", head: "GET / HTTP/1.1\r\n" + host + strings.Repeat("X-Many: 1\r\n", 19) + mine + "Content-Length: 1x\r\n"},
		{name: "HTTP on the port for HTTPS", head: "GET / HTTP/1.1\r\n" + host + mine, tls: true},
		{name: "a bad request line", head: "G=T / HTTP/1.1\r\n" + host + mine, unread: true},
	}
	for _, kind := range []string{"proxy", "fastcgi"} {
		for _, page := range []string{"/page", "@page"} {
			for _, mode := range []string{"off", "observe", "enforce"} {
				t.Run(kind+" in "+page+" with "+mode, func(t *testing.T) {
					t.Parallel()
					app := newRawApp(t, kind)
					// The server block runs its own directives before nginx goes to /page.
					s := start(t, "shipped", checkConf+`
    server {
        %%HTTP%% %%HTTPS%%
        server_name example.com;
        web_bot_auth `+mode+`;
        web_bot_auth_identity_header `+identityHeader+`;
        error_page 400 494 497 `+page+`;
        set $seen $http_web_bot_auth_agent;
        location / { return 200 "no error page"; }
        location `+page+` { `+app.pass+` proxy_set_header X-Set $seen; fastcgi_param SET $seen; }
    }
}`)
					check := func(what string, unread bool) {
						t.Helper()
						lines := app.next(what)
						if !strings.HasPrefix(lines[0], "GET ") && !strings.HasPrefix(lines[0], "REQUEST_URI: ") {
							t.Errorf("%s: the app got %q, want a whole request", what, lines)
						}
						got := strings.Contains(strings.Join(lines, "\n"), "client")
						if want := mode == "off" && !unread; got != want {
							t.Errorf("%s: the app got a value of the client = %t, want %t, in\n%s", what, got, want, strings.Join(lines, "\n"))
						}
					}
					for _, tt := range rejections {
						// nginx refuses to go to a named location without a path.
						if tt.unread && page == "@page" {
							continue
						}
						if tt.tls {
							conn, err := net.Dial("tcp", address(s.tls))
							if err != nil {
								t.Fatal(err)
							}
							defer conn.Close()
							if _, err := io.WriteString(conn, tt.head+"\r\n"); err != nil {
								t.Fatal(err)
							}
						} else {
							s.ask(tt.head)
						}
						check(tt.name, tt.unread)
					}
					for _, proto := range []string{"h2", "h3"} {
						s.stream(proto, ":method", "GET", ":scheme", "https", ":path", "/", ":authority", "example.com", "web-bot-auth-agent", "client", "host", "other.example")
						check("two hosts over "+proto, false)
						// nginx stops at this header, before it has read the last one.
						s.stream(proto, ":method", "GET", ":scheme", "https", ":path", "/", ":authority", "example.com", "web-bot-auth-agent", "client", "X-Upper", "a", "x-last", "b")
						check("a name in upper case over "+proto, false)
					}
				})
			}
		}
	}
}

// TestOffIsOff has a site that is off among sites with the strictest mode.
func TestOffIsOff(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"proxy", "fastcgi"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			app := newRawApp(t, kind)
			s := start(t, "fake", strings.Replace(checkConf, "web_bot_auth observe;", "web_bot_auth require; web_bot_auth_identity_header "+identityHeader+";", 1)+`
    underscores_in_headers on;
    server { %%HTTP%% %%HTTPS%% server_name example.com; location / { `+app.pass+` } }
    server { %%HTTP%% %%HTTPS%% server_name off.example; web_bot_auth off; web_bot_auth_identity_header `+identityHeader+`; location / { `+app.pass+` } }
}`)
			w := fake(t, s).ready(t)
			for _, proto := range []string{"h1", "h2", "h3"} {
				for _, signature := range []string{"Signature", "X-Signature"} {
					sent := []field{
						{identityHeader, "first"}, {"Host", "off.example"}, {"User-Agent", "a"}, {signature, "a"}, {"Signature-Input", "b"},
						{"X-One", "1"}, {"Web_Bot_Auth_Agent", "second"}, {"X-Two", "2"}, {"Signature-Agent", "c"},
					}
					what := signature + " over " + proto
					s.sendFields(proto, "/page", sent)
					if got, want := app.next(what), passedOn(kind, proto, "/page", sent); !slices.Equal(got, want) {
						t.Errorf("%s: the app got\n%s\nwant\n%s", what, strings.Join(got, "\n"), strings.Join(want, "\n"))
					}
				}
			}
			// Had the program got a message about one of these, it would come first.
			s.sendFields("h1", "/last", []field{{"Host", "example.com"}, {"Signature", "a"}, {identityHeader, "client"}})
			m := w.check()
			if !strings.HasPrefix(m.head, "GET /last ") {
				t.Errorf("the message is about %q, want the last request", m.head)
			}
			w.answer(m.id, verified("https://agent.example")...)
			wantIdentity(t, "the last request", app.next("the last request"), "https://agent.example")
		})
	}
}

// TestIdentityHeaderInSubrequests also has what else reads the header inside
// nginx, and requests that reach the app on a second way.
func TestIdentityHeaderInSubrequests(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"proxy", "fastcgi"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			app := newRawApp(t, kind)
			s := start(t, "fake", checkConf+`
    server {
        %%HTTP%%
        server_name example.com;
        web_bot_auth_identity_header `+identityHeader+`;
        default_type text/html;
        error_page 400 /mirror;
        location / { `+app.pass+` }
        location @app { `+app.pass+` }
        location = /auth { auth_request /part; `+app.pass+` }
        location = /mirror { mirror /part; `+app.pass+` }
        location = /ssi { ssi on; return 200 '<!--# include virtual="/part" -->'; }
        location = /error { error_page 404 /part; return 404; }
        location = /named { error_page 404 @app; return 404; }
        location = /variable { return 200 "$http_web_bot_auth_agent"; }
        location = /before { add_before_body /variable; return 200 "|$http_web_bot_auth_agent"; }
    }
}`)
			w := fake(t, s).ready(t)
			for _, outcome := range []string{genuine, invalid, unsigned} {
				want := ""
				if outcome == genuine {
					want = "https://agent.example"
				}
				visit := func(path string) string {
					head := "GET " + path + " HTTP/1.1\r\n" + identityHeader + ": client\r\nHost: example.com\r\nConnection: close\r\n"
					if outcome == unsigned {
						_, body := s.ask(head).only()
						return body
					}
					c := s.ask(head + "Signature: a\r\n")
					w.judge(w.check().id, outcome)
					_, body := c.only()
					return body
				}
				for path, requests := range map[string]int{"/": 1, "/auth": 2, "/mirror": 2, "/ssi": 1, "/error": 1, "/named": 1} {
					visit(path)
					for i := range requests {
						what := fmt.Sprintf("request %d for %s with the outcome %q", i+1, path, outcome)
						wantIdentity(t, what, app.next(what), want)
					}
				}
				for path, want := range map[string]string{"/variable": want, "/before": want + "|" + want} {
					if got := visit(path); got != want {
						t.Errorf("%s with the outcome %q: got %q, want %q", path, outcome, got, want)
					}
				}
			}
			s.ask("GET / HTTP/1.1\r\n" + identityHeader + ": client\r\nHost: example.com\r\nHost: example.com\r\n")
			for i := range 2 {
				what := fmt.Sprintf("request %d for the error page of a rejected request", i+1)
				wantIdentity(t, what, app.next(what), "")
			}
		})
	}
}

// TestOperatorSetsIdentityHeader has directives of nginx for the same header.
// nginx leaves out a header of the request when it finds such a directive for it.
func TestOperatorSetsIdentityHeader(t *testing.T) {
	t.Parallel()
	app := newRawApp(t, "proxy")
	s := start(t, "fake", checkConf+`
    server {
        %%HTTP%%
        server_name example.com;
        web_bot_auth_identity_header `+identityHeader+`;
        location = /other { `+app.pass+` proxy_set_header Web-Bot-Auth-Agent operator; }
        location = /same { `+app.pass+` proxy_set_header web-bot-auth-agent $web_bot_auth_agent; }
        location = /none { `+app.pass+` proxy_set_header Web-Bot-Auth-Agent ""; }
    }
}`)
	w := fake(t, s).ready(t)
	for path, want := range map[string][]string{
		"/other": {"Web-Bot-Auth-Agent: operator"},
		"/same":  {"web-bot-auth-agent: https://agent.example"},
		"/none":  nil,
	} {
		s.sendFields("h1", path, []field{{"Host", "example.com"}, {identityHeader, "client"}, {"Signature", "a"}})
		w.judge(w.check().id, genuine)
		lines := app.next(path)
		if got := identities(lines); !slices.Equal(got, want) {
			t.Errorf("%s: the app got %q, want %q. The whole request:\n%s", path, got, want, strings.Join(lines, "\n"))
		}
	}
}
