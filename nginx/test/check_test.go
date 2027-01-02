//go:build linux && nginx

package test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TecharoHQ/samesame"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/quicvarint"
)

// outcome has the six variables of the module.
const outcome = "$web_bot_auth_outcome|$web_bot_auth_signed|$web_bot_auth_reason|$web_bot_auth_agent|$web_bot_auth_keyid|$web_bot_auth_label"

// answering is a location that answers with the six variables.
const answering = ` location / { return 200 "` + outcome + `"; } `

// checkConf is the start of a config. The server blocks and a bracket follow. An
// ordinary user can run it too, because nginx makes no folder outside its own.
const checkConf = `
http {
    web_bot_auth observe;
    log_format outcome "$status ` + outcome + `";
    access_log access.log outcome;
    client_body_temp_path temp1;
    proxy_temp_path temp2;
    fastcgi_temp_path temp3;
    uwsgi_temp_path temp4;
    scgi_temp_path temp5;
`

// exampleConf is a config with one site.
const exampleConf = checkConf + "server { %%HTTP%% %%HTTPS%% server_name example.com; location = /status { stub_status; }" + answering + "} }"

// The answers of a location with the six variables.
const (
	noSignature  = "unverified|false|no_signature|||"
	wrongHost    = "unverified|true|wrong_host|||"
	malformed    = "invalid|true|malformed|||"
	insecure     = "invalid|true|insecure_transport|||"
	noDiscovery  = "unverified|true|discovery_failed|||"
	stuck        = "unverified|true|verifier_unavailable|||"
	notChecked   = "unverified|true|not_checked|||"
	notCheckedNo = "unverified|false|not_checked|||"
)

// fromAgent is the answer for a request that a fake program has verified.
func fromAgent(agent string) string {
	return "verified|true||" + agent + "|key|sig1"
}

// outcome is the answer for a verified request of a.
func (a testAgent) outcome() string {
	a.t.Helper()
	signer, err := samesame.NewSigner(a.key, samesame.SignerOptions{AgentOrigin: a.origin})
	if err != nil {
		a.t.Fatal(err)
	}
	return "verified|true||" + a.origin + samesame.WellKnownPath + "|" + signer.KeyID() + "|sig1"
}

func request(t *testing.T, method, url string, body io.Reader) *http.Request {
	t.Helper()
	r, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type reply struct {
	body string
	err  error
}

// send sends r and returns where its reply comes.
func send(transport http.RoundTripper, r *http.Request) <-chan reply {
	replies := make(chan reply, 1)
	go func() {
		resp, err := transport.RoundTrip(r)
		if err != nil {
			replies <- reply{err: err}
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		replies <- reply{string(b), err}
	}()
	return replies
}

// next waits for a reply and checks its body.
func next(t *testing.T, what string, replies <-chan reply, want string) {
	t.Helper()
	select {
	case got := <-replies:
		if got.err != nil || got.body != want {
			t.Errorf("%s: got %q (%v), want %q", what, got.body, got.err, want)
		}
	case <-time.After(patience):
		t.Fatalf("%s: no response within %s", what, patience)
	}
}

// accessLog waits until the access log has n lines and returns the last one.
func (s *server) accessLog(n int) string {
	s.t.Helper()
	var lines []string
	s.wait("a line in the access log", func() bool {
		b, _ := os.ReadFile(filepath.Join(s.dir, "access.log"))
		lines = strings.Split(string(b), "\n")
		return len(lines) > n
	})
	if len(lines) != n+1 {
		s.t.Fatalf("the access log has %d lines, want %d", len(lines)-1, n)
	}
	return lines[n-1]
}

// programReady waits until the program verifies a request. On a busy machine it
// can need more than the second for which a request waits.
func (s *server) programReady(a testAgent) {
	s.t.Helper()
	s.wait("a first verified request", func() bool { return s.signed(a, sign) == a.outcome() })
}

func TestVerified(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, conf string
		user       uint32
	}{
		{name: "root"},
		{name: "ordinary user", user: workerUser},
		{name: "master_process off", conf: "master_process off;"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := newServer(t, "hooked", tt.conf+exampleConf)
			cmd := s.command()
			if tt.user != 0 {
				if err := os.Chown(s.dir, workerUser, workerGroup); err != nil {
					t.Fatal(err)
				}
				cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: tt.user, Gid: workerGroup}}
			}
			s.run(cmd)
			a := agent(t)
			s.programReady(a)
			for _, proto := range []string{"h1", "h2", "h3"} {
				r := request(t, "GET", "https://example.com/a%20b?c=d", nil)
				sign(r, a)
				if _, body := s.do(r, proto); body != a.outcome() {
					t.Errorf("%s: got %q, want %q", proto, body, a.outcome())
				}
			}
		})
	}
}

func TestUnsigned(t *testing.T) {
	t.Parallel()
	s := start(t, "fake", exampleConf)
	w := fake(t, s).ready(t)
	for _, proto := range []string{"h1", "h2", "h3"} {
		r := request(t, "GET", "https://example.com/", nil)
		r.Header.Set("Signature-Agent", "a")
		r.Header.Set("X-Signature", "a")
		if _, body := s.do(r, proto); body != noSignature {
			t.Errorf("%s: got %q, want %q", proto, body, noSignature)
		}
	}
	s.ask("GET http://example.com/ HTTP/1.1\r\nHost: other.example\r\n").want(noSignature)
	s.ask("GET / HTTP/1.1\r\nHost: unknown.example\r\n").want(noSignature)
	// HTTP/0.9 has neither headers nor a status line.
	if got := s.raw("GET /\r\n"); got != noSignature {
		t.Errorf("HTTP/0.9: got %q, want %q", got, noSignature)
	}

	// Had the program got a message about one of these, it would come first.
	for _, name := range []string{"Signature-Input", "sIGNATURE-iNPUT", "Signature"} {
		line := name + ": a\r\n"
		c := s.ask("GET / HTTP/1.1\r\nHost: example.com\r\n" + strings.Repeat("X-Many: 1\r\n", 45) + line)
		m := w.check()
		if !strings.Contains(m.head, line) {
			t.Errorf("the message is about %q, want the request with %s", m.head, name)
		}
		w.answer(m.id, "unverified", "no_signature", "", "", "", "0", "403")
		c.want(noSignature)
	}
	c := s.ask(signedHead)
	w.answer(w.check().id, "unverified", "key_unknown", "", "", "", "0", "403")
	c.want("unverified|true|key_unknown|||")
}

// TestHosts compares the module with nginx. Every host reaches the site on
// %%HTTP%%, and on %%HTTPS%% only one that nginx routes to it by a name.
func TestHosts(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		names      string
		fit, other []string
	}{
		{
			names: "example.com",
			fit:   []string{"example.com", "EXAMPLE.com", "example.com:8443", "example.com.", "Example.Com.:80"},
			other: []string{"a.example.com", "xexample.com", "example.co", "example.org", "example.com.evil.example", "127.0.0.1"},
		},
		{
			names: "*.a.com",
			fit:   []string{"b.a.com", "C.b.A.com:80", ".a.com"},
			other: []string{"a.com", "xa.com", "b.a.com.evil.example", "com", "b.a.co"},
		},
		{
			names: ".a.com",
			fit:   []string{"a.com", "A.com:80", "b.a.com", "c.b.a.com."},
			other: []string{"xa.com", "com", "a.com.evil.example", "b.a.co"},
		},
		{
			names: "www.*",
			fit:   []string{"www.a.com", "WWW.a:80", "www.b.c.d"},
			other: []string{"www", "www.", "wwwa.com", "a.www.com", "w.a.com"},
		},
		{
			names: "www.a.*",
			fit:   []string{"www.a.com", "www.a.b.c"},
			other: []string{"www.a", "www.ab.com", "www.b.com"},
		},
		{
			names: `"~^(?<part>[a-z]+)\.a\.(com|org)$"`,
			fit:   []string{"b.a.com", "B.a.org:80"},
			other: []string{"a.com", "1.a.com", "b.a.com.evil.example", "bxa.com"},
		},
		{
			names: "first.example *.second.example ~third",
			fit:   []string{"first.example", "a.second.example", "a.third.example"},
			other: []string{"second.example", "a.first.example"},
		},
		{
			names: `""`,
			other: []string{"example.com", "_"},
		},
	} {
		t.Run(tt.names, func(t *testing.T) {
			t.Parallel()
			s := start(t, "fake", checkConf+`
    server { %%HTTPS%% server_name default.example; web_bot_auth off; location / { return 200 "elsewhere"; } }
    server { %%HTTP%% %%HTTPS%% server_name `+tt.names+`;`+answering+`}
}`)
			w := fake(t, s).ready(t)
			routed := func(host string) bool {
				return !strings.HasSuffix(s.raw("GET / HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"), "elsewhere")
			}
			signed := func(host string) *client {
				return s.ask("GET / HTTP/1.1\r\nHost: " + host + "\r\nSignature: a\r\n")
			}
			for _, host := range tt.other {
				if routed(host) {
					t.Errorf("nginx finds %q by a name, so the test is wrong", host)
				}
				signed(host).want(wrongHost)
			}
			s.ask("GET / HTTP/1.0\r\nSignature: a\r\n").want(wrongHost)
			for _, host := range tt.fit {
				if !routed(host) {
					t.Errorf("nginx does not find %q by a name, so the test is wrong", host)
				}
				c := signed(host)
				m := w.check()
				if !strings.Contains(m.head, "Host: "+host+"\r\n") {
					t.Errorf("the message is about %q, want the host %s", m.head, host)
				}
				w.answer(m.id, verified("https://agent.example")...)
				c.want(fromAgent("https://agent.example"))
			}
		})
	}
}

func TestTwoHosts(t *testing.T) {
	t.Parallel()
	const conf = checkConf + "server { %%HTTP%% %%HTTPS%% server_name example.com other.example;" + answering + "} }"
	t.Run("h1", func(t *testing.T) {
		t.Parallel()
		s := start(t, "fake", conf)
		w := fake(t, s).ready(t)
		for _, tt := range []struct {
			line, host string
			asked      bool
		}{
			{line: "http://other.example/ HTTP/1.1", host: "example.com"},
			{line: "http://example.com/ HTTP/1.1", host: "other.example"},
			{line: "http://example.com/ HTTP/1.1", host: "unknown.example"},
			{line: "http://unknown.example/ HTTP/1.1", host: "example.com"},
			{line: "http://example.com/ HTTP/1.0", host: "other.example"},
			{line: "http://example.com:8443/ HTTP/1.1", host: "example.com:9443"},
			{line: "http://example.com:80/ HTTP/1.1", host: "example.com"},
			{line: "http://example.com/ HTTP/1.1", host: "example.com:80"},
			{line: "http://example.com./ HTTP/1.1", host: "example.com"},
			{line: "http://example.com/ HTTP/1.1", host: "example.com", asked: true},
			{line: "http://EXAMPLE.com:8443?a HTTP/1.1", host: "example.COM:8443", asked: true},
			{line: "http://example.com/ HTTP/1.0", asked: true},
			{line: "/ HTTP/1.1", host: "example.com", asked: true},
		} {
			head := "GET " + tt.line + "\r\n"
			if tt.host != "" {
				head += "Host: " + tt.host + "\r\n"
			}
			c := s.ask(head + "Signature: a\r\n")
			if !tt.asked {
				c.want(malformed)
				continue
			}
			m := w.check()
			if target, _, _ := strings.Cut(tt.line, " "); !strings.HasPrefix(m.head, "GET "+target+" ") {
				t.Errorf("the message is about %q, want the target %s", m.head, target)
			}
			w.answer(m.id, verified("https://agent.example")...)
			c.want(fromAgent("https://agent.example"))
		}
		s.ask("GET http://unknown.example/ HTTP/1.0\r\nSignature: a\r\n").want(wrongHost)
	})
	for _, proto := range []string{"h2", "h3"} {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			s := start(t, "fake", conf)
			fake(t, s).ready(t)
			s.stream(proto, ":method", "GET", ":scheme", "https", ":path", "/", ":authority", "example.com", "signature", "a", "host", "other.example")
			if got, want := s.accessLog(1), "400 "+notChecked; got != want {
				t.Errorf("the access log has %q, want %q", got, want)
			}
		})
	}
}

// stream sends a request over h2 or h3 that has exactly these names and values.
// The clients of Go send only one host. Its connection stays open until the test
// ends.
func (s *server) stream(proto string, fields ...string) {
	s.t.Helper()
	// Each text is shorter than 127 bytes, so its length takes one byte.
	var block []byte
	for i := 0; i < len(fields); i += 2 {
		name, value := fields[i], fields[i+1]
		if proto == "h2" {
			block = append(block, 0, byte(len(name)))
		} else if block = append(block, 0x20|byte(min(len(name), 7))); len(name) >= 7 {
			block = append(block, byte(len(name)-7))
		}
		block = append(append(append(block, name...), byte(len(value))), value...)
	}
	if proto == "h2" {
		conn, err := net.Dial("tcp", address(s.http))
		if err != nil {
			s.t.Fatal(err)
		}
		s.t.Cleanup(func() { _ = conn.Close() })
		const endOfStreamAndHeaders = 5
		packet := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + "\x00\x00\x00\x04\x00\x00\x00\x00\x00" +
			string([]byte{0, byte(len(block) >> 8), byte(len(block)), 1, endOfStreamAndHeaders, 0, 0, 0, 1}) + string(block)
		if _, err := io.WriteString(conn, packet); err != nil {
			s.t.Fatal(err)
		}
		return
	}
	ctx, cancel := context.WithTimeout(s.t.Context(), patience)
	defer cancel()
	conn, err := quic.DialAddr(ctx, address(s.tls), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h3"}}, nil)
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { _ = conn.CloseWithError(0, "") })
	stream, err := conn.OpenStream()
	if err != nil {
		s.t.Fatal(err)
	}
	block = append([]byte{0, 0}, block...)
	if _, err := stream.Write(append(quicvarint.Append([]byte{1}, uint64(len(block))), block...)); err != nil {
		s.t.Fatal(err)
	}
	_ = stream.Close()
}

// TestScheme uses the shipped program. It connects to no key directory on a
// loopback address, so discovery_failed means that the scheme was https.
func TestScheme(t *testing.T) {
	t.Parallel()
	const realIP = ` set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP; location / { add_header X-Address $remote_addr; return 200 "` + outcome + `"; } }
`
	s := start(t, "shipped", checkConf+`
    server { %%HTTP%% %%HTTPS%% server_name none.example;`+answering+`}
    server { %%HTTP%% %%HTTPS%% server_name listed.example; web_bot_auth_trusted_proxy 192.0.2.1 127.0.0.0/8;`+realIP+`
    server { %%HTTP%% %%HTTPS%% server_name other.example; web_bot_auth_trusted_proxy 192.0.2.0/24 unix:;`+realIP+`
    server { listen unix:proxy.sock; server_name unix.example; web_bot_auth_trusted_proxy unix:;`+answering+`}
    server { listen unix:proxy.sock; server_name other-unix.example; web_bot_auth_trusted_proxy 0.0.0.0/0 ::/0;`+answering+`}
}`)
	a := agent(t)
	signed := func(url string, proto ...string) *http.Request {
		r := request(t, "GET", url, nil)
		if proto != nil {
			r.Header["X-Forwarded-Proto"] = proto
		}
		sign(r, a)
		return r
	}
	plain, endPlain := s.transport("h1", s.http)
	defer endPlain()
	secure, endSecure := s.transport("h1", s.tls)
	defer endSecure()
	unix := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return net.Dial("unix", filepath.Join(s.dir, "proxy.sock"))
	}}
	defer unix.CloseIdleConnections()
	s.wait("the program", func() bool {
		return (<-send(secure, signed("https://none.example/"))).body == noDiscovery
	})

	for _, tt := range []struct {
		transport http.RoundTripper
		url       string
		proto     []string
		realIP    string
		want      string
	}{
		{transport: plain, url: "http://none.example/", want: insecure},
		{transport: plain, url: "http://none.example/", proto: []string{"https"}, want: insecure},
		{transport: secure, url: "https://none.example/", proto: []string{"http"}, want: noDiscovery},

		{transport: plain, url: "http://listed.example/", want: insecure},
		{transport: plain, url: "http://listed.example/", proto: []string{"https"}, want: noDiscovery},
		{transport: plain, url: "http://listed.example/", proto: []string{"http", "https"}, want: noDiscovery},
		{transport: plain, url: "http://listed.example/", proto: []string{"http", "wss"}, want: noDiscovery},
		{transport: plain, url: "http://listed.example/", proto: []string{"https", "http"}, want: insecure},
		{transport: plain, url: "http://listed.example/", proto: []string{"https", "HTTPS"}, want: insecure},
		{transport: plain, url: "http://listed.example/", proto: []string{"https", ""}, want: insecure},
		{transport: plain, url: "http://listed.example/", proto: []string{"http, https"}, want: insecure},
		{transport: secure, url: "https://listed.example/", want: noDiscovery},
		{transport: secure, url: "https://listed.example/", proto: []string{"https", "http"}, want: insecure},

		// Requests for one host share a connection, so the last one of these comes
		// after real_ip has changed the address of that connection.
		{transport: plain, url: "http://other.example/", proto: []string{"https"}, want: insecure},
		{transport: plain, url: "http://other.example/", proto: []string{"https"}, realIP: "192.0.2.7", want: insecure},
		{transport: plain, url: "http://other.example/", proto: []string{"https"}, realIP: "192.0.2.7", want: insecure},
		{transport: plain, url: "http://listed.example/", proto: []string{"https"}, realIP: "198.51.100.7", want: noDiscovery},
		{transport: plain, url: "http://listed.example/", proto: []string{"https"}, realIP: "198.51.100.7", want: noDiscovery},

		{transport: unix, url: "http://unix.example/", want: insecure},
		{transport: unix, url: "http://unix.example/", proto: []string{"https"}, want: noDiscovery},
		{transport: unix, url: "http://other-unix.example/", proto: []string{"https"}, want: insecure},
	} {
		r := signed(tt.url, tt.proto...)
		if tt.realIP != "" {
			r.Header.Set("X-Real-IP", tt.realIP)
		}
		resp, err := tt.transport.RoundTrip(r)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || string(body) != tt.want {
			t.Errorf("%s with %q and the address %q: got %q (%v), want %q", tt.url, tt.proto, tt.realIP, body, err, tt.want)
		}
		if got := resp.Header.Get("X-Address"); tt.realIP != "" && got != tt.realIP {
			t.Errorf("nginx took the address %q, so the test is wrong", got)
		}
	}
	if n := s.dialed.Load(); n != 5 {
		t.Errorf("the requests used %d connections, want one for each of 3 hosts without TLS and 2 with it", n)
	}
	for _, proto := range []string{"h2", "h3"} {
		if _, body := s.do(signed("https://none.example/"), proto); body != noDiscovery {
			t.Errorf("%s: got %q, want %q", proto, body, noDiscovery)
		}
	}
}

// TestTrustedProxyInHTTP tells the schemes apart as TestScheme does.
func TestTrustedProxyInHTTP(t *testing.T) {
	t.Parallel()
	s := start(t, "shipped", checkConf+`
    web_bot_auth_trusted_proxy 127.0.0.1;
    server { %%HTTP%% server_name inherits.example;`+answering+`}
    server { %%HTTP%% server_name own.example; web_bot_auth_trusted_proxy 192.0.2.1;`+answering+`}
}`)
	a := agent(t)
	get := func(host string) string {
		r := request(t, "GET", "http://"+host+"/", nil)
		r.Header.Set("X-Forwarded-Proto", "https")
		sign(r, a)
		_, body := s.do(r, "h1")
		return body
	}
	s.wait("the program", func() bool { return get("own.example") != stuck })
	if got := get("inherits.example"); got != noDiscovery {
		t.Errorf("without a list of its own: got %q, want %q", got, noDiscovery)
	}
	if got := get("own.example"); got != insecure {
		t.Errorf("with a list of its own: got %q, want %q", got, insecure)
	}
}

func TestOwnAnswer(t *testing.T) {
	t.Parallel()
	for _, proto := range []string{"h2", "h3"} {
		t.Run("streams of "+proto, func(t *testing.T) {
			t.Parallel()
			const streams = 20
			s := start(t, "fake", exampleConf)
			w := fake(t, s).ready(t)
			transport, end := s.transport(proto, s.tls)
			defer end()
			name := func(i int) string { return fmt.Sprintf("https://%d.example", i) }
			signed := func(ctx context.Context) *http.Request {
				r := request(t, "GET", "https://example.com/", nil)
				r.Header.Set("Signature", "a")
				return r.WithContext(ctx)
			}

			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			leaves := func(i int) bool { return i%2 == 1 }
			replies := make([]<-chan reply, streams)
			ids := make([]uint64, streams)
			for i := range streams {
				of := t.Context()
				if leaves(i) {
					of = ctx
				}
				replies[i] = send(transport, signed(of))
				ids[i] = w.check().id
			}
			leave()
			cancelled := make(map[uint64]bool)
			for range streams / 2 {
				m, err := w.read()
				if i := slices.Index(ids, m.id); err != nil || !m.cancel || i < 0 || !leaves(i) || cancelled[m.id] {
					t.Fatalf("got %+v (%v), want one cancel for each stream that left", m, err)
				}
				cancelled[m.id] = true
			}
			for i := streams - 1; i >= 0; i-- {
				w.answer(ids[i], verified(name(i))...)
			}
			for i := range streams {
				if !leaves(i) {
					next(t, fmt.Sprintf("stream %d", i), replies[i], fromAgent(name(i)))
				} else if got := <-replies[i]; got.err == nil {
					t.Errorf("stream %d got %q after it left", i, got.body)
				}
			}

			// Nothing more came about the streams before.
			last := send(transport, signed(t.Context()))
			w.answer(w.check().id, verified("https://last.example")...)
			next(t, "the last stream", last, fromAgent("https://last.example"))
			if n := s.dialed.Load(); n != 1 {
				t.Errorf("the streams used %d connections, want 1", n)
			}
		})
	}

	for _, proto := range []string{"h1", "h2", "h3"} {
		t.Run("body over "+proto, func(t *testing.T) {
			t.Parallel()
			app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hash := sha256.New()
				n, err := io.Copy(hash, r.Body)
				fmt.Fprintf(w, "%d %x %v %s", n, hash.Sum(nil), err, r.Header.Get("X-Outcome"))
			}))
			defer app.Close()
			s := start(t, "fake", checkConf+`
    server {
        %%HTTP%% %%HTTPS%%
        server_name example.com;
        client_max_body_size 2m;
        proxy_set_header X-Outcome "`+outcome+`";
        location / { proxy_pass `+app.URL+`; }
    }
}`)
			w := fake(t, s).ready(t)
			transport, end := s.transport(proto, s.tls)
			defer end()
			answer := func(body []byte, outcome string) string {
				return fmt.Sprintf("%d %x <nil> %s", len(body), sha256.Sum256(body), outcome)
			}
			body := []byte(numbers(1 << 20))
			r := request(t, "POST", "https://example.com/", bytes.NewReader(body))
			r.Header.Set("Signature", "a")
			signed := send(transport, r)
			w.answer(w.check().id, verified("https://agent.example")...)
			next(t, "the request with a body", signed, answer(body, fromAgent("https://agent.example")))
			next(t, "the request after it", send(transport, request(t, "GET", "https://example.com/", nil)), answer(nil, noSignature))
			if n := s.dialed.Load(); n != 1 {
				t.Errorf("the two requests used %d connections, want 1", n)
			}
		})
	}
}

// suspend stops the checker of s, and returns its process id.
func (s *server) suspend() int {
	s.t.Helper()
	_, checker := s.program()
	pid, _ := strconv.Atoi(checker)
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGCONT) })
	s.wait("the stop of the checker", func() bool { return strings.HasPrefix(status(s.t, checker, "State"), "T") })
	return pid
}

func TestProgramStuck(t *testing.T) {
	t.Parallel()
	// prepare returns a server whose program is stopped after it was ready.
	prepare := func(t *testing.T, fetchTimeout string) (s *server, pid int, signed func() *http.Request) {
		s = start(t, "hooked", strings.Replace(exampleConf, "web_bot_auth observe;", "web_bot_auth observe; web_bot_auth_fetch_timeout "+fetchTimeout+";", 1))
		a := agent(t)
		s.programReady(a)
		return s, s.suspend(), func() *http.Request {
			r := request(t, "GET", "http://example.com/", nil)
			sign(r, a)
			return r
		}
	}

	t.Run("stopped", func(t *testing.T) {
		t.Parallel()
		s, _, signed := prepare(t, "1s")
		transport, end := s.transport("h1", s.http)
		defer end()
		waiting := send(transport, signed())
		s.wait("the signed request", func() bool { return s.writing() == 1 })
		for i := range 100 {
			asked := time.Now()
			next(t, fmt.Sprintf("unsigned request %d", i), send(transport, request(t, "GET", "http://example.com/", nil)), noSignature)
			if took := time.Since(asked); took > time.Second {
				t.Errorf("unsigned request %d took %s, want at most 1s", i, took)
			}
		}
		next(t, "the signed request", waiting, stuck)
	})

	t.Run("killed", func(t *testing.T) {
		t.Parallel()
		const requests = 50
		// The timer of a request then lies beyond the patience of the bench, so only
		// the end of the checker can end the wait.
		s, pid, signed := prepare(t, "60s")
		transport, end := s.transport("h1", s.http)
		defer end()
		var waiting []<-chan reply
		for range requests {
			waiting = append(waiting, send(transport, signed()))
		}
		s.wait("the signed requests", func() bool { return s.writing() == requests })
		if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
			t.Fatal(err)
		}
		for i, replies := range waiting {
			next(t, fmt.Sprintf("request %d", i), replies, stuck)
		}
	})
}

func TestReloadWhileWaiting(t *testing.T) {
	t.Parallel()
	s := start(t, "fake", exampleConf)
	f := fake(t, s)
	old := f.ready(t)
	waiting := s.ask(signedHead)
	m := old.check()
	s.reload()
	now := f.ready(t)
	after := s.ask(signedHead)
	now.answer(now.check().id, verified("https://new.example")...)
	after.want(fromAgent("https://new.example"))
	old.answer(m.id, verified("https://old.example")...)
	waiting.want(fromAgent("https://old.example"))
}

func TestReloadKeepsNonces(t *testing.T) {
	t.Parallel()
	s := start(t, "hooked", exampleConf)
	a := agent(t)
	s.programReady(a)
	r := request(t, "GET", "https://example.com/", nil)
	sign(r, a)
	if _, body := s.do(r, "h1"); body != a.outcome() {
		t.Errorf("before the reload: got %q, want %q", body, a.outcome())
	}
	s.reload()
	// The new worker has its connection once the program verifies for it.
	s.programReady(a)
	if _, body := s.do(r, "h1"); body != "invalid|true|replay|||" {
		t.Errorf("the same request after the reload: got %q, want a replay", body)
	}
	if n := a.downloads.Load(); n != 1 {
		t.Errorf("the program downloaded the key directory %d times, want once", n)
	}
}

// TestHeadLimit is TestLongestHead for the heads that nginx makes itself.
func TestHeadLimit(t *testing.T) {
	t.Parallel()
	for _, proto := range []string{"h2", "h3"} {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()
			s := newServer(t, "fake", exampleConf)
			s.configure("access_log access.log outcome;", "large_client_header_buffers 4 256k;")
			s.run(s.command())
			w := fake(t, s).ready(t)
			transport, end := s.transport(proto, s.tls)
			defer end()
			long := func(n int) <-chan reply {
				r := request(t, "GET", "https://example.com/", nil)
				r.Header.Set("Signature", "a")
				r.Header.Set("X-Long", strings.Repeat("a", n))
				return send(transport, r)
			}
			asked := func(n int) (size int) {
				replies := long(n)
				m := w.check()
				w.answer(m.id, verified("https://agent.example")...)
				next(t, fmt.Sprintf("a header of %d bytes", n), replies, fromAgent("https://agent.example"))
				return m.size
			}
			n := maxHello - asked(0)
			if size := asked(n); size != maxHello {
				t.Errorf("the message has %d bytes, want %d", size, maxHello)
			}
			next(t, "one byte more", long(n+1), "unverified|true|other|||")
			asked(1)
		})
	}
}

func TestVariables(t *testing.T) {
	t.Parallel()
	s := start(t, "fake", checkConf+`
    server {
        %%HTTP%%
        server_name example.com;
        location = /answer { return 200 "`+outcome+`"; }
        location @answer { return 200 "`+outcome+`"; }
        location = /try { try_files /none /answer; }
        location = /named { try_files /none @answer; }
        location = /rewrite { rewrite ^ /answer last; }
        location = /error { error_page 404 = /answer; return 404; }
        location = /subrequest { default_type text/html; add_before_body /answer; return 200 " `+outcome+`"; }
    }
    server { %%HTTP%% server_name page.example; error_page 400 = /answer;`+answering+`}
    server { %%HTTP%% server_name off.example; web_bot_auth off; location /a { web_bot_auth off; return 200 "`+outcome+`"; }`+answering+`}
}`)
	w := fake(t, s).ready(t)
	lines := 0
	logged := func(what, want string) {
		t.Helper()
		lines++
		if got := s.accessLog(lines); got != want {
			t.Errorf("%s: the access log has %q, want %q", what, got, want)
		}
	}
	agent := fromAgent("https://agent.example")
	for path, want := range map[string]string{
		"/answer":     agent,
		"/try":        agent,
		"/named":      agent,
		"/rewrite":    agent,
		"/error":      agent,
		"/subrequest": agent + " " + agent,
	} {
		c := s.ask("GET " + path + " HTTP/1.1\r\nHost: example.com\r\nSignature: a\r\n")
		w.answer(w.check().id, verified("https://agent.example")...)
		if got, _ := c.body(); got != want {
			t.Errorf("%s: got %q, want %q", path, got, want)
		}
		logged(path, "200 "+agent)
	}

	// The access log has a line for a value that does not exist.
	const offLog = "-|-|-|-|-|-"
	for _, path := range []string{"/", "/a"} {
		s.ask("GET " + path + " HTTP/1.1\r\nHost: off.example\r\nSignature: a\r\n").want("|||||")
		logged("a site that is off", "200 "+offLog)
	}

	// rejected sends a request that nginx rejects, and closes the connection. nginx
	// can wait for that before it writes the line in the access log.
	rejected := func(head string) (body string) {
		t.Helper()
		c := s.ask(head)
		defer c.conn.Close()
		body, _ = c.body()
		return body
	}
	for _, tt := range []struct{ name, head, want string }{
		{"two Host lines after the signature", "GET / HTTP/1.1\r\nSignature: a\r\nHost: example.com\r\nHost: example.com\r\n", notChecked},
		{"two Host lines before the signature", "GET / HTTP/1.1\r\nHost: example.com\r\nHost: example.com\r\nSignature: a\r\n", notCheckedNo},
		{"two Host lines without a signature", "GET / HTTP/1.1\r\nHost: example.com\r\nHost: example.com\r\n", notCheckedNo},
		{"bad Content-Length", "GET / HTTP/1.1\r\nHost: example.com\r\nSignature-Input: a\r\nContent-Length: 1x\r\n", notChecked},
		{"no Host", "GET / HTTP/1.1\r\nSignature: a\r\n", notChecked},
		{"a header that is too large", "GET / HTTP/1.1\r\nHost: example.com\r\nSignature: a\r\nX-Long: " + strings.Repeat("a", 9<<10) + "\r\n", notChecked},
		{"a bad request line", "G=T / HTTP/1.1\r\nHost: example.com\r\nSignature: a\r\n", notCheckedNo},
		{"a site that is off", "GET / HTTP/1.1\r\nHost: off.example\r\nSignature: a\r\nHost: off.example\r\n", offLog},
	} {
		rejected(tt.head)
		logged(tt.name, "400 "+tt.want)
	}
	// The equals sign in error_page gives the response the status of the page.
	if got := rejected("GET / HTTP/1.1\r\nHost: page.example\r\nSignature: a\r\nHost: page.example\r\n"); got != notChecked {
		t.Errorf("an error page: got %q, want %q", got, notChecked)
	}
	logged("an error page", "200 "+notChecked)

	// Had the program got a message about one of these, it would come first.
	c := s.ask("GET /answer HTTP/1.1\r\nHost: example.com\r\nSignature: last\r\n")
	m := w.check()
	if !strings.Contains(m.head, "Signature: last\r\n") {
		t.Errorf("the message is about %q, want the last request", m.head)
	}
	w.answer(m.id, verified("https://agent.example")...)
	c.want(agent)
}

// TestLogIsQuiet looks for what clients sent in the whole log.
func TestLogIsQuiet(t *testing.T) {
	t.Parallel()
	var secrets []string
	nonces := regexp.MustCompile(`nonce="([^"]+)"`)
	// with adds a header to a request and remembers all values that came from it.
	with := func(r *http.Request) *http.Request {
		r.Header.Set("X-Secret", "secret-of-a-header")
		for _, name := range []string{"Signature", "Signature-Input", "Signature-Agent", "X-Secret"} {
			for _, value := range r.Header[name] {
				secrets = append(secrets, value)
				if m := nonces.FindStringSubmatch(value); m != nil {
					secrets = append(secrets, m[1])
				}
			}
		}
		return r
	}
	quiet := func(s *server) {
		t.Helper()
		s.quit()
		log := s.all()
		for _, secret := range secrets {
			if len(secret) < 8 {
				t.Errorf("%q is too short to look for", secret)
			}
			if strings.Contains(log, secret) {
				t.Errorf("the log has %q from a request", secret)
			}
		}
		if t.Failed() {
			t.Logf("the log:\n%s", log)
		}
	}

	s := newServer(t, "hooked", exampleConf)
	s.configure("server_name example.com;", "server_name example.com other.example; large_client_header_buffers 4 256k;")
	s.run(s.command())
	a := agent(t)
	s.programReady(a)
	signed := func(url string, a testAgent) *http.Request {
		r := request(t, "GET", url, nil)
		sign(r, a)
		return with(r)
	}
	get := func(r *http.Request, want string) {
		t.Helper()
		if _, body := s.do(r, "h1"); body != want {
			t.Errorf("got %q, want %q", body, want)
		}
	}
	get(with(request(t, "GET", "https://example.com/", nil)), noSignature)
	r := signed("https://example.com/", a)
	get(r, a.outcome())
	get(r, "invalid|true|replay|||")
	r = signed("https://example.com/", a)
	r.Host = "other.example"
	get(r, "invalid|true|bad_signature|||")
	get(signed("https://unknown.example/", a), wrongHost)
	nobody := a
	nobody.origin = "https://127.0.0.1:1"
	get(signed("https://example.com/", nobody), noDiscovery)
	r = signed("https://example.com/", a)
	r.Header.Set("Signature", "((not a dictionary))")
	get(with(r), malformed)
	r = signed("https://example.com/", a)
	r.Header.Set("X-Long", strings.Repeat("a", maxHello))
	get(r, "unverified|true|other|||")
	secrets = append(secrets, a.origin, nobody.origin, "raw-signature", "raw-secret")
	s.ask("GET http://example.com/ HTTP/1.1\r\nHost: other.example\r\nSignature: raw-signature\r\nX-Secret: raw-secret\r\n").want(malformed)
	rejected := s.ask("GET / HTTP/1.1\r\nHost: example.com\r\nSignature: raw-signature\r\nX-Secret: raw-secret\r\nHost: example.com\r\n")
	rejected.body()
	_ = rejected.conn.Close()

	pid := s.suspend()
	waiting := s.ask("GET / HTTP/1.1\r\nHost: example.com\r\nSignature: raw-signature\r\nX-Secret: raw-secret\r\n")
	s.wait("the request", func() bool { return s.writing() == 1 })
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waiting.want(stuck)
	s.wait("the line about the end of the checker", func() bool { return len(s.programLines()) > 0 })
	quiet(s)

	s = start(t, "shipped", exampleConf)
	s.wait("the program", func() bool {
		_, body := s.do(signed("http://example.com/", a), "h1")
		return body == insecure
	})
	quiet(s)
}
