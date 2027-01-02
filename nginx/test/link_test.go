//go:build linux && nginx

package test

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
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

	"github.com/TecharoHQ/samesame"
)

// linkConf answers each request with what the module found out about it, and with
// how long nginx had it.
const linkConf = `
http {
    web_bot_auth observe;
    web_bot_auth_fetch_timeout 60s;
    access_log off;

    server {
        %%HTTP%%
        %%HTTPS%%
        server_name example.com;
        add_header X-Took $request_time;
        location / { return 200 "$web_bot_auth_outcome|$web_bot_auth_reason|$web_bot_auth_agent"; }
        location = /page { return 200 "page"; }
        location = /status { stub_status; }
    }
}`

// rounding is how much a time that nginx or the kernel measures can be short.
// nginx's clocks have whole milliseconds, and the system can correct its clock
// meanwhile.
const rounding = 10 * time.Millisecond

const unavailable = "unverified|verifier_unavailable|"

// signedHead is a request with a header that nobody but a fake program accepts as
// a signature.
const signedHead = "GET / HTTP/1.1\r\nHost: example.com\r\nSignature: sig1=:YQ==:\r\n"

// client is a connection to %%HTTP%% that sends requests one after the other.
type client struct {
	t       *testing.T
	conn    net.Conn
	answers *bufio.Reader
}

// ask sends a request that has head without its empty line at the end.
func (s *server) ask(head string) *client {
	s.t.Helper()
	conn, err := net.Dial("tcp", address(s.http))
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { _ = conn.Close() })
	c := &client{t: s.t, conn: conn, answers: bufio.NewReader(conn)}
	c.ask(head)
	return c
}

func (c *client) ask(head string) {
	c.t.Helper()
	if _, err := io.WriteString(c.conn, head+"\r\n"); err != nil {
		c.t.Fatal(err)
	}
}

// body returns the body of the next response and how long nginx took for it.
func (c *client) body() (string, time.Duration) {
	c.t.Helper()
	if err := c.conn.SetReadDeadline(time.Now().Add(patience)); err != nil {
		c.t.Fatal(err)
	}
	resp, err := http.ReadResponse(c.answers, nil)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		c.t.Fatal(err)
	}
	took, err := time.ParseDuration(resp.Header.Get("X-Took") + "s")
	if err != nil {
		took = patience // no test of a time then passes
	}
	return string(b), took
}

// want checks the body of the next response and returns how long nginx took.
func (c *client) want(body string) time.Duration {
	c.t.Helper()
	got, took := c.body()
	if got != body {
		c.t.Errorf("got %q, want %q", got, body)
	}
	return took
}

// idle fails the test when the only worker of s uses processor time while nothing
// happens.
func (s *server) idle(when string) {
	s.t.Helper()
	pid := s.running()[0]
	before := ticks(s.t, pid)
	time.Sleep(300 * time.Millisecond)
	if used := ticks(s.t, pid) - before; used > 5 {
		s.t.Errorf("the worker used %d0 ms of processor time in 300 ms %s", used, when)
	}
}

// writing returns how many requests nginx has read and not yet answered, without
// the one that asks for it.
func (s *server) writing() int {
	s.t.Helper()
	text, _ := s.ask("GET /status HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n").body()
	_, after, _ := strings.Cut(text, "Writing: ")
	n, err := strconv.Atoi(strings.Fields(after)[0])
	if err != nil {
		s.t.Fatalf("no number in the status %q", text)
	}
	return n - 1
}

func TestHello(t *testing.T) {
	t.Parallel()
	const conf = `
http {
    web_bot_auth enforce;
    web_bot_auth_allowed_hosts b.example a.example;
    web_bot_auth_ttl 5s;
    server { %%HTTP%% server_name first.example; location / { return 200 "$web_bot_auth_reason"; } }
    server { %%HTTP%% server_name off.example; web_bot_auth off; web_bot_auth_ttl 9s; location / { return 200 "off $web_bot_auth_outcome"; } }
    server {
        %%HTTP%%
        server_name second.example;
        web_bot_auth_allowed_hosts "q\"\\";
        web_bot_auth_allowed_hosts z.example;
        web_bot_auth_algorithms ml-dsa-44 ed25519;
        web_bot_auth_max_nonces 7;
        location / { return 200 "$web_bot_auth_reason"; }
    }
    server { %%HTTP%% server_name third.example; web_bot_auth_ttl 5s; location / { return 200 "$web_bot_auth_reason"; } }
}`
	s := start(t, "fake", conf)
	w := fake(t, s).ready(t)
	const want = `{"version":"test","sites":[` +
		`{"allowed_hosts":["b.example","a.example"],"ttl":5000000000},` +
		`{"allowed_hosts":["q\"\\","z.example"],"ttl":5000000000,"algorithms":["ml-dsa-44","ed25519"],"max_nonces":7}]}`
	if w.hello != want {
		t.Errorf("the hello is\n%s\nwant\n%s", w.hello, want)
	}
	for name, site := range map[string]uint32{"first": 0, "second": 1, "third": 0} {
		c := s.ask("GET / HTTP/1.1\r\nHost: " + name + ".example\r\nSignature: a\r\n")
		m := w.check()
		if m.site != site {
			t.Errorf("a request for %s.example has the site %d, want %d", name, m.site, site)
		}
		w.answer(m.id, "unverified", name, "", "", "", "0", "403")
		c.want(name)
	}
	s.ask("GET / HTTP/1.1\r\nHost: off.example\r\nSignature: a\r\n").want("off ")
}

func TestHead(t *testing.T) {
	t.Parallel()
	s := start(t, "fake", linkConf)
	w := fake(t, s).ready(t)
	checks := make(chan message, 1)
	var answering sync.WaitGroup
	answering.Go(func() {
		for {
			m, err := w.read()
			if err != nil {
				if err != io.EOF {
					t.Errorf("reading from the worker: %v", err)
				}
				return
			}
			checks <- m
			_, _ = io.WriteString(w.conn, answerOf(m.id, "invalid", "", "", "", "", "0", "0"))
		}
	})
	defer answering.Wait()
	defer s.quit()
	// asked returns the check of a request that has its response.
	asked := func() message {
		t.Helper()
		select {
		case m := <-checks:
			return m
		default:
			t.Fatal("nginx answered a request without a check")
			return message{}
		}
	}

	many := strings.Repeat("X-Many: 1\r\n", 45)
	for _, tt := range []struct{ name, head, want string }{
		{
			name: "HTTP/1.1",
			head: "GET /a%20b?c=/d&e HTTP/1.1\r\nhOst: Example.com\r\nSignature: a\r\nX-Two:  1 \r\nx-two: 2;, 3\r\nX-Empty:\r\n",
			want: "GET /a%20b?c=/d&e HTTP/1.1\r\nhOst: Example.com\r\nSignature: a\r\nX-Two: 1\r\nx-two: 2;, 3\r\nX-Empty: \r\n",
		},
		{
			name: "another method and spaces in the request line",
			head: "M-SEARCH   /a/../b//c   HTTP/1.1  \r\nHost: example.com\r\nSignature: a\r\n",
			want: "M-SEARCH /a/../b//c HTTP/1.1\r\nHost: example.com\r\nSignature: a\r\n",
		},
		{
			name: "headers in several parts",
			head: "GET / HTTP/1.1\r\n" + many + "Host: example.com\r\nSignature: a\r\n",
			want: "GET / HTTP/1.1\r\n" + many + "Host: example.com\r\nSignature: a\r\n",
		},
		{
			name: "full URL",
			head: "GET http://Example.com:8443/a?b HTTP/1.1\r\nHost: example.COM:8443\r\nSignature: a\r\n",
			want: "GET http://Example.com:8443/a?b HTTP/1.1\r\nHost: example.COM:8443\r\nSignature: a\r\n",
		},
		{
			name: "HTTP/1.0 with a full URL and without Host",
			head: "GET http://Example.com.:8443/a HTTP/1.0\r\nSignature: a\r\n",
			want: "GET http://Example.com.:8443/a HTTP/1.1\r\nSignature: a\r\nHost: Example.com.:8443\r\n",
		},
	} {
		s.raw(tt.head + "Connection: close\r\n\r\n")
		m := asked()
		// Connection is the last header that the client sent, before a Host line
		// from the module.
		want := tt.want + "Connection: close\r\n\r\n"
		if host := "Host: Example.com.:8443\r\n"; strings.HasSuffix(tt.want, host) {
			want = strings.TrimSuffix(tt.want, host) + "Connection: close\r\n" + host + "\r\n"
		}
		if m.head != want {
			t.Errorf("%s: the head is\n%q\nwant\n%q", tt.name, m.head, want)
		}
		if n := strings.Count(want, "\n") - 2; int(m.lines) != n || !m.https {
			t.Errorf("%s: %d header lines and https = %t, want %d and true", tt.name, m.lines, m.https, n)
		}
	}

	s.ask(signedHead).want("invalid||")
	if m := asked(); m.https {
		t.Error("https = true for a request without TLS")
	}

	for _, proto := range []string{"h2", "h3"} {
		for _, host := range []string{"Example.com:8443", "example.com."} {
			r, err := http.NewRequest("PUT", "https://"+host+"/a%20b?c=d", nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Signature", "a")
			r.Header["X-Two"] = []string{"1", "2"}
			if _, body := s.do(r, proto); body != "invalid||" {
				t.Errorf("%s: got %q, want the answer", proto, body)
			}
			m := asked()
			lines := strings.Split(m.head, "\r\n")
			if lines[0] != "PUT /a%20b?c=d HTTP/1.1" || !strings.HasSuffix(m.head, "\r\n\r\n") || int(m.lines) != len(lines)-3 || !m.https {
				t.Errorf("%s: the head is %q with %d header lines and https = %t", proto, m.head, m.lines, m.https)
			}
			var hosts []string
			for _, line := range lines {
				if name, value, _ := strings.Cut(line, ": "); strings.EqualFold(name, "host") {
					hosts = append(hosts, value)
				}
			}
			if want := []string{host}; !slices.Equal(hosts, want) {
				t.Errorf("%s: the hosts are %q, want %q", proto, hosts, want)
			}
			for _, want := range []string{"signature: a", "x-two: 1", "x-two: 2"} {
				if !slices.Contains(lines, want) {
					t.Errorf("%s: the head %q has no line %q", proto, m.head, want)
				}
			}
		}
	}
}

// TestHeadIsFreed compares the memory of a worker with what its waiting requests
// need. nginx itself keeps each head once.
func TestHeadIsFreed(t *testing.T) {
	t.Parallel()
	if sanitized {
		t.Skip("AddressSanitizer keeps freed memory for a while, and this test measures memory")
	}
	const waiting, size = 100, 180 // the size is in KiB
	s := newServer(t, "fake", linkConf)
	s.configure("access_log off;", "access_log off; large_client_header_buffers 4 192k;")
	s.run(s.command())
	w := fake(t, s).ready(t)
	memory := func() int {
		kib, _, _ := strings.Cut(status(t, s.running()[0], "VmRSS"), " ")
		n, err := strconv.Atoi(kib)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := memory()
	head := signedHead + "X-Long: " + strings.Repeat("a", size<<10) + "\r\n"
	for range waiting {
		s.ask(head)
		w.check()
	}
	if used := memory() - before; used > waiting*size*3/2 {
		t.Errorf("%d waiting requests of %d KiB use %d KiB, want each in memory once", waiting, size, used)
	}
}

func TestLongestHead(t *testing.T) {
	t.Parallel()
	s := newServer(t, "fake", linkConf)
	s.configure("access_log off;", "access_log off; large_client_header_buffers 4 256k;")
	s.run(s.command())
	w := fake(t, s).ready(t)
	head := signedHead + "X-Long: "
	head += strings.Repeat("a", maxHello-checkSize-len(head+"\r\n\r\n"))

	c := s.ask(head + "\r\n")
	m := w.check()
	if want := head + "\r\n\r\n"; m.size != maxHello || m.head != want {
		t.Errorf("a message has %d bytes, want %d, and the head is right = %t", m.size, maxHello, m.head == want)
	}
	w.answer(m.id, verified("https://a.example")...)
	c.want("verified||https://a.example")

	s.ask(head + "a\r\n").want("unverified|other|")
	c = s.ask(signedHead)
	if m = w.check(); m.head != signedHead+"\r\n" {
		t.Errorf("the next message has %d bytes, want the next request", m.size)
	}
	w.answer(m.id, verified("https://b.example")...)
	c.want("verified||https://b.example")
}

// TestBadAnswers also has good answers, which differ from bad ones in only one
// point.
func TestBadAnswers(t *testing.T) {
	t.Parallel()
	good := func(change func(fields []string)) string {
		fields := verified("https://a.example/")
		change(fields)
		return strings.Join(fields, "\n")
	}
	filled := func(size int) string {
		const idSize = 8
		text := good(func([]string) {})
		return strings.Replace(text, "sig1", strings.Repeat("s", size-idSize-len(text)+len("sig1")), 1)
	}
	for _, tt := range []struct {
		name  string
		after string // what follows the id
		want  string // what the client gets, or empty when nginx must close the connection
	}{
		{name: "verified", after: good(func([]string) {}), want: "verified||https://a.example/"},
		{name: "every byte of an agent", after: good(func(f []string) { f[2] = "https://!~" }), want: "verified||https://!~"},
		{name: "as long as allowed", after: filled(maxHello), want: "verified||https://a.example/"},
		{name: "invalid", after: "invalid\nexpired\n\n\n\n400\n599", want: "invalid|expired|"},
		{name: "unverified", after: "unverified\nother\n\n\n\n0\n403", want: "unverified|other|"},
		{name: "agent of a request that is not verified", after: "invalid\nexpired\nhttps://a.example\nkey\nsig1\n0\n0", want: "invalid|expired|"},

		{name: "one byte too long", after: filled(maxHello + 1)},
		{name: "good up to where it is cut", after: filled(maxHello) + "\n"},
		{name: "200 KiB without a field", after: strings.Repeat("a", maxHello-8)},
		{name: "only an id", after: ""},
		{name: "six fields", after: "verified\n\nhttps://a.example\nkey\n0\n0"},
		{name: "eight fields", after: "verified\n\nhttps://a.example\nkey\nsig1\n0\n0\n0"},
		{name: "newline at the end", after: good(func([]string) {}) + "\n"},
		{name: "another outcome", after: good(func(f []string) { f[0] = "valid" })},
		{name: "outcome in upper case", after: good(func(f []string) { f[0] = "VERIFIED" })},
		{name: "outcome with a space", after: good(func(f []string) { f[0] = "verified " })},
		{name: "start of an outcome", after: good(func(f []string) { f[0] = "verif" })},
		{name: "no outcome", after: good(func(f []string) { f[0] = "" })},
		{name: "verified with a reason", after: good(func(f []string) { f[1] = "other" })},
		{name: "verified with a status for enforce", after: good(func(f []string) { f[5] = "403" })},
		{name: "verified with a status for require", after: good(func(f []string) { f[6] = "403" })},
		{name: "no agent", after: good(func(f []string) { f[2] = "" })},
		{name: "agent without https", after: good(func(f []string) { f[2] = "http://a.example" })},
		{name: "agent with a space", after: good(func(f []string) { f[2] = "https://a example" })},
		{name: "agent with DEL", after: good(func(f []string) { f[2] = "https://a.example\x7f" })},
		{name: "agent with a letter outside ASCII", after: good(func(f []string) { f[2] = "https://\xc3\xa9.example" })},
		{name: "enforce under 400", after: "invalid\nexpired\n\n\n\n399\n403"},
		{name: "enforce over 599", after: "invalid\nexpired\n\n\n\n600\n403"},
		{name: "require under 400", after: "invalid\nexpired\n\n\n\n0\n200"},
		{name: "require over 599", after: "invalid\nexpired\n\n\n\n0\n999"},
		{name: "status without a number", after: "invalid\nexpired\n\n\n\n\n403"},
		{name: "status with a sign", after: "invalid\nexpired\n\n\n\n+403\n403"},
		{name: "status with a leading zero", after: "invalid\nexpired\n\n\n\n0403\n403"},
		{name: "status in hexadecimal", after: "invalid\nexpired\n\n\n\n0x1\n403"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := start(t, "fake", linkConf)
			f := fake(t, s)
			w := f.ready(t)
			c := s.ask(signedHead)
			m := w.check()
			w.send(string(binary.NativeEndian.AppendUint64(nil, m.id)) + tt.after)
			if tt.want != "" {
				c.want(tt.want)
			} else {
				c.want(unavailable)
				w.ended()
				w = f.ready(t)
			}
			c.ask(signedHead)
			w.answer(w.check().id, verified("https://next.example")...)
			c.want("verified||https://next.example")
		})
	}
}

// TestBadPackets sends what has no complete id, or not the id of a request.
func TestBadPackets(t *testing.T) {
	t.Parallel()
	s := start(t, "fake", linkConf)
	f := fake(t, s)
	w := f.ready(t)
	c := s.ask(signedHead)
	for _, packet := range []string{"", replyReady, replyRefused, "1234567"} {
		w.check()
		w.send(packet)
		c.want(unavailable)
		w.ended()
		w = f.ready(t)
		c.ask(signedHead)
	}

	m := w.check()
	for _, id := range []uint64{0, m.id - 1, m.id + 1, 1 << 63} {
		w.answer(id, verified("https://wrong.example")...)
	}
	w.answer(m.id, verified("https://right.example")...)
	c.want("verified||https://right.example")
	// Neither a second answer nor the early one counts.
	w.answer(m.id, verified("https://wrong.example")...)
	c.ask(signedHead)
	next := w.check()
	if next.id != m.id+1 {
		t.Errorf("the id after %d is %d, want one more", m.id, next.id)
	}
	w.answer(next.id, "unverified", "other", "", "", "", "0", "403")
	c.want("unverified|other|")
}

// manyConnections lets n clients keep their connections to nginx open. When only
// few are free, nginx closes those that have not sent a request yet.
func (s *server) manyConnections(n int) {
	s.t.Helper()
	s.configure("events {}", fmt.Sprintf("worker_rlimit_nofile %[1]d; events { worker_connections %[1]d; }", 2*n))
}

func TestAnswersOutOfOrder(t *testing.T) {
	t.Parallel()
	const requests = 4096
	s := newServer(t, "fake", linkConf)
	s.manyConnections(requests)
	s.run(s.command())
	w := fake(t, s).ready(t)
	name := func(i int) string { return fmt.Sprintf("https://%d.example", i) }
	clients := make([]*client, requests)
	for i := range clients {
		clients[i] = s.ask(signedHead + fmt.Sprintf("X-Number: %d\r\n", i))
	}
	ids := make(map[uint64]int)
	var order []uint64
	for range clients {
		m := w.check()
		ids[m.id] = numberOf(t, m)
		order = append(order, m.id)
	}
	if len(ids) != requests {
		t.Fatalf("%d requests have only %d ids", requests, len(ids))
	}
	slices.Reverse(order)
	for _, id := range order {
		w.answer(id, verified(name(ids[id]))...)
	}
	for i, c := range clients {
		c.want("verified||" + name(i))
	}
}

// numberOf returns the number in the header X-Number of a check.
func numberOf(t *testing.T, m message) int {
	t.Helper()
	_, after, _ := strings.Cut(m.head, "X-Number: ")
	line, _, _ := strings.Cut(after, "\r\n")
	n, err := strconv.Atoi(line)
	if err != nil {
		t.Fatalf("no number in %q", m.head)
	}
	return n
}

func TestFullSocket(t *testing.T) {
	t.Parallel()
	const requests = 1000
	s := newServer(t, "fake", linkConf)
	s.manyConnections(requests)
	s.run(s.command())
	w := fake(t, s).ready(t)
	name := func(i int) string { return fmt.Sprintf("https://%d.example", i) }
	clients := make([]*client, requests)
	for i := range clients {
		clients[i] = s.ask(signedHead + fmt.Sprintf("X-Number: %d\r\nX-Long: %s\r\n", i, strings.Repeat("a", 500)))
	}
	s.wait("all requests", func() bool { return s.writing() == requests })
	s.idle("with a full socket")
	// The last request has this id, and nginx has not sent it.
	w.answer(requests, verified("https://wrong.example")...)

	left := func(i int) bool { return i%2 == 1 }
	for i, c := range clients {
		if left(i) {
			_ = c.conn.Close()
		}
	}
	s.wait("the end of half the requests", func() bool { return s.writing() == requests/2 })

	numbers := make(map[uint64]int) // of the checks without a cancel, by id
	var checks, cancels int
	// The checks of those that stayed are the last to come or have come by then.
	for stayed := 0; stayed < requests/2 || slices.ContainsFunc(values(numbers), left); {
		m, err := w.read()
		if err != nil {
			t.Fatalf("%v after %d checks and %d cancels, and %d of those who stayed", err, checks, cancels, stayed)
		}
		i, known := numbers[m.id]
		if m.cancel {
			cancels++
			if !known || !left(i) {
				t.Fatalf("a cancel for the id %d, which is known = %t and of the client %d", m.id, known, i)
			}
			delete(numbers, m.id)
			continue
		}
		if known {
			t.Fatalf("a second check with the id %d", m.id)
		}
		checks++
		i = numberOf(t, m)
		numbers[m.id] = i
		if !left(i) {
			stayed++
			w.answer(m.id, verified(name(i))...)
		}
	}
	if cancels == 0 || cancels == requests/2 {
		t.Errorf("%d of %d clients that left have a cancel, want some and not all", cancels, requests/2)
	}
	for i, c := range clients {
		if !left(i) {
			c.want("verified||" + name(i))
		}
	}

	// Nothing else was waiting to be sent.
	c := s.ask(signedHead)
	w.answer(w.check().id, verified("https://last.example")...)
	c.want("verified||https://last.example")
	s.idle("after the socket was full")
}

func values(m map[uint64]int) []int {
	var all []int
	for _, v := range m {
		all = append(all, v)
	}
	return all
}

// atOnce calls measure until it returns less than 100 ms. A few calls can take
// longer on a busy machine, but none may take as long as a pause of 1 s.
func atOnce(t *testing.T, what string, measure func() time.Duration) {
	t.Helper()
	var took []time.Duration
	for range 10 {
		last := measure()
		took = append(took, last)
		if last < 100*time.Millisecond {
			return
		}
		if last > 900*time.Millisecond {
			break
		}
	}
	t.Errorf("%s took %v, want less than 100ms", what, took)
}

// stop stops the only worker of s until resume is called.
func (s *server) stop() (resume func()) {
	s.t.Helper()
	pid := s.running()[0]
	worker, _ := strconv.Atoi(pid)
	if err := syscall.Kill(worker, syscall.SIGSTOP); err != nil {
		s.t.Fatal(err)
	}
	resume = func() { _ = syscall.Kill(worker, syscall.SIGCONT) }
	s.t.Cleanup(resume)
	s.wait("the stop of a worker", func() bool { return strings.HasPrefix(status(s.t, pid, "State"), "T") })
	return resume
}

func TestReconnect(t *testing.T) {
	t.Parallel()
	// refusals returns how many workers have logged that they were refused.
	refusals := func(s *server) int {
		return strings.Count(s.log(), "refused the settings of this worker, restart nginx")
	}

	t.Run("after ready", func(t *testing.T) {
		t.Parallel()
		f := fake(t, start(t, "fake", linkConf))
		w := f.ready(t)
		atOnce(t, "a new hello after ready", func() time.Duration {
			ended := time.Now()
			_ = w.conn.Close()
			w = f.ready(t)
			return w.said.Sub(ended)
		})
	})

	t.Run("without a word", func(t *testing.T) {
		t.Parallel()
		s := start(t, "fake", linkConf)
		f := fake(t, s)
		w := f.ready(t)
		// The pause counts from the last hello, also when that came at once.
		time.Sleep(200 * time.Millisecond)
		_ = w.conn.Close()
		w = f.worker(t)
		for i, end := range []func(){
			func() { _ = w.conn.Close() },
			func() { w.send("\x03"); w.ended() },
			func() { w.send(replyReady + replyReady); w.ended() },
			func() { w.send(""); w.ended() },
		} {
			end()
			last := w.said
			w = f.worker(t)
			if gap := w.said.Sub(last); gap < time.Second-rounding {
				t.Errorf("hello %d came %s after the one before, want 1s", i+3, gap)
			}
		}
		// Once a second has passed, a lost connection does not cost another one.
		atOnce(t, "a new hello long after the last", func() time.Duration {
			time.Sleep(1100*time.Millisecond - time.Since(w.said))
			ended := time.Now()
			_ = w.conn.Close()
			w = f.worker(t)
			return w.said.Sub(ended)
		})
	})

	t.Run("full control socket", func(t *testing.T) {
		t.Parallel()
		// Four hellos of this size do not fit into the socket.
		hosts := longHosts("a", 190)
		s := start(t, "fake", "worker_processes 4;"+strings.Replace(linkConf, "access_log off;", "access_log off;"+hostsDirective(hosts), 1))
		f := fake(t, s)
		for range 4 {
			f.ready(t)
		}
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		s := start(t, "fake", "worker_processes 2;"+linkConf)
		f := fake(t, s)
		for range 2 {
			w := f.worker(t)
			w.send(replyRefused)
			w.ended()
		}
		s.wait("the lines about the refusal", func() bool { return refusals(s) == 2 })
		atOnce(t, "a request after the refusal", func() time.Duration { return s.ask(signedHead).want(unavailable) })
		if w := f.workerWithin(t, 3*time.Second); w != nil {
			t.Error("a refused worker says hello again")
		}
		if n := refusals(s); n != 2 {
			t.Errorf("two refused workers logged %d lines", n)
		}
	})

	t.Run("refused while a request waits", func(t *testing.T) {
		t.Parallel()
		s := start(t, "fake", linkConf)
		w := fake(t, s).worker(t)
		c := s.ask(signedHead)
		s.wait("the request", func() bool { return s.writing() == 1 })
		w.send(replyRefused)
		c.want(unavailable)
		w.ended()
	})

	t.Run("refused by the program", func(t *testing.T) {
		t.Parallel()
		s := start(t, "other", "worker_processes 2;"+linkConf)
		program := func() int {
			return strings.Count(s.log(), `the module has version \"other\" and this program \"test\"`)
		}
		s.wait("the lines about the refusal", func() bool { return refusals(s) == 2 && program() == 2 })
		s.ask(signedHead).want(unavailable)
		time.Sleep(3 * time.Second)
		if refusals(s) != 2 || program() != 2 {
			t.Errorf("two workers and the program logged %d and %d refusals, want 2 and 2", refusals(s), program())
		}
	})

	t.Run("ready in time", func(t *testing.T) {
		t.Parallel()
		s := start(t, "fake", linkConf)
		w := fake(t, s).worker(t)
		c := s.ask(signedHead)
		s.wait("the request", func() bool { return s.writing() == 1 })
		w.send(replyReady)
		m := w.check()
		// The answer itself may take longer than ready.
		time.Sleep(1100 * time.Millisecond)
		w.answer(m.id, verified("https://a.example")...)
		c.want("verified||https://a.example")
	})

	t.Run("no ready", func(t *testing.T) {
		t.Parallel()
		s := start(t, "fake", linkConf)
		f := fake(t, s)
		w := f.worker(t)
		c := s.ask(signedHead)
		s.idle("without ready")
		time.Sleep(400 * time.Millisecond)
		later := s.ask(signedHead)
		if took := c.want(unavailable); took < time.Second-rounding || took > 2*time.Second {
			t.Errorf("a request without ready took %s, want 1s", took)
		}
		if took := later.want(unavailable); took > 900*time.Millisecond {
			t.Errorf("a request in the same second without ready took %s, want 300ms", took)
		}
		atOnce(t, "a request after one second without ready", func() time.Duration { return s.ask(signedHead).want(unavailable) })
		// nginx gets its events in their order, so it reads this before it reads the
		// next request.
		w.send(replyReady)
		c = s.ask(signedHead)
		w.answer(w.check().id, verified("https://a.example")...)
		c.want("verified||https://a.example")
		_ = w.conn.Close()
		c = s.ask(signedHead)
		w = f.ready(t)
		w.answer(w.check().id, verified("https://b.example")...)
		c.want("verified||https://b.example")
	})
}

// TestKilledChecker has the processors for itself, because the parallel tests
// start after it. The new checker must be ready within the second for which a
// request waits.
func TestKilledChecker(t *testing.T) {
	s := start(t, "hooked", linkConf)
	_, checker := s.program()
	a := agent(t)
	want := a.verified()
	if got := s.signed(a, sign); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	pid, _ := strconv.Atoi(checker)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	// Only then has the kernel closed its sockets.
	within(t, patience, "the end of the checker", func() bool {
		_, err := os.Stat("/proc/" + checker)
		return errors.Is(err, os.ErrNotExist)
	})
	if got := s.signed(a, signWithoutNonce); got != want {
		t.Errorf("got %q right after the end of the checker, want %q", got, want)
	}
}

// verified is what linkConf answers to a request of a. The program names an agent
// by its key directory.
func (a testAgent) verified() string {
	return "verified||" + a.origin + samesame.WellKnownPath
}

// signed returns the answer to a request that sign has signed for a.
func (s *server) signed(a testAgent, sign func(*http.Request, testAgent)) string {
	s.t.Helper()
	r, err := http.NewRequest("GET", "https://example.com/", nil)
	if err != nil {
		s.t.Fatal(err)
	}
	sign(r, a)
	_, body := s.do(r, "h1")
	return body
}

func TestProgramGone(t *testing.T) {
	t.Parallel()
	s := start(t, "hooked", "worker_processes 2;"+linkConf)
	s.allow("exited on signal 9")
	supervisor, _ := s.program()
	pid, _ := strconv.Atoi(supervisor)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	s.noProgram("after a kill")
	if took := s.ask(signedHead).want(unavailable); took > 2*time.Second {
		t.Errorf("a request without the program took %s, want at most 1s", took)
	}
	lines := func() int { return strings.Count(s.log(), "aegis-verifier is not running, reload nginx") }
	s.wait("the lines about the program", func() bool { return lines() == 2 })
	atOnce(t, "a request without the program", func() time.Duration { return s.ask(signedHead).want(unavailable) })

	s.reload()
	a := agent(t)
	// On a busy machine the program can need more than the second for which a
	// request waits.
	s.wait("a verified request after a reload", func() bool { return s.signed(a, sign) == a.verified() })
	if n := lines(); n != 2 {
		t.Errorf("two workers logged %d lines about the program", n)
	}
}

// TestProgramGoneWhileWaiting ends the program between two hellos.
func TestProgramGoneWhileWaiting(t *testing.T) {
	t.Parallel()
	s := start(t, "fake", linkConf)
	f := fake(t, s)
	_ = f.ready(t).conn.Close()
	w := f.worker(t)
	_ = w.conn.Close()
	f.end()
	time.Sleep(500*time.Millisecond - time.Since(w.said))
	// The next hello finds out, about 500 ms from here.
	if took := s.ask(signedHead).want(unavailable); took > 900*time.Millisecond {
		t.Errorf("a request took %s, want 500ms", took)
	}
}

// TestProgramNeverStarted runs nginx where it cannot make another process.
func TestProgramNeverStarted(t *testing.T) {
	t.Parallel()
	s := newServer(t, "shipped", "master_process off;"+programConf)
	if err := os.Chown(s.dir, workerUser, workerGroup); err != nil {
		t.Fatal(err)
	}
	cmd := s.command()
	cmd.Args = append([]string{"bash", "-c", `ulimit -u 1; exec "$0" "$@"`}, cmd.Args...)
	cmd.Path = "/bin/bash"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: workerUser, Gid: workerGroup}}
	s.allow("fork() failed")
	s.run(cmd)
	s.ask(signedHead).want("page")
	if n := strings.Count(s.log(), "aegis-verifier is not running, reload nginx"); n != 1 {
		t.Errorf("the only process of nginx logged %d lines about the program, want 1", n)
	}
}

func TestLateAnswer(t *testing.T) {
	t.Parallel()
	s := start(t, "fake", strings.Replace(linkConf, "fetch_timeout 60s", "fetch_timeout 1s", 1))
	w := fake(t, s).ready(t)
	c := s.ask(signedHead)
	m := w.check()
	s.idle("while a request waits")
	if took := c.want(unavailable); took < 8*time.Second-rounding || took > 9*time.Second {
		t.Errorf("a request without an answer took %s, want 8s", took)
	}
	if got, err := w.read(); err != nil || !got.cancel || got.id != m.id {
		t.Errorf("got %+v (%v) after the timeout, want a cancel for %d", got, err, m.id)
	}
	c.ask(signedHead)
	next := w.check()
	w.answer(m.id, verified("https://late.example")...)
	w.answer(next.id, verified("https://a.example")...)
	c.want("verified||https://a.example")
}

// TestManyAnswersAtOnce checks that a worker serves other requests between two
// answers, also while there are more to read. The access log has the order in
// which nginx did it, so the speed of the machine does not matter.
func TestManyAnswersAtOnce(t *testing.T) {
	t.Parallel()
	const waiting = 100
	s := start(t, "fake", strings.Replace(linkConf, "access_log off;",
		"log_format uri $request_uri; access_log access.log uri;", 1))
	w := fake(t, s).ready(t)
	page := s.ask("GET /page HTTP/1.1\r\nHost: example.com\r\n")
	page.want("page")
	clients := make([]*client, waiting)
	ids := make([]uint64, waiting)
	for i := range clients {
		clients[i] = s.ask(signedHead)
		ids[i] = w.check().id
	}

	// nginx then gets all of this at once, and the answers first.
	resume := s.stop()
	for _, id := range ids {
		w.answer(id, verified("https://a.example")...)
	}
	page.ask("GET /page?last HTTP/1.1\r\nHost: example.com\r\n")
	resume()

	page.want("page")
	for _, c := range clients {
		c.want("verified||https://a.example")
	}
	var lines []string
	s.wait("the lines of all requests", func() bool {
		log, err := os.ReadFile(filepath.Join(s.dir, "access.log"))
		if err != nil {
			t.Fatal(err)
		}
		lines = strings.Fields(string(log))
		return len(lines) == waiting+2
	})
	if before := slices.Index(lines, "/page?last") - 1; before > 5 {
		t.Errorf("nginx read %d of %d answers before it served another request, want about one", before, waiting)
	}
}

// TestLostTogether loses the connection to the program while many requests wait,
// some of them with a client that leaves at the same moment.
func TestLostTogether(t *testing.T) {
	t.Parallel()
	s := start(t, "fake", linkConf)
	f := fake(t, s)
	w := f.ready(t)
	const waiting, streams = 100, 50
	clients := make([]*client, waiting)
	for i := range clients {
		clients[i] = s.ask(signedHead)
	}
	h2 := s.streams(streams)
	ids := make(map[uint64]bool)
	for range waiting + streams {
		ids[w.check().id] = true
	}

	// nginx then gets all of this at once, and in this order.
	resume := s.stop()
	_ = w.conn.Close()
	h2()
	for _, c := range clients[:waiting/2] {
		_ = c.conn.Close()
	}
	resume()

	for _, c := range clients[waiting/2:] {
		c.want(unavailable)
	}
	w = f.ready(t)
	for range 3 {
		c := s.ask(signedHead)
		m := w.check()
		if ids[m.id] {
			t.Errorf("the id %d is used twice", m.id)
		}
		ids[m.id] = true
		w.answer(m.id, verified("https://a.example")...)
		c.want("verified||https://a.example")
	}
}

// TestLostWhileAsking lets nginx find out about a lost connection when it asks
// about a request, before it reads the end.
func TestLostWhileAsking(t *testing.T) {
	t.Parallel()
	s := start(t, "fake", linkConf)
	f := fake(t, s)
	w := f.ready(t)
	clients := make([]*client, 20)
	for i := range clients {
		clients[i] = s.ask("GET /page HTTP/1.1\r\nHost: example.com\r\n")
		clients[i].want("page")
	}
	waiting := s.ask(signedHead)
	w.check()

	resume := s.stop()
	for _, c := range clients {
		c.ask(signedHead)
	}
	_ = w.conn.Close()
	resume()

	waiting.want(unavailable)
	// The first one finds out, and the others wait for the new connection.
	clients[0].want(unavailable)
	w = f.ready(t)
	for range clients[1:] {
		w.answer(w.check().id, verified("https://a.example")...)
	}
	for _, c := range clients[1:] {
		c.want("verified||https://a.example")
	}
}

// streams sends n requests on one HTTP/2 connection. It returns a function that
// resets the connection.
func (s *server) streams(n int) (reset func()) {
	s.t.Helper()
	conn, err := net.Dial("tcp", address(s.http))
	if err != nil {
		s.t.Fatal(err)
	}
	s.t.Cleanup(func() { _ = conn.Close() })
	var protocols http.Protocols
	protocols.SetUnencryptedHTTP2(true)
	var dialed atomic.Bool
	transport := &http.Transport{
		Protocols: &protocols,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			if dialed.Swap(true) {
				return nil, errors.New("there is only one connection")
			}
			return conn, nil
		},
	}
	var requests sync.WaitGroup
	s.t.Cleanup(requests.Wait)
	send := func() {
		r, err := http.NewRequest("GET", "http://example.com/", nil)
		if err != nil {
			s.t.Error(err)
			return
		}
		r.Header.Set("Signature", "a")
		// The connection is reset before an answer comes.
		if resp, err := transport.RoundTrip(r); err == nil {
			_ = resp.Body.Close()
		}
	}
	before := s.writing()
	requests.Go(send)
	// The other requests then find the connection of the first one.
	s.wait("the first stream", func() bool { return s.writing() > before })
	for range n - 1 {
		requests.Go(send)
	}
	return func() {
		_ = conn.(*net.TCPConn).SetLinger(0)
		_ = conn.Close()
	}
}

func TestShutdown(t *testing.T) {
	t.Parallel()
	exiting := func(s *server) {
		t.Helper()
		s.signal(syscall.SIGQUIT)
		s.wait("the shutdown of the worker", func() bool { return strings.Contains(s.log(), "gracefully shutting down") })
	}
	t.Run("a request waits", func(t *testing.T) {
		t.Parallel()
		s := start(t, "fake", linkConf)
		w := fake(t, s).ready(t)
		c := s.ask(signedHead)
		m := w.check()
		exiting(s)
		time.Sleep(200 * time.Millisecond)
		w.answer(m.id, verified("https://a.example")...)
		c.want("verified||https://a.example")
		s.quit()
	})
	t.Run("only the next hello waits", func(t *testing.T) {
		t.Parallel()
		s := start(t, "fake", linkConf)
		f := fake(t, s)
		var hellos sync.WaitGroup
		defer hellos.Wait()
		_ = f.worker(t).conn.Close()
		hellos.Go(func() {
			// Every other hello fails too, until nginx has ended.
			b, oob := make([]byte, maxHello), make([]byte, 100)
			_ = f.control.SetReadDeadline(time.Now().Add(2 * patience))
			for {
				_, n, _, _, err := f.control.ReadMsgUnix(b, oob)
				if err != nil {
					return
				}
				messages, _ := syscall.ParseSocketControlMessage(oob[:n])
				for _, m := range messages {
					fds, _ := syscall.ParseUnixRights(&m)
					for _, fd := range fds {
						_ = syscall.Close(fd)
					}
				}
			}
		})
		s.quit()
	})
}

func TestOnlyWorkersSayHello(t *testing.T) {
	t.Parallel()
	s := start(t, "fake", strings.Replace(linkConf, "access_log off;", "access_log off; proxy_cache_path cache keys_zone=a:1m;", 1))
	f := fake(t, s)
	f.ready(t)
	// A process gets its title after the module had its turn.
	var titles []string
	s.wait("the processes for the cache", func() bool {
		titles = nil
		children, _ := os.ReadFile(fmt.Sprintf("/proc/%[1]d/task/%[1]d/children", s.cmd.Process.Pid))
		for _, pid := range strings.Fields(string(children)) {
			title, _ := os.ReadFile(filepath.Join("/proc", pid, "cmdline"))
			titles = append(titles, strings.TrimRight(string(title), "\x00"))
		}
		return slices.Contains(titles, "nginx: cache manager process") && slices.Contains(titles, "nginx: cache loader process")
	})
	if w := f.workerWithin(t, 10*time.Millisecond); w != nil {
		t.Errorf("another process than the worker says hello. nginx has %q", titles)
	}
}

func TestClientLeaves(t *testing.T) {
	t.Parallel()
	s := start(t, "fake", strings.Replace(linkConf, "access_log off;",
		`log_format outcome "$status $web_bot_auth_outcome $web_bot_auth_reason"; access_log access.log outcome;`, 1))
	w := fake(t, s).ready(t)
	c := s.ask(signedHead)
	m := w.check()
	_ = c.conn.Close()
	if got, err := w.read(); err != nil || !got.cancel || got.id != m.id {
		t.Errorf("got %+v (%v) after the client left, want a cancel for %d", got, err, m.id)
	}
	var log []byte
	s.wait("the line of the request", func() bool {
		log, _ = os.ReadFile(filepath.Join(s.dir, "access.log"))
		return len(log) > 0
	})
	if want := "499 unverified not_checked\n"; string(log) != want {
		t.Errorf("the access log has %q, want %q", log, want)
	}
}

// TestClientLeavesBeforeReady has the processors for itself, because all of it
// must happen within the second for which a request waits for ready.
func TestClientLeavesBeforeReady(t *testing.T) {
	s := start(t, "fake", linkConf)
	w := fake(t, s).worker(t)
	leaves := s.ask(signedHead + "X-Number: 1\r\n")
	stays := s.ask(signedHead + "X-Number: 2\r\n")
	s.wait("both requests", func() bool { return s.writing() == 2 })
	_ = leaves.conn.Close()
	s.wait("the end of one request", func() bool { return s.writing() == 1 })
	w.send(replyReady)
	m := w.check()
	if n := numberOf(t, m); n != 2 {
		t.Errorf("nginx asked about request %d, want only the one whose client stayed", n)
	}
	w.answer(m.id, verified("https://a.example")...)
	stays.want("verified||https://a.example")
}

// TestAnswerAfterPostAction gets the answer for a request that nginx has sent to
// another location, because its client left.
func TestAnswerAfterPostAction(t *testing.T) {
	t.Parallel()
	// nginx sends every request there after its end, also this one again, so only
	// this one counts and only until it has an answer.
	var requests atomic.Int64
	answered := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Number") == "1" {
			requests.Add(1)
			<-answered
		}
	}))
	defer upstream.Close()
	defer close(answered)
	s := start(t, "fake", strings.Replace(linkConf, "server_name example.com;",
		"server_name example.com; post_action /after; location = /after { proxy_pass "+upstream.URL+"; }", 1))
	w := fake(t, s).ready(t)
	c := s.ask(signedHead + "X-Number: 1\r\n")
	m := w.check()
	_ = c.conn.Close()
	s.wait("the request at the other location", func() bool { return requests.Load() > 0 })
	w.answer(m.id, verified("https://a.example")...)

	// nginx has read the answer by the time it answers this one.
	next := s.ask(signedHead + "Connection: close\r\n")
	w.answer(w.check().id, verified("https://b.example")...)
	next.want("verified||https://b.example")
	time.Sleep(100 * time.Millisecond)
	if n := requests.Load(); n != 1 {
		t.Errorf("nginx sent the request %d times, want once", n)
	}
}
