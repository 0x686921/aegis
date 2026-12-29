//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/0x686921/aegis/internal/check"
	"github.com/0x686921/aegis/internal/wba"
	"github.com/TecharoHQ/samesame"
)

// testTimeout is how long a test waits for something that must happen.
const testTimeout = 20 * time.Second

// waitFor waits until done returns true.
func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(testTimeout); !done(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("no %s within %s", what, testTimeout)
		}
	}
}

// receive returns the next value of c.
func receive[T any](t *testing.T, what string, c <-chan T) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(testTimeout):
		t.Fatalf("no %s within %s", what, testTimeout)
		panic("unreachable")
	}
}

// testAgent is samesame's signer for an agent, with its private key, the URL of
// its key directory and the number of requests its server has received.
type testAgent struct {
	*samesame.Signer
	key       crypto.Signer
	directory string
	requests  *atomic.Int64
}

// newAgent returns a new agent whose key directory is served from a local
// HTTPS server until the test ends. The server answers once gate is closed.
func newAgent(t *testing.T, gate <-chan struct{}) testAgent {
	t.Helper()
	key, err := samesame.GenerateKey(samesame.AlgEd25519)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(nil)
	authority := srv.Listener.Addr().String()
	directory, err := samesame.NewDirectoryHandler([]crypto.Signer{key}, samesame.DirectoryHandlerOptions{
		Authorities: []string{authority},
	})
	if err != nil {
		t.Fatal(err)
	}
	requests := new(atomic.Int64)
	stop := make(chan struct{})
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		select {
		case <-gate:
			directory.ServeHTTP(w, r)
		case <-stop:
		}
	})
	srv.StartTLS()
	t.Cleanup(func() {
		close(stop)
		srv.Close()
	})

	signer, err := samesame.NewSigner(key, samesame.SignerOptions{AgentOrigin: "https://" + authority})
	if err != nil {
		t.Fatal(err)
	}
	return testAgent{signer, key, "https://" + authority + samesame.WellKnownPath, requests}
}

// open is the gate of an agent whose key directory answers at once.
var open = func() <-chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}()

func unsigned(t *testing.T) *http.Request {
	t.Helper()
	r, err := http.NewRequest(http.MethodGet, "https://site.example/a?b=c", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("X-Secret", "secret-header-value")
	return r
}

func signed(t *testing.T, agent testAgent) *http.Request {
	t.Helper()
	r := unsigned(t)
	if err := agent.Sign(r); err != nil {
		t.Fatal(err)
	}
	return r
}

// nonceOf returns the nonce in the signature of r.
func nonceOf(t *testing.T, r *http.Request) string {
	t.Helper()
	m := regexp.MustCompile(`nonce="([^"]+)"`).FindStringSubmatch(r.Header.Get("Signature-Input"))
	if m == nil {
		t.Fatal("the signature has no nonce")
	}
	return m[1]
}

// headOf returns the request head of r and the number of its header lines.
func headOf(r *http.Request) (head string, lines uint32) {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: %s\r\n", r.Method, r.URL.RequestURI(), r.URL.Host)
	// A strings.Builder returns no error.
	_ = r.Header.Write(&b)
	b.WriteString("\r\n")
	return b.String(), uint32(strings.Count(b.String(), "\n") - 2)
}

// checkOf returns the message that asks about a request over HTTPS.
func checkOf(id uint64, site, lines uint32, head string) []byte {
	b := binary.NativeEndian.AppendUint64([]byte{kindCheck}, id)
	b = append(b, 1)
	b = binary.NativeEndian.AppendUint32(b, site)
	b = binary.NativeEndian.AppendUint32(b, lines)
	return append(b, head...)
}

func cancelOf(id uint64) []byte {
	return binary.NativeEndian.AppendUint64([]byte{kindCancel}, id)
}

// testLog is a log that the checker writes while the test reads it.
type testLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *testLog) Write(b []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(b)
}

func (l *testLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// want waits for the first line of the log and checks that the log is that line,
// which matches pattern.
func (l *testLog) want(t *testing.T, pattern string) {
	t.Helper()
	waitFor(t, "log line", func() bool { return strings.Contains(l.String(), "\n") })
	if got := l.String(); !regexp.MustCompile(`\A` + pattern + `\n\z`).MatchString(got) {
		t.Errorf("log = %q, want one line that matches %q", got, pattern)
	}
}

func (l *testLog) wantEmpty(t *testing.T) {
	t.Helper()
	if got := l.String(); got != "" {
		t.Errorf("log = %q, want nothing", got)
	}
}

// socketPair returns the two ends of a new socket pair, as a connection and as
// a file. Both are closed when the test ends. The connection has a deadline, so
// that a test that waits in vain fails.
func socketPair(t *testing.T, sotype int) (*net.UnixConn, *os.File) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, sotype|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	near, far := os.NewFile(uintptr(fds[0]), "near"), os.NewFile(uintptr(fds[1]), "far")
	t.Cleanup(func() { _ = far.Close() })
	conn := connOf(t, near)
	if err := conn.SetDeadline(time.Now().Add(3 * testTimeout)); err != nil {
		t.Fatal(err)
	}
	return conn, far
}

// connOf returns the connection of f and closes f.
func connOf(t *testing.T, f *os.File) *net.UnixConn {
	t.Helper()
	conn, err := net.FileConn(f)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	t.Cleanup(func() { _ = conn.Close() })
	return conn.(*net.UnixConn)
}

// testChecker is a checker that runs in the test process.
type testChecker struct {
	*checker
	control *net.UnixConn // nginx's end of the control socket
	log     *testLog
}

// startChecker runs a checker until the test ends, whose verifiers have the
// options that tweak changes, when it is set. The test then fails unless the
// checker has ended without an error and has let go of everything that the
// workers used.
func startChecker(t *testing.T, tweak func(*wba.VerifierOptions)) *testChecker {
	t.Helper()
	// Every httptest server has the same certificate.
	srv := httptest.NewTLSServer(nil)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	srv.Close()
	tweakFetcher = func(o *wba.FetcherOptions) {
		o.AllowPrivateAddresses = true
		o.TLSConfig = &tls.Config{RootCAs: pool}
	}
	tweakVerifier = tweak
	// The checker reads both until it has ended, so this cleanup must run last.
	t.Cleanup(func() { tweakFetcher, tweakVerifier = nil, nil })

	control, far := socketPair(t, syscall.SOCK_SEQPACKET)
	l := new(testLog)
	c := &testChecker{newChecker(log.New(l, "", 0)), control, l}
	ended := make(chan error, 1)
	conn := connOf(t, far)
	go func() { ended <- c.run(conn) }()
	t.Cleanup(func() {
		_ = control.Close()
		if err := receive(t, "end of the checker", ended); err != nil {
			t.Errorf("checker ended with %v", err)
		}
		c.waitForUsers(t, 0)
	})
	return c
}

// users returns how many sites of connected workers use a value of s.
func users[K comparable, T any](s *shared[K, T]) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, v := range s.values {
		n += v.users
	}
	return n
}

// waitForUsers waits until connected workers have n sites. A worker's sites
// count until its last goroutine has returned.
func (c *testChecker) waitForUsers(t *testing.T, n int) {
	t.Helper()
	waitFor(t, fmt.Sprintf("%d sites in use", n), func() bool {
		return users(&c.resolvers) == n && users(&c.nonces) == n
	})
}

// hello sends b with files over the control socket.
func (c *testChecker) hello(t *testing.T, b string, files ...*os.File) {
	t.Helper()
	var rights []byte
	if len(files) > 0 {
		fds := make([]int, len(files))
		for i, f := range files {
			fds[i] = int(f.Fd())
		}
		rights = syscall.UnixRights(fds...)
	}
	if b == "" {
		sendEmpty(t, c.control, rights)
		return
	}
	if _, _, err := c.control.WriteMsgUnix([]byte(b), rights, nil); err != nil {
		t.Fatal(err)
	}
}

// sendEmpty sends an empty packet with rights. WriteMsgUnix would add a byte.
func sendEmpty(t *testing.T, conn *net.UnixConn, rights []byte) {
	t.Helper()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	msg := syscall.Msghdr{Control: &rights[0]}
	msg.SetControllen(len(rights))
	var errno syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		_, _, errno = syscall.Syscall(syscall.SYS_SENDMSG, fd, uintptr(unsafe.Pointer(&msg)), 0)
	}); err != nil {
		t.Fatal(err)
	}
	if errno != 0 {
		t.Fatal(errno)
	}
}

// testWorker is a worker's end of its connection.
type testWorker struct {
	*net.UnixConn
}

// connect connects a new worker with the settings of its sites, which must be
// accepted.
func (c *testChecker) connect(t *testing.T, sites string) testWorker {
	t.Helper()
	w := c.sayHello(t, sites)
	w.wantReply(t, 1)
	return w
}

// sayHello is connect without waiting for the reply.
func (c *testChecker) sayHello(t *testing.T, sites string) testWorker {
	t.Helper()
	conn, far := socketPair(t, syscall.SOCK_SEQPACKET)
	c.hello(t, fmt.Sprintf(`{"version":%q,"sites":%s}`, version, sites), far)
	_ = far.Close()
	return testWorker{conn}
}

// wantReply checks that the next packet is the one byte want. The reply to a
// hello is 1 for ready and 2 for refused.
func (w testWorker) wantReply(t *testing.T, want byte) {
	t.Helper()
	b := make([]byte, 4096)
	n, err := w.Read(b)
	if err != nil || !bytes.Equal(b[:n], []byte{want}) {
		t.Fatalf("reply = %q, %v, want %q", b[:n], err, []byte{want})
	}
}

func (w testWorker) send(t *testing.T, b []byte) {
	t.Helper()
	if _, err := w.Write(b); err != nil {
		t.Fatal(err)
	}
}

func (w testWorker) sendRequest(t *testing.T, id uint64, site uint32, r *http.Request) {
	t.Helper()
	head, lines := headOf(r)
	w.send(t, checkOf(id, site, lines, head))
}

// next returns the next answer, or false when the connection has ended.
func (w testWorker) next(t *testing.T) (id uint64, fields []string, ok bool) {
	t.Helper()
	b := make([]byte, 4096)
	n, err := w.Read(b)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	if err != nil {
		return 0, nil, false
	}
	if n < 8 {
		t.Fatalf("answer = %q, too short", b[:n])
	}
	return binary.NativeEndian.Uint64(b), strings.Split(string(b[8:n]), "\n"), true
}

// want checks that the next answer is the one for id, with outcome and reason.
func (w testWorker) want(t *testing.T, id uint64, outcome, reason string) {
	t.Helper()
	got, fields, ok := w.next(t)
	if !ok {
		t.Fatal("the connection has ended")
	}
	if got != id || len(fields) != 7 || fields[0] != outcome || fields[1] != reason {
		t.Fatalf("answer for %d = %q, want %s %q for %d", got, fields, outcome, reason, id)
	}
}

// wantEnd checks that the connection has ended without another answer.
func (w testWorker) wantEnd(t *testing.T) {
	t.Helper()
	if id, fields, ok := w.next(t); ok {
		t.Errorf("answer for %d = %q, want the end of the connection", id, fields)
	}
}

// lookups reports the key directory lookups of requests, the context of each and
// the error of each that fails. The request goes on once the test, or the
// buffer of failed, has taken the error.
type lookups struct {
	started chan context.Context
	failed  chan error
}

func newLookups(buffer int) lookups {
	return lookups{make(chan context.Context, 1000), make(chan error, buffer)}
}

func (l lookups) watch(o *wba.VerifierOptions) {
	o.Resolver = watchedResolver{o.Resolver, l}
}

type watchedResolver struct {
	wba.KeyResolver
	lookups lookups
}

func (r watchedResolver) Resolve(ctx context.Context, where wba.Lookup) (*wba.Directory, *url.URL, error) {
	r.lookups.started <- ctx
	dir, id, err := r.KeyResolver.Resolve(ctx, where)
	if err != nil {
		r.lookups.failed <- err
	}
	return dir, id, err
}

// wantCanceled checks that the next failed lookup was cancelled.
func (l lookups) wantCanceled(t *testing.T) {
	t.Helper()
	if err := receive(t, "failed lookup", l.failed); !errors.Is(err, context.Canceled) {
		t.Errorf("lookup failed with %v, want context.Canceled", err)
	}
}

func TestVerifiedRequest(t *testing.T) {
	agent := newAgent(t, open)
	l := newLookups(0)
	c := startChecker(t, l.watch)
	w := c.connect(t, `[{}]`)
	w.sendRequest(t, 7, 0, signed(t, agent))
	ctx := receive(t, "lookup", l.started)
	id, fields, ok := w.next(t)
	want := []string{"verified", "", agent.directory, agent.KeyID(), "sig1", "0", "0"}
	if !ok || id != 7 || !reflect.DeepEqual(fields, want) {
		t.Errorf("answer for %d = %q, want %q for 7", id, fields, want)
	}
	// A context that stays open would add up while the connection lasts.
	receive(t, "end of the request's context", ctx.Done())
	c.log.wantEmpty(t)
}

func TestNonblockingDescriptor(t *testing.T) {
	agent := newAgent(t, open)
	c := startChecker(t, nil)
	conn, far := socketPair(t, syscall.SOCK_SEQPACKET|syscall.SOCK_NONBLOCK)
	flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, far.Fd(), syscall.F_GETFL, 0)
	if errno != 0 || flags&syscall.O_NONBLOCK == 0 {
		t.Fatalf("flags of the descriptor = %#x, %v, want O_NONBLOCK in them", flags, errno)
	}
	c.hello(t, fmt.Sprintf(`{"version":%q,"sites":[{}]}`, version), far)
	_ = far.Close()
	w := testWorker{conn}
	w.wantReply(t, 1)
	w.sendRequest(t, 1, 0, signed(t, agent))
	w.want(t, 1, "verified", "")
	_ = w.Close()
	c.waitForUsers(t, 0)
	c.log.wantEmpty(t)
}

func TestTwoSites(t *testing.T) {
	agent := newAgent(t, open)
	w := startChecker(t, nil).connect(t, `[{"allowed_hosts":["other.example"]},{}]`)
	w.sendRequest(t, 1, 0, signed(t, agent))
	w.want(t, 1, "unverified", "discovery_failed")
	w.sendRequest(t, 2, 1, signed(t, agent))
	w.want(t, 2, "verified", "")
}

func TestOtherVersionIsRefused(t *testing.T) {
	c := startChecker(t, nil)
	conn, far := socketPair(t, syscall.SOCK_SEQPACKET)
	c.hello(t, `{"version":"1.2.3\nInjected line","sites":[{}]}`, far)
	_ = far.Close()
	refused := testWorker{conn}
	refused.wantReply(t, 2)
	refused.wantEnd(t)
	c.log.want(t, `refused a worker: "the module has version .*1\.2\.3.*Injected line.* and this program .*dev.*"`)

	w := c.connect(t, `[{}]`)
	w.sendRequest(t, 1, 0, unsigned(t))
	w.want(t, 1, "unverified", "no_signature")
}

// openFiles returns how many descriptors this process has open.
func openFiles(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func TestRefusedHello(t *testing.T) {
	settings := func(sites string) string { return fmt.Sprintf(`{"version":%q,"sites":%s}`, version, sites) }
	valid := settings(`[{}]`)
	const packet = syscall.SOCK_SEQPACKET
	for _, tc := range []struct {
		name    string
		hello   string
		sotypes []int // of the sockets sent along
		wantLog string
	}{
		{"over the limit", valid + strings.Repeat(" ", maxMessage+1-len(valid)), []int{packet}, "the message was cut off"},
		{"empty", "", []int{packet}, "unexpected end of JSON input"},
		{"no descriptor", valid, nil, "the hello came with 0 descriptors, not 1"},
		{"two descriptors", valid, []int{packet, packet}, "the hello came with 2 descriptors, not 1"},
		{"three descriptors", valid, []int{packet, packet, packet}, "the message was cut off"},
		{"stream socket", valid, []int{syscall.SOCK_STREAM}, "the descriptor is not a packet socket"},
		{"unknown setting", settings(`[{"nonce_store":{}}]`), []int{packet}, `.*unknown field .*nonce_store.*`},
		{"two wrong settings", settings(`[{"ttl":0,"min_ttl":0}]`), []int{packet}, `site 0: ttl must be positive\\nmin_ttl must be positive`},
		{"options without a verifier", settings(`[{},{"max_signatures":99}]`), []int{packet}, `site 1: .*RequireNonce needs a NonceStore`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := startChecker(t, func(o *wba.VerifierOptions) {
				if o.MaxSignatures == 99 {
					o.RequireNonce, o.NonceStore = true, nil
				}
			})
			if err := c.control.SetWriteBuffer(2 * maxMessage); err != nil {
				t.Fatal(err)
			}
			before := openFiles(t)
			var near []*net.UnixConn
			var far []*os.File
			for _, sotype := range tc.sotypes {
				conn, f := socketPair(t, sotype)
				near, far = append(near, conn), append(far, f)
			}
			c.hello(t, tc.hello, far...)
			c.log.want(t, `refused a worker: "`+tc.wantLog+`"`)
			for i, conn := range near {
				_ = far[i].Close()
				if len(near) == 1 && tc.sotypes[i] == packet {
					testWorker{conn}.wantReply(t, 2)
				}
				// Reading ends once no descriptor of the other end is open.
				testWorker{conn}.wantEnd(t)
				_ = conn.Close()
			}
			waitFor(t, "return to the number of open files before", func() bool { return openFiles(t) == before })
			c.waitForUsers(t, 0)

			w := c.connect(t, `[{}]`)
			w.sendRequest(t, 1, 0, unsigned(t))
			w.want(t, 1, "unverified", "no_signature")
		})
	}

	t.Run("no socket", func(t *testing.T) {
		c := startChecker(t, nil)
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		c.hello(t, valid, w)
		_ = w.Close()
		c.log.want(t, `refused a worker: ".*socket operation on non-socket"`)
		if _, err := r.Read(make([]byte, 1)); err == nil {
			t.Error("read from the pipe, want its end")
		}
	})
}

func TestLostDescriptorGetsNoReply(t *testing.T) {
	conn, far := socketPair(t, syscall.SOCK_SEQPACKET)
	refuse(errCutOff, syscall.MSG_CTRUNC, []*os.File{far})
	_ = far.Close()
	testWorker{conn}.wantEnd(t)
}

func TestRefusedIsFinal(t *testing.T) {
	c := newChecker(log.New(new(testLog), "", 0))
	conn, far := socketPair(t, syscall.SOCK_SEQPACKET)
	files := []*os.File{far}
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	// Until the limit is back the process gets no new descriptor.
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: 1, Max: limit.Max}); err != nil {
		t.Fatal(err)
	}
	err := c.accept(fmt.Appendf(nil, `{"version":%q,"sites":[{}]}`, version), 0, files)
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	if err == nil {
		t.Fatal("accepted a worker without a free descriptor")
	}
	t.Log(err)
	// The same hello could be accepted now.
	refuse(err, 0, files)
	_ = far.Close()
	testWorker{conn}.wantEnd(t)
}

func TestReadyComesBeforeTheAnswers(t *testing.T) {
	const sent = 20
	c := startChecker(t, nil)
	// The requests are there before the hello, so an answer could come at once.
	for range 50 {
		conn, far := socketPair(t, syscall.SOCK_SEQPACKET)
		w := testWorker{conn}
		for id := range uint64(sent) {
			w.sendRequest(t, id, 0, unsigned(t))
		}
		c.hello(t, fmt.Sprintf(`{"version":%q,"sites":[{}]}`, version), far)
		_ = far.Close()
		w.wantReply(t, 1)
		for range sent {
			if id, fields, ok := w.next(t); !ok || len(fields) != 7 {
				t.Fatalf("answer for %d = %q, %t, want one with 7 fields", id, fields, ok)
			}
		}
		_ = w.Close()
	}
	c.log.wantEmpty(t)
}

func TestUnreadReplyHoldsUpNoHello(t *testing.T) {
	c := startChecker(t, nil)
	for range 20 {
		c.sayHello(t, `[{}]`)
		c.sayHello(t, `[]`)
	}
	// The socket of this worker is full before its hello.
	conn, far := socketPair(t, syscall.SOCK_SEQPACKET)
	packets := 0
	for syscall.Sendto(int(far.Fd()), []byte{0}, syscall.MSG_DONTWAIT, nil) == nil {
		packets++
	}
	c.hello(t, fmt.Sprintf(`{"version":%q,"sites":[]}`, version), far)
	_ = far.Close()

	w := c.connect(t, `[{}]`)
	w.sendRequest(t, 1, 0, unsigned(t))
	w.want(t, 1, "unverified", "no_signature")

	full := testWorker{conn}
	for range packets {
		full.wantReply(t, 0)
	}
	full.wantReply(t, 2)
	full.wantEnd(t)
}

func TestReplyThatCannotBeSent(t *testing.T) {
	c := startChecker(t, nil)
	conn, far := socketPair(t, syscall.SOCK_SEQPACKET)
	// The worker still holds its end, so only the failed reply can end this.
	if err := conn.CloseRead(); err != nil {
		t.Fatal(err)
	}
	c.hello(t, fmt.Sprintf(`{"version":%q,"sites":[{}]}`, version), far)
	_ = far.Close()
	c.connect(t, `[{}]`)
	c.waitForUsers(t, 1)
	c.log.wantEmpty(t)
}

func TestMessagesAtTheLimit(t *testing.T) {
	agent := newAgent(t, open)
	c := startChecker(t, nil)
	conn, far := socketPair(t, syscall.SOCK_SEQPACKET)
	hello := fmt.Sprintf(`{"version":%q,"sites":[{}]}`, version)
	c.hello(t, hello+strings.Repeat(" ", maxMessage-len(hello)), far)
	_ = far.Close()

	r := signed(t, agent)
	r.Header.Set("X-Padding", "")
	head, _ := headOf(r)
	r.Header.Set("X-Padding", strings.Repeat("a", maxMessage-checkSize-len(head)))
	head, lines := headOf(r)
	b := checkOf(1, 0, lines, head)
	if len(b) != maxMessage {
		t.Fatalf("message has %d bytes, want %d", len(b), maxMessage)
	}
	w := testWorker{conn}
	w.wantReply(t, 1)
	w.send(t, b)
	w.want(t, 1, "verified", "")
	c.log.wantEmpty(t)
}

func TestBrokenMessageClosesTheConnection(t *testing.T) {
	head, lines := headOf(unsigned(t))
	valid := checkOf(2, 0, lines, head)
	for _, tc := range []struct {
		name    string
		b       []byte
		rights  bool // whether a descriptor comes with it
		wantLog string
		waiting bool // whether it is broken only while request 1 waits
	}{
		{name: "over the limit", b: append(valid, make([]byte, maxMessage+1-len(valid))...), wantLog: "the message was cut off"},
		{name: "with a descriptor", b: valid, rights: true, wantLog: "the message was cut off"},
		{name: "too short", b: valid[:3], wantLog: "a message of 3 bytes is too short"},
		{name: "unknown kind", b: append([]byte{9}, valid[1:]...), wantLog: "unknown message kind 9"},
		{name: "unknown site", b: checkOf(2, 2, lines, head), wantLog: "the message names site 2 of 2"},
		{name: "id that is waiting", b: checkOf(1, 0, lines, head), wantLog: "request 1 is still waiting", waiting: true},
	} {
		for _, waiting := range []bool{false, true} {
			if tc.waiting && !waiting {
				continue
			}
			t.Run(fmt.Sprintf("%s, request waiting %t", tc.name, waiting), func(t *testing.T) {
				gate := make(chan struct{})
				agent := newAgent(t, gate)
				l := newLookups(10)
				c := startChecker(t, l.watch)
				w, other := c.connect(t, `[{},{}]`), c.connect(t, `[{}]`)
				other.sendRequest(t, 1, 0, signed(t, agent))
				receive(t, "lookup", l.started)
				if waiting {
					w.sendRequest(t, 1, 0, signed(t, agent))
					receive(t, "lookup", l.started)
				}

				if err := w.SetWriteBuffer(2 * maxMessage); err != nil {
					t.Fatal(err)
				}
				var rights []byte
				if tc.rights {
					rights = syscall.UnixRights(0)
				}
				if _, _, err := w.WriteMsgUnix(tc.b, rights, nil); err != nil {
					t.Fatal(err)
				}
				w.wantEnd(t)
				c.log.want(t, "closed the connection of a worker: "+tc.wantLog)
				if waiting {
					l.wantCanceled(t)
				}
				c.waitForUsers(t, 1)

				close(gate)
				other.want(t, 1, "verified", "")
				other.sendRequest(t, 2, 0, signed(t, agent))
				other.want(t, 2, "verified", "")
			})
		}
	}
}

func TestUnreadableRequest(t *testing.T) {
	agent := newAgent(t, open)
	c := startChecker(t, nil)
	w := c.connect(t, `[{}]`)
	const value = "secret-header-value"
	for i, tc := range []struct{ name, old, new string }{
		{"header in a value", value, value + "\r\nX-Injected: a"},
		{"header after a bare newline", value, value + "\nX-Injected: a"},
		{"folded value", value, value + "\r\n folded"},
		{"bytes after the head", "\r\n\r\n", "\r\n\r\nGET / HTTP/1.1\r\n\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := uint64(2 * i)
			head, lines := headOf(signed(t, agent))
			w.send(t, checkOf(id, 0, lines, strings.Replace(head, tc.old, tc.new, 1)))
			w.want(t, id, "unverified", "other")
			// The request without the change shows that nothing else is wrong.
			w.send(t, checkOf(id+1, 0, lines, head))
			w.want(t, id+1, "verified", "")
		})
	}
	c.log.wantEmpty(t)
}

func TestPanicCostsOneRequest(t *testing.T) {
	agent := newAgent(t, open)
	var panicWith atomic.Pointer[string]
	c := startChecker(t, func(o *wba.VerifierOptions) {
		o.Now = func() time.Time {
			if value := panicWith.Swap(nil); value != nil {
				panic(errors.New(*value))
			}
			return time.Now()
		}
	})
	w := c.connect(t, `[{}]`)
	w.sendRequest(t, 1, 0, signed(t, agent))
	w.want(t, 1, "verified", "")

	r := signed(t, agent)
	value := "Injected line\n" + r.Header.Get("X-Secret")
	panicWith.Store(&value)
	w.sendRequest(t, 2, 0, r)
	id, fields, ok := w.next(t)
	if want := []string{"unverified", "other", "", "", "", "0", "403"}; !ok || id != 2 || !reflect.DeepEqual(fields, want) {
		t.Errorf("answer for %d = %q, want %q for 2", id, fields, want)
	}
	c.log.want(t, `a check panicked with \*errors\.errorString: "goroutine .*verifyOne.*"`)
	if got := c.log.String(); strings.Contains(got, "Injected") || strings.Contains(got, r.Header.Get("X-Secret")) {
		t.Errorf("log = %q, has the panic's value", got)
	}

	w.sendRequest(t, 3, 0, signed(t, agent))
	w.want(t, 3, "verified", "")
	// The panicked request no longer waits, so its id is free.
	w.sendRequest(t, 2, 0, signed(t, agent))
	w.want(t, 2, "verified", "")
}

func TestCancel(t *testing.T) {
	gate := make(chan struct{})
	agent := newAgent(t, gate)
	// Without a buffer a cancelled request goes on only when the test allows it.
	l := newLookups(0)
	c := startChecker(t, l.watch)
	w, other := c.connect(t, `[{}]`), c.connect(t, `[{}]`)
	w.send(t, cancelOf(1))
	w.sendRequest(t, 1, 0, signed(t, agent))
	receive(t, "lookup", l.started)
	other.sendRequest(t, 1, 0, signed(t, agent))
	receive(t, "lookup", l.started)

	// The second request with the id must not get the answer of the first, which
	// ends only after the second has started.
	w.send(t, cancelOf(1))
	w.sendRequest(t, 1, 0, signed(t, agent))
	receive(t, "lookup", l.started)
	l.wantCanceled(t)
	// The answers for these leave time for a wrong one.
	for id := range uint64(50) {
		w.sendRequest(t, 100+id, 0, unsigned(t))
		w.want(t, 100+id, "unverified", "no_signature")
	}

	close(gate)
	w.want(t, 1, "verified", "")
	other.want(t, 1, "verified", "")
	if n := agent.requests.Load(); n != 1 {
		t.Errorf("%d downloads, want 1", n)
	}
	c.log.wantEmpty(t)
}

func TestCancelledBeforeItsCheck(t *testing.T) {
	agent := newAgent(t, open)
	c := startChecker(t, nil)
	w := &worker{log: c.checker.log}
	defer w.release()
	if err := c.addSite(w, check.Settings{}); err != nil {
		t.Fatal(err)
	}
	checkRequest := func(ctx context.Context, r *http.Request) string {
		head, lines := headOf(r)
		return string(w.check(ctx, message{https: true, lines: lines, head: []byte(head)}))
	}
	// Without the key directory in the cache the lookup would refuse a cancelled
	// request.
	if got := checkRequest(t.Context(), signed(t, agent)); !strings.Contains(got, "verified\n\n") {
		t.Fatalf("answer = %q, want verified", got)
	}

	r := signed(t, agent)
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	checkRequest(cancelled, r)
	// A signature check would have recorded the nonce, and this would be a replay.
	if got := checkRequest(t.Context(), r); !strings.Contains(got, "verified\n\n") {
		t.Errorf("answer = %q, want verified, as the cancelled request had no signature check", got)
	}
	c.log.wantEmpty(t)
}

func TestCancelledChecksAreLimited(t *testing.T) {
	const last = maxCancelled + 1
	agent := newAgent(t, open)
	begun, release := make(chan struct{}, last+1), make(chan struct{})
	c := startChecker(t, func(o *wba.VerifierOptions) {
		o.Now = func() time.Time {
			begun <- struct{}{}
			<-release
			return time.Now()
		}
	})
	w, other := c.connect(t, `[{}]`), c.connect(t, `[{}]`)
	for id := range uint64(last) {
		w.sendRequest(t, id, 0, signed(t, agent))
		receive(t, "check", begun)
	}
	for id := range uint64(last) {
		w.send(t, cancelOf(id))
	}
	w.sendRequest(t, last, 0, signed(t, agent))
	// The answers for these leave time for the check to begin too early.
	for id := range uint64(50) {
		other.sendRequest(t, id, 0, unsigned(t))
		other.want(t, id, "unverified", "no_signature")
	}
	if len(begun) != 0 {
		t.Errorf("a check began while %d cancelled ones ran", last)
	}

	release <- struct{}{}
	receive(t, "check after a cancelled one has returned", begun)
	close(release)
	w.want(t, last, "verified", "")
	c.log.wantEmpty(t)
}

func TestCancelledDownloadsDoNotBlock(t *testing.T) {
	const sent = 2 * maxCancelled
	agent := newAgent(t, nil)
	l := newLookups(sent)
	c := startChecker(t, l.watch)
	w := c.connect(t, `[{}]`)
	for id := range uint64(sent) {
		w.sendRequest(t, id, 0, signed(t, agent))
		receive(t, "lookup", l.started)
	}
	for id := range uint64(sent) {
		w.send(t, cancelOf(id))
	}
	w.sendRequest(t, sent, 0, unsigned(t))
	w.want(t, sent, "unverified", "no_signature")
	c.log.wantEmpty(t)
}

func TestWorkerLeaves(t *testing.T) {
	gate := make(chan struct{})
	agent := newAgent(t, gate)
	// Without a buffer a cancelled request goes on only when the test allows it.
	l := newLookups(0)
	c := startChecker(t, l.watch)
	w, other := c.connect(t, `[{}]`), c.connect(t, `[{}]`)
	w.sendRequest(t, 1, 0, signed(t, agent))
	receive(t, "lookup", l.started)
	other.sendRequest(t, 1, 0, signed(t, agent))
	receive(t, "lookup", l.started)

	_ = w.Close()
	// The answers for these leave time to let go of the values too early.
	for id := range uint64(50) {
		other.sendRequest(t, 100+id, 0, unsigned(t))
		other.want(t, 100+id, "unverified", "no_signature")
	}
	if n := users(&c.resolvers); n != 2 {
		t.Errorf("%d sites in use while a check of the first worker runs, want 2", n)
	}
	l.wantCanceled(t)
	c.waitForUsers(t, 1)

	close(gate)
	other.want(t, 1, "verified", "")
	if n := agent.requests.Load(); n != 1 {
		t.Errorf("%d downloads, want 1", n)
	}
	c.log.wantEmpty(t)
}

func TestWorkerStopsReading(t *testing.T) {
	const sent = 2000
	l := newLookups(10)
	c := startChecker(t, l.watch)
	w, other := c.connect(t, `[{}]`), c.connect(t, `[{}]`)
	for id := range uint64(sent) {
		w.sendRequest(t, id, 0, unsigned(t))
	}

	// The checker still reads the worker's messages.
	agent := newAgent(t, nil)
	w.sendRequest(t, sent, 0, signed(t, agent))
	receive(t, "lookup", l.started)
	w.send(t, cancelOf(sent))
	l.wantCanceled(t)
	other.sendRequest(t, 1, 0, unsigned(t))
	other.want(t, 1, "unverified", "no_signature")

	if err := w.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	c.waitForUsers(t, 1)
	got := 0
	for {
		if _, _, ok := w.next(t); !ok {
			break
		}
		got++
	}
	if got == 0 || got >= sent {
		t.Errorf("%d answers fit in the socket, want some of %d so that the others had to wait", got, sent)
	}
}

func TestWorkerWithoutItsReadingEnd(t *testing.T) {
	c := startChecker(t, nil)
	w := c.connect(t, `[{}]`)
	if err := w.CloseRead(); err != nil {
		t.Fatal(err)
	}
	w.sendRequest(t, 1, 0, unsigned(t))
	// The worker still holds its end, so only the failed answer can end this.
	waitFor(t, "end of the connection", func() bool {
		_, err := w.Write(cancelOf(2))
		return err != nil
	})
	c.log.wantEmpty(t)
	c.waitForUsers(t, 0)
}

func TestSharedAcrossSitesAndWorkers(t *testing.T) {
	agent := newAgent(t, open)
	c := startChecker(t, nil)
	// The last site names the default, which counts as different from an absent
	// setting.
	const sites = `[{},{},{"max_nonces":65536}]`
	first := c.connect(t, sites)
	r := signed(t, agent)
	first.sendRequest(t, 1, 0, r)
	first.want(t, 1, "verified", "")
	first.sendRequest(t, 2, 0, r)
	first.want(t, 2, "invalid", "replay")
	first.sendRequest(t, 3, 1, r)
	first.want(t, 3, "invalid", "replay")
	first.sendRequest(t, 4, 2, r)
	first.want(t, 4, "verified", "")
	_ = first.Close()
	c.waitForUsers(t, 0)

	second := c.connect(t, sites)
	for site := range uint32(3) {
		second.sendRequest(t, uint64(site), site, r)
		second.want(t, uint64(site), "invalid", "replay")
	}
	if n := agent.requests.Load(); n != 1 {
		t.Errorf("%d downloads, want 1", n)
	}

	// The store holds the digest of the nonce and not the nonce.
	nonces, release := c.nonces.take(0, func() digestStore {
		t.Error("the nonces of the first site are gone")
		return digestStore{store: wba.NewMemoryNonceStore(0)}
	})
	defer release()
	fresh, err := nonces.store.CheckAndRecord(t.Context(), agent.directory, check.NonceDigest(nonceOf(t, r)), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if fresh {
		t.Error("the store does not hold the digest of the nonce")
	}
}

// setStoreStart changes storeStart until the test ends. The checker must start
// after this call.
func setStoreStart(t *testing.T, start func() time.Time) {
	t.Helper()
	before := storeStart
	storeStart = start
	t.Cleanup(func() { storeStart = before })
}

// signVerified sends new requests of agent until one verifies, and returns that
// one. A nonce store does not vouch for those from the second of its start.
func (w testWorker) signVerified(t *testing.T, agent testAgent) (r *http.Request) {
	t.Helper()
	id := uint64(1000)
	waitFor(t, "verified request", func() bool {
		id++
		r = signed(t, agent)
		w.sendRequest(t, id, 0, r)
		_, fields, ok := w.next(t)
		if !ok {
			t.Fatal("the connection has ended")
		}
		return fields[0] == "verified"
	})
	return r
}

func TestNewNonceStoreRefusesEarlierNonces(t *testing.T) {
	agent := newAgent(t, open)
	setStoreStart(t, time.Now)
	c := startChecker(t, nil)
	first := c.connect(t, `[{}]`)
	seen, unseen := first.signVerified(t, agent), signed(t, agent)

	// This worker gets the store of the first one, with its start.
	second := c.connect(t, `[{}]`)
	second.sendRequest(t, 1, 0, seen)
	second.want(t, 1, "invalid", "replay")
	second.sendRequest(t, 2, 0, unseen)
	second.want(t, 2, "verified", "")

	_, _ = first.Close(), second.Close()
	c.waitForUsers(t, 0)
	// TestShared shows that this happens 10 seconds after the last user has left.
	c.nonces.mu.Lock()
	clear(c.nonces.values)
	c.nonces.mu.Unlock()
	third := c.connect(t, `[{}]`)
	third.sendRequest(t, 1, 0, seen)
	third.want(t, 1, "unverified", "nonce_store")
	third.signVerified(t, agent)
	c.log.wantEmpty(t)
}

func TestPredates(t *testing.T) {
	start := time.Now()
	now := start.Add(10 * time.Second)
	// Only the wall clock moves. It has its seconds from bit 30 on.
	setBack := now
	*(*uint64)(unsafe.Pointer(&setBack)) -= 3600 << 30
	if wall, elapsed := setBack.Round(0).Sub(now.Round(0)), setBack.Sub(start); wall != -time.Hour || elapsed != 10*time.Second {
		t.Fatalf("the clock moved by %s, with %s since the start, want -1h and 10s", wall, elapsed)
	}
	for _, tc := range []struct {
		name  string
		now   time.Time
		after time.Duration // of the creation, since the start
		want  bool
	}{
		{"in whole seconds, in the second of the start", now, -time.Duration(start.Nanosecond()), true},
		{"before the start", now, -1, true},
		{"at the start", now, 0, false},
		{"after the start", now, 1, false},
		{"before the start, clock set back", setBack, -time.Hour - 1, true},
		{"at the start, clock set back", setBack, -time.Hour, false},
		{"after the start, clock set back", setBack, -time.Hour + 1, false},
	} {
		// A time from a signature has no monotonic clock.
		if got := predates(start.Round(0).Add(tc.after), start, tc.now); got != tc.want {
			t.Errorf("%s: predates = %t, want %t", tc.name, got, tc.want)
		}
	}
}

func TestLogHasNoRequestText(t *testing.T) {
	gate := make(chan struct{})
	agent, hanging := newAgent(t, open), newAgent(t, gate)
	var panicWith atomic.Pointer[string]
	l := newLookups(10)
	c := startChecker(t, func(o *wba.VerifierOptions) {
		l.watch(o)
		o.Now = func() time.Time {
			if value := panicWith.Swap(nil); value != nil {
				panic(*value)
			}
			return time.Now()
		}
	})
	var secrets []string
	request := func(agent testAgent) *http.Request {
		r := signed(t, agent)
		for _, values := range r.Header {
			secrets = append(secrets, values...)
		}
		signature := strings.TrimSuffix(strings.TrimPrefix(r.Header.Get("Signature"), "sig1=:"), ":")
		secrets = append(secrets, nonceOf(t, r), signature)
		return r
	}

	const sites = `[{},{"allowed_hosts":["other.example"]}]`
	w := c.connect(t, sites)
	r := request(agent)
	w.sendRequest(t, 1, 0, r)
	w.want(t, 1, "verified", "")
	w.sendRequest(t, 2, 0, r)
	w.want(t, 2, "invalid", "replay")
	w.sendRequest(t, 3, 1, request(agent))
	w.want(t, 3, "unverified", "discovery_failed")
	r = request(agent)
	r.Header.Set("Signature", "sig1=:"+strings.Repeat("A", 86)+"==:")
	w.sendRequest(t, 4, 0, r)
	w.want(t, 4, "invalid", "bad_signature")
	r = request(agent)
	r.Header.Set("Signature-Agent", "secret-header-value")
	w.sendRequest(t, 5, 0, r)
	w.want(t, 5, "invalid", "malformed")
	head, lines := headOf(request(agent))
	w.send(t, checkOf(6, 0, lines+1, head))
	w.want(t, 6, "unverified", "other")
	c.log.wantEmpty(t)

	r = request(agent)
	head, _ = headOf(r)
	panicWith.Store(&head)
	w.sendRequest(t, 7, 0, r)
	w.want(t, 7, "unverified", "other")

	// Each of these ends the worker's connection with one line.
	head, lines = headOf(request(agent))
	valid := checkOf(2, 0, lines, head)
	broken := [][]byte{
		append(valid, make([]byte, maxMessage+1-len(valid))...),
		[]byte(head),
		valid[:checkSize-1],
		append(cancelOf(1), head...),
		checkOf(2, 2, lines, head),
		checkOf(1, 0, lines, head),
	}
	for _, b := range broken {
		w := c.connect(t, sites)
		if err := w.SetWriteBuffer(2 * maxMessage); err != nil {
			t.Fatal(err)
		}
		w.sendRequest(t, 1, 0, request(hanging))
		w.send(t, b)
		w.wantEnd(t)
	}
	// A request in place of the hello.
	c.hello(t, head)
	want := 1 + len(broken) + 1
	waitFor(t, "last log line", func() bool { return strings.Count(c.log.String(), "\n") >= want })

	got := c.log.String()
	if n := strings.Count(got, "\n"); n != want {
		t.Errorf("log has %d lines, want %d", n, want)
	}
	for _, secret := range secrets {
		if strings.Contains(got, secret) {
			t.Errorf("log = %q, has %q of a request", got, secret)
		}
	}
	close(gate)
}

func TestManyRequests(t *testing.T) {
	const each = 100
	gate := make(chan struct{})
	agent := newAgent(t, gate)
	l := newLookups(2 * each)
	c := startChecker(t, l.watch)
	workers := []testWorker{c.connect(t, `[{}]`), c.connect(t, `[{}]`)}
	cancelled := func(id uint64) bool { return id%4 == 0 }
	broken := func(id uint64) bool { return id%4 == 1 }
	// The label is in the answer of a verified request, so each has its own.
	label := func(worker int, id uint64) string { return fmt.Sprintf("w%d-%d", worker, id) }
	request := func(worker int, id uint64) *http.Request {
		signer, err := samesame.NewSigner(agent.key, samesame.SignerOptions{
			AgentOrigin: strings.TrimSuffix(agent.directory, samesame.WellKnownPath),
			Label:       label(worker, id),
		})
		if err != nil {
			t.Fatal(err)
		}
		r := unsigned(t)
		if err := signer.Sign(r); err != nil {
			t.Fatal(err)
		}
		if broken(id) {
			r.Header.Set("Signature", label(worker, id)+"=:"+strings.Repeat("A", 86)+"==:")
		}
		return r
	}
	wantFields := func(worker int, id uint64, fields []string) {
		t.Helper()
		want := []string{"verified", "", agent.directory, agent.KeyID(), label(worker, id), "0", "0"}
		if broken(id) {
			want = []string{"invalid", "bad_signature", "", "", "", "403", "403"}
		}
		if !reflect.DeepEqual(fields, want) {
			t.Fatalf("answer of worker %d for %d = %q, want %q", worker, id, fields, want)
		}
	}

	// All requests wait for the key directory, so each cancel comes in time.
	for id := range uint64(each) {
		for i, w := range workers {
			w.sendRequest(t, id, 0, request(i, id))
		}
	}
	for range each * len(workers) {
		receive(t, "lookup", l.started)
	}
	for id := range uint64(each) {
		for _, w := range workers {
			if cancelled(id) {
				w.send(t, cancelOf(id))
			}
		}
	}
	for range each / 4 * len(workers) {
		l.wantCanceled(t)
	}
	close(gate)
	for i, w := range workers {
		answers := make(map[uint64]int)
		for range each * 3 / 4 {
			id, fields, ok := w.next(t)
			if !ok || cancelled(id) {
				t.Fatalf("answer for %d = %q", id, fields)
			}
			wantFields(i, id, fields)
			answers[id]++
		}
		if len(answers) != each*3/4 {
			t.Errorf("%d ids have an answer, want %d", len(answers), each*3/4)
		}
	}

	// Now the directory is cached, so a cancel can cross the answer.
	for id := uint64(each); id < 2*each; id++ {
		for i, w := range workers {
			w.sendRequest(t, id, 0, request(i, id))
			if cancelled(id) {
				w.send(t, cancelOf(id))
			}
		}
	}
	for i, w := range workers {
		answers := make(map[uint64]int)
		for left := each * 3 / 4; left > 0; {
			id, fields, ok := w.next(t)
			if !ok {
				t.Fatal("the connection has ended")
			}
			wantFields(i, id, fields)
			answers[id]++
			if !cancelled(id) {
				left--
			}
		}
		if err := w.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		for {
			id, fields, ok := w.next(t)
			if !ok {
				break
			}
			wantFields(i, id, fields)
			answers[id]++
		}
		for id, n := range answers {
			if n != 1 || id < each || id >= 2*each {
				t.Errorf("%d answers for %d, want at most 1 for an id that was sent", n, id)
			}
		}
	}
	c.log.wantEmpty(t)
}

func TestRunReturnsAnError(t *testing.T) {
	conn, _ := socketPair(t, syscall.SOCK_SEQPACKET)
	_ = conn.Close()
	if err := newChecker(log.New(new(testLog), "", 0)).run(conn); !errors.Is(err, net.ErrClosed) {
		t.Errorf("error = %v, want net.ErrClosed", err)
	}
}
