//go:build linux && nginx

// Package test runs nginx with the module. It works only in the image of
// nginx/Dockerfile, after nginx/test.sh has built what it needs.
package test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	// built is the folder in which test.sh puts the module variants and the
	// certificate.
	built = "/build"
	// patience is how long the bench waits for nginx before the test fails.
	patience = 30 * time.Second
)

// sanitized says whether nginx/test.sh has built nginx with the sanitizers.
var sanitized = os.Getenv("SANITIZE") == "1"

var ports atomic.Int32

// freePort returns a port that nothing else in the container uses. It is below
// those that the kernel gives to outgoing connections and to a listener on port
// 0, so parallel tests cannot take it.
func freePort() int {
	return 10000 + int(ports.Add(1))
}

// server is an nginx with a folder of its own.
type server struct {
	t    *testing.T
	dir  string // the prefix, to which the paths in the config are relative
	http int    // the port of %%HTTP%%
	tls  int    // the port of %%HTTPS%%

	workers int // how many the config asks for
	rotated int
	allowed []string
	cmd     *exec.Cmd
	exited  chan struct{}
	dialed  atomic.Int32 // how many connections its transports have made
}

// newServer writes the config of a server to a new folder.
//
// In conf, which is the config without load_module, daemon, pid and events,
// %%HTTP%% stands for a listener without TLS, and %%HTTPS%% for one that speaks
// HTTP/1.1, HTTP/2 and HTTP/3, with its certificate. Several server blocks can
// have the same one. A line of conf has the same number in the messages of nginx.
func newServer(t *testing.T, module, conf string) *server {
	t.Helper()
	// The user of the workers cannot enter a folder from t.TempDir.
	dir, err := os.MkdirTemp("", "nginx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	s := &server{t: t, dir: dir, http: freePort(), tls: freePort(), workers: 1}
	if m := regexp.MustCompile(`worker_processes\s+(\d+)`).FindStringSubmatch(conf); m != nil {
		s.workers, _ = strconv.Atoi(m[1])
	}
	if regexp.MustCompile(`master_process\s+off`).MatchString(conf) {
		s.workers = 0
	}
	conf = strings.NewReplacer(
		"%%HTTP%%", fmt.Sprintf("listen 127.0.0.1:%d;", s.http),
		"%%HTTPS%%", fmt.Sprintf("listen 127.0.0.1:%[1]d ssl; listen 127.0.0.1:%[1]d quic; http2 on;"+
			" ssl_certificate %[2]s/cert.pem; ssl_certificate_key %[2]s/key.pem;", s.tls, built),
	).Replace(conf)
	conf = fmt.Sprintf("load_module %s/%s.so; daemon off; pid nginx.pid; error_log error.log info; events {} ", built, module) + conf
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(conf), 0o644); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *server) command(args ...string) *exec.Cmd {
	cmd := exec.Command("nginx", append([]string{"-p", s.dir, "-c", "nginx.conf", "-e", "error.log"}, args...)...)
	// For a live upgrade nginx runs its first argument again without a search.
	cmd.Args[0] = cmd.Path
	// The program inherits the folder, which shows whose program it is.
	cmd.Dir = s.dir
	return cmd
}

// configTest runs nginx -t. The module variants and conf are those of start. The
// test fails when configFaults finds something, whatever the verdict was.
func configTest(t *testing.T, module, conf string) (output string, ok bool) {
	t.Helper()
	cmd := newServer(t, module, conf).command("-t")
	out, err := cmd.CombinedOutput()
	if faults := configFaults(string(out), cmd.ProcessState.ExitCode()); faults != nil {
		t.Fatalf("nginx -t shows %q (%v). Its output:\n%s", faults, err, out)
	}
	return string(out), err == nil
}

// configFaults returns the signs of a fault in the output and the exit code of
// nginx -t. The code is negative after a signal. A refused config gives 1 and
// lines with [emerg], so those are no fault then.
func configFaults(output string, code int) []string {
	var allowed []string
	if code == 1 {
		allowed = []string{"[emerg]"}
	}
	faults := unexpected(output, allowed)
	if code != 0 && code != 1 {
		faults = append(faults, fmt.Sprintf("exit code %d", code))
	}
	return faults
}

// start runs nginx until the test ends. The module is one of the variants that
// test.sh builds, and newServer describes conf. The test fails when nginx logs
// something that unexpected finds.
func start(t *testing.T, module, conf string) *server {
	t.Helper()
	s := newServer(t, module, conf)
	s.run(s.command())
	return s
}

// run is start for a server that newServer has made. cmd is what command
// returned, with the changes that a test needs.
func (s *server) run(cmd *exec.Cmd) {
	s.t.Helper()
	output, err := os.Create(filepath.Join(s.dir, "output"))
	if err != nil {
		s.t.Fatal(err)
	}
	defer output.Close()
	s.cmd = cmd
	// The image links the default access log to the standard output.
	s.cmd.Stdout, s.cmd.Stderr = output, output
	if err := s.cmd.Start(); err != nil {
		s.t.Fatal(err)
	}
	s.exited = make(chan struct{})
	go func() {
		_ = s.cmd.Wait()
		close(s.exited)
	}()
	s.t.Cleanup(s.finish)
	s.wait("a start", func() bool {
		pid, _ := os.ReadFile(filepath.Join(s.dir, "nginx.pid"))
		return len(pid) > 0 && len(s.running()) == s.workers
	})
}

// finish stops nginx and reads what it logged.
func (s *server) finish() {
	s.end(syscall.SIGTERM)
	log := s.all()
	if state := s.cmd.ProcessState; !state.Success() {
		log += "[alert] nginx ended with " + state.String() + "\n"
	}
	for _, line := range unexpected(log, s.allowed) {
		s.t.Errorf("nginx logged %s", line)
	}
	if s.t.Failed() {
		s.t.Logf("the last 64 KiB that nginx logged:\n%s", log[max(0, len(log)-64<<10):])
	}
}

// allow lets nginx log lines with text in them that otherwise fail the test.
func (s *server) allow(text string) {
	s.allowed = append(s.allowed, text)
}

// unexpected returns the lines of log that show a fault and have none of the
// allowed texts.
func unexpected(log string, allowed []string) []string {
	var found []string
	for line := range strings.Lines(log) {
		in := func(text string) bool { return strings.Contains(line, text) }
		if slices.ContainsFunc([]string{"[alert]", "[emerg]", "exited on signal", "Sanitizer", "runtime error: "}, in) &&
			!slices.ContainsFunc(allowed, in) {
			found = append(found, strings.TrimSpace(line))
		}
	}
	return found
}

// wait returns when done does. The test fails when nginx ends before that.
func (s *server) wait(what string, done func() bool) {
	s.t.Helper()
	for deadline := time.Now().Add(patience); !done(); time.Sleep(5 * time.Millisecond) {
		select {
		case <-s.exited:
			s.t.Fatalf("nginx ended during %s", what)
		default:
		}
		if time.Now().After(deadline) {
			s.t.Fatalf("%s took more than %s", what, patience)
		}
	}
}

// running returns the process ids of the workers that take connections.
func (s *server) running() []string {
	children, _ := os.ReadFile(fmt.Sprintf("/proc/%[1]d/task/%[1]d/children", s.cmd.Process.Pid))
	return slices.DeleteFunc(strings.Fields(string(children)), func(pid string) bool {
		title, _ := os.ReadFile("/proc/" + pid + "/cmdline")
		return strings.TrimRight(string(title), "\x00") != "nginx: worker process"
	})
}

func (s *server) signal(sig syscall.Signal) {
	s.t.Helper()
	if err := s.cmd.Process.Signal(sig); err != nil {
		s.t.Fatal(err)
	}
}

// reload returns when only new workers take connections. Old ones can still have
// requests. It needs a master process, because nothing outside a single process
// shows when that has the new config.
func (s *server) reload() {
	s.t.Helper()
	if s.workers == 0 {
		s.t.Fatal("reload cannot tell when nginx is done with master_process off")
	}
	old := s.running()
	s.signal(syscall.SIGHUP)
	s.wait("a reload", func() bool {
		now := s.running()
		return len(now) == s.workers && !slices.ContainsFunc(now, func(pid string) bool { return slices.Contains(old, pid) })
	})
}

// reopen rotates the error log as logrotate does. It returns when nginx writes
// to the new file, the one that log reads.
func (s *server) reopen() {
	s.t.Helper()
	s.rotated++
	current := filepath.Join(s.dir, "error.log")
	old := fmt.Sprintf("%s.%d", current, s.rotated)
	if err := os.Rename(current, old); err != nil {
		s.t.Fatal(err)
	}
	s.signal(syscall.SIGUSR1)
	// A process or a descriptor can be gone by the time the test looks at it.
	check := func(err error) {
		s.t.Helper()
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			s.t.Fatal(err)
		}
	}
	s.wait("a log rotation", func() bool {
		for _, pid := range append(s.running(), strconv.Itoa(s.cmd.Process.Pid)) {
			fds := "/proc/" + pid + "/fd"
			entries, err := os.ReadDir(fds)
			check(err)
			for _, fd := range entries {
				// Without SYS_PTRACE only this fails for a worker, not the listing.
				file, err := os.Readlink(filepath.Join(fds, fd.Name()))
				check(err)
				if file == old {
					return false
				}
			}
		}
		return true
	})
}

// quit stops nginx after its open requests and returns when it has ended.
func (s *server) quit() {
	s.t.Helper()
	s.end(syscall.SIGQUIT)
}

// end sends sig to nginx, unless it has ended, and waits for its end.
func (s *server) end(sig syscall.Signal) {
	s.t.Helper()
	_ = s.cmd.Process.Signal(sig)
	select {
	case <-s.exited:
	case <-time.After(patience):
		s.t.Errorf("nginx did not end within %s of signal %q", patience, sig)
		_ = s.cmd.Process.Kill()
		<-s.exited
	}
}

// log returns the error log since the start or the last reopen.
func (s *server) log() string {
	s.t.Helper()
	b, err := os.ReadFile(filepath.Join(s.dir, "error.log"))
	if err != nil {
		s.t.Fatal(err)
	}
	return string(b)
}

// all returns everything that nginx wrote, also before a reopen.
func (s *server) all() string {
	files, _ := filepath.Glob(filepath.Join(s.dir, "error.log*"))
	var text strings.Builder
	for _, name := range append(files, filepath.Join(s.dir, "output")) {
		b, _ := os.ReadFile(name)
		text.Write(b)
	}
	return text.String()
}

func address(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

// transport returns a client that connects to a port of the server whatever host
// a request is for. It speaks HTTP/1.1, HTTP/2 or HTTP/3, which proto names as
// h1, h2 or h3. It keeps its connections until end is called.
func (s *server) transport(proto string, port int) (transport http.RoundTripper, end func()) {
	s.t.Helper()
	to := address(port)
	config := &tls.Config{InsecureSkipVerify: true}
	switch proto {
	case "h1", "h2":
		var protocols http.Protocols
		protocols.SetHTTP1(proto == "h1")
		protocols.SetHTTP2(proto == "h2")
		tcp := &http.Transport{
			TLSClientConfig:    config,
			Protocols:          &protocols,
			DisableCompression: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				s.dialed.Add(1)
				return new(net.Dialer).DialContext(ctx, network, to)
			},
		}
		return tcp, tcp.CloseIdleConnections
	case "h3":
		udp := &http3.Transport{
			TLSClientConfig:    config,
			DisableCompression: true,
			Dial: func(ctx context.Context, _ string, config *tls.Config, options *quic.Config) (*quic.Conn, error) {
				s.dialed.Add(1)
				return quic.DialAddr(ctx, to, config, options)
			},
		}
		return udp, func() { _ = udp.Close() }
	}
	s.t.Fatalf("no protocol has the name %q", proto)
	return nil, nil
}

// do sends r on a new connection, which proto names as for transport, and returns
// the response with its body. A URL with http goes to %%HTTP%% and one with https
// to %%HTTPS%%. It does not follow redirects. It ends the test when it gets no
// response, so only the test's own goroutine may call it.
func (s *server) do(r *http.Request, proto string) (*http.Response, string) {
	s.t.Helper()
	port := s.tls
	if r.URL.Scheme == "http" {
		port = s.http
	}
	transport, end := s.transport(proto, port)
	defer end()
	ctx, cancel := context.WithTimeout(r.Context(), patience)
	defer cancel()
	resp, err := transport.RoundTrip(r.WithContext(ctx))
	if err != nil {
		s.t.Fatalf("%s: %v", proto, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		s.t.Fatalf("%s: %v", proto, err)
	}
	return resp, string(body)
}

// raw sends request as it is to %%HTTPS%% and returns all that comes back until
// nginx closes the connection. So the last HTTP/1.1 request in it has to ask for
// that with a Connection header.
func (s *server) raw(request string) string {
	s.t.Helper()
	conn, err := tls.Dial("tcp", address(s.tls), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		s.t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(patience))
	// nginx can answer and close before it has read all of the request, and it can
	// reset a connection after its answer. So only a connection that stays open is
	// an error, or a failed write without an answer.
	_, writeErr := io.WriteString(conn, request)
	response, err := io.ReadAll(conn)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		s.t.Fatalf("nginx did not close the connection within %s. It sent %q", patience, response)
	}
	if writeErr != nil && len(response) == 0 {
		s.t.Fatal(writeErr)
	}
	return string(response)
}
