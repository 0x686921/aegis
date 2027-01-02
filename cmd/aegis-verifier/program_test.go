//go:build linux

package main

import (
	"crypto"
	"encoding/pem"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/TecharoHQ/samesame"
)

// buildProgram builds the program as a package does and returns its path.
func buildProgram(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "aegis-verifier")
	// Without -buildvcs=false the build fails where git cannot read the checkout,
	// as in a container that has only the worktree.
	cmd := exec.Command("go", "build", "-buildvcs=false", "-ldflags", "-X main.version=test", "-o", path, ".")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return path
}

// startBuilt runs the program at path, from buildProgram, until the test ends
// and connects a worker. It also returns the name that /proc has for the
// program's end of the worker's connection.
func startBuilt(t *testing.T, path string) (p *testProgram, w testWorker, socket string) {
	t.Helper()
	p = startProgram(t, path)
	conn, far := socketPair(t, syscall.SOCK_SEQPACKET)
	socket, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", far.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	p.hello(t, `{"version":"test","sites":[{}]}`, far)
	_ = far.Close()
	w = testWorker{conn}
	w.wantReply(t, 1)
	return p, w, socket
}

// signedFor returns a request that key has signed for the agent at origin.
func signedFor(t *testing.T, key crypto.Signer, origin string) *http.Request {
	t.Helper()
	signer, err := samesame.NewSigner(key, samesame.SignerOptions{AgentOrigin: origin})
	if err != nil {
		t.Fatal(err)
	}
	return signed(t, testAgent{Signer: signer})
}

func TestShippedLimits(t *testing.T) {
	path := buildProgram(t)
	for _, environment := range []bool{false, true} {
		t.Run(fmt.Sprintf("environment %t", environment), func(t *testing.T) {
			key, err := samesame.GenerateKey(samesame.AlgEd25519)
			if err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewUnstartedServer(nil)
			address := srv.Listener.Addr().String()
			_, port, err := net.SplitHostPort(address)
			if err != nil {
				t.Fatal(err)
			}
			srv.Config.Handler, err = samesame.NewDirectoryHandler([]crypto.Signer{key}, samesame.DirectoryHandlerOptions{
				Authorities: []string{address, "localhost:" + port, "0.0.0.0:" + port},
			})
			if err != nil {
				t.Fatal(err)
			}
			var connections atomic.Int64
			srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					connections.Add(1)
				}
			}
			srv.StartTLS()
			t.Cleanup(srv.Close)

			if environment {
				cert := filepath.Join(t.TempDir(), "cert.pem")
				b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
				if err := os.WriteFile(cert, b, 0o644); err != nil {
					t.Fatal(err)
				}
				// The programs inherit these.
				t.Setenv("HTTPS_PROXY", "http://"+address)
				t.Setenv("ALL_PROXY", "http://"+address)
				t.Setenv("NO_PROXY", "other.example")
				t.Setenv("SSL_CERT_FILE", cert)
				t.Setenv("GODEBUG", "netdns=cgo,http2client=0")
			}

			overHTTP := signedFor(t, key, "https://127.0.0.1:"+port)
			// The signature no longer matches, but the key directory comes first.
			overHTTP.Header.Set("Signature-Agent", strings.Replace(overHTTP.Header.Get("Signature-Agent"), "https:", "http:", 1))

			_, built, _ := startBuilt(t, path)
			built.sendRequest(t, 1, 0, signedFor(t, key, "https://127.0.0.1:"+port))
			built.want(t, 1, "unverified", "discovery_failed")
			built.sendRequest(t, 2, 0, signedFor(t, key, "https://localhost:"+port))
			built.want(t, 2, "unverified", "discovery_failed")
			built.sendRequest(t, 3, 0, overHTTP)
			built.want(t, 3, "invalid", "malformed")

			// The test binary may connect to private addresses, so here only the
			// rule for HTTPS keeps it from the server.
			hooked := startProgram(t, testBinary).connect(t, `[{}]`)
			hooked.sendRequest(t, 1, 0, overHTTP)
			hooked.want(t, 1, "invalid", "malformed")
			// Go uses no proxy for 127.0.0.1 and localhost, but it would for this
			// address, which leads to the same server. So this request shows that
			// the program ignores the proxy variables. The server is no proxy, so
			// only a direct download verifies.
			hooked.sendRequest(t, 2, 0, signedFor(t, key, "https://0.0.0.0:"+port))
			hooked.want(t, 2, "verified", "")
			// The server takes connections in their order, so it has counted every
			// earlier one by now.
			if n := connections.Load(); n != 1 {
				t.Errorf("%d connections, want only the one for the verified request", n)
			}
		})
	}
}

// TestNoRedirects runs the test binary, which may connect to a local server. It
// has the HTTP client from internal/wba that the built program has too, and
// tweakProgram does not change how that treats redirects.
func TestNoRedirects(t *testing.T) {
	target := newAgent(t, open)
	var redirects atomic.Int64
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirects.Add(1)
		http.Redirect(w, r, target.directory, http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	p := startProgram(t, testBinary)
	w := p.connect(t, `[{}]`)
	// The target has the key, so this would verify after a redirect.
	w.sendRequest(t, 1, 0, signedFor(t, target.key, srv.URL))
	w.want(t, 1, "unverified", "discovery_failed")
	if n := redirects.Load(); n != 1 {
		t.Errorf("%d requests to the server that redirects, want 1", n)
	}
	if n := target.requests.Load(); n != 0 {
		t.Errorf("%d requests to the target, want 0", n)
	}
	p.connectVerified(t, target)
	if n := target.requests.Load(); n != 1 {
		t.Errorf("%d requests to the target after a request of its own agent, want 1", n)
	}
}

// socketsOf returns the names that /proc has for the sockets of a process.
func socketsOf(t *testing.T, pid int) []string {
	t.Helper()
	dir := fmt.Sprintf("/proc/%d/fd", pid)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var sockets []string
	for _, e := range entries {
		name, err := os.Readlink(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(name, "socket:") {
			sockets = append(sockets, name)
		}
	}
	slices.Sort(sockets)
	return slices.Compact(sockets)
}

func TestNoListeningSocket(t *testing.T) {
	path := buildProgram(t)
	// Without this the test could not list the descriptors of the program. The
	// kernel skips only that one call, and the program itself is the built one.
	// The goroutine keeps its thread, which ends with it.
	runtime.LockOSThread()
	if err := filterDumpable(0); err != nil {
		t.Fatal(err)
	}
	p, w, worker := startBuilt(t, path)
	w.sendRequest(t, 1, 0, signed(t, newAgent(t, open)))
	w.want(t, 1, "unverified", "discovery_failed")

	// The answer shows that the checker has the control socket and the worker's
	// connection. Any other socket, of whatever kind, is one it opened itself.
	supervisor, checker := socketsOf(t, p.supervisor.Process.Pid), socketsOf(t, p.checkerPID(t))
	if len(supervisor) != 1 {
		t.Fatalf("sockets of the supervisor = %q, want only the control socket", supervisor)
	}
	want := []string{supervisor[0], worker}
	slices.Sort(want)
	if !slices.Equal(checker, want) {
		t.Errorf("sockets of the checker = %q, want the control socket and the worker's connection %q", checker, want)
	}
}

func TestNoCaddyImport(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", ".")
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, stderr.String())
	}
	deps := strings.Fields(string(out))
	if !slices.Contains(deps, "github.com/0x686921/aegis/internal/wba") {
		t.Fatalf("dependencies = %q, want internal/wba among them", deps)
	}
	for _, dep := range deps {
		if strings.Contains(dep, "github.com/caddyserver") {
			t.Errorf("the program depends on %s", dep)
		}
	}
}

// TestNoFlagsOrEnvironment reads the code of this package.
func TestNoFlagsOrEnvironment(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	files = slices.DeleteFunc(files, func(name string) bool { return strings.HasSuffix(name, "_test.go") })
	if !slices.Contains(files, "main.go") {
		t.Fatalf("files = %q, want main.go among them", files)
	}
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range f.Imports {
			if i.Path.Value == `"flag"` {
				t.Errorf("%s imports flag", name)
			}
		}
		// The bare names also cover package syscall and a renamed import.
		ast.Inspect(f, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && slices.Contains([]string{"Getenv", "LookupEnv", "Environ", "ExpandEnv"}, id.Name) {
				t.Errorf("%s uses %s", name, id.Name)
			}
			return true
		})
	}
}
