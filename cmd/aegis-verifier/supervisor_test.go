//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TecharoHQ/samesame"
)

// testBinary is this process's own program. The link also leads there for a user
// who cannot enter its directory.
const testBinary = "/proc/self/exe"

// logTime is the pattern of what each log line starts with.
const logTime = `\d{4}/\d\d/\d\d \d\d:\d\d:\d\d aegis-verifier: `

// commandAs returns the command that runs the copy of the test binary at path as
// something else than the tests.
func commandAs(ctx context.Context, name, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(os.Environ(), runAs+"="+name)
	return cmd
}

// testProgram is the program as its own process, started as nginx does.
type testProgram struct {
	*testChecker // with nginx's end of the control socket and the log
	supervisor   *exec.Cmd
	ended        chan struct{}
	err          error // of the supervisor, once ended is closed
}

// startProgram runs the program at path until the test ends.
func startProgram(t *testing.T, path string) *testProgram {
	t.Helper()
	l := new(testLog)
	p := startProgramWithStderr(t, path, l)
	p.log = l
	return p
}

// startProgramWithStderr is startProgram with another destination of the log.
func startProgramWithStderr(t *testing.T, path string, stderr io.Writer) *testProgram {
	t.Helper()
	control, far := socketPair(t, syscall.SOCK_SEQPACKET)
	p := &testProgram{
		testChecker: &testChecker{control: control},
		supervisor:  commandAs(context.Background(), "program", path),
		ended:       make(chan struct{}),
	}
	p.supervisor.ExtraFiles = []*os.File{far}
	p.supervisor.Stderr = stderr
	if err := p.supervisor.Start(); err != nil {
		t.Fatal(err)
	}
	_ = far.Close()
	go func() {
		// This also waits for the checker, which holds the other end of the log.
		p.err = p.supervisor.Wait()
		close(p.ended)
	}()
	t.Cleanup(func() {
		_ = control.Close()
		select {
		case <-p.ended:
		case <-time.After(testTimeout):
			t.Errorf("the program runs %s after nginx has ended", testTimeout)
			_ = p.supervisor.Process.Kill()
		}
	})
	return p
}

// connectVerified connects a new worker and checks that a request of agent
// verifies.
func (p *testProgram) connectVerified(t *testing.T, agent testAgent) testWorker {
	t.Helper()
	w := p.connect(t, `[{}]`)
	w.sendRequest(t, 1, 0, signed(t, agent))
	w.want(t, 1, "verified", "")
	return w
}

// checkerPID returns the process ID of the checker, which must run.
func (p *testProgram) checkerPID(t *testing.T) int {
	t.Helper()
	// Each file lists the children that one thread of the supervisor started.
	files, err := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/children", p.supervisor.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	var children []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		children = append(children, strings.Fields(string(b))...)
	}
	if len(children) != 1 {
		t.Fatalf("children of the supervisor = %q, want one", children)
	}
	pid, err := strconv.Atoi(children[0])
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

// signalChecker sends sig to the checker.
func (p *testProgram) signalChecker(t *testing.T, sig syscall.Signal) {
	t.Helper()
	if err := syscall.Kill(p.checkerPID(t), sig); err != nil {
		t.Fatal(err)
	}
}

func TestCrashedCheckerIsReplaced(t *testing.T) {
	agent := newAgent(t, open)
	for _, tc := range []struct {
		name    string
		crash   func(*testing.T, *testProgram, testWorker)
		wantLog string
	}{
		{"killed", func(t *testing.T, p *testProgram, _ testWorker) {
			p.signalChecker(t, syscall.SIGKILL)
		}, `\(signal: killed\) and starts again in %s: ""`},
		{"panic", func(t *testing.T, _ *testProgram, w testWorker) {
			r := signed(t, agent)
			r.Header.Set("X-Crash", "1")
			w.sendRequest(t, 2, 0, r)
		}, `\(exit status 2\) and starts again in %s: "goroutine \d+ \[running\]:\\n.*tweakProgram.*"`},
		// The checker takes this for the end of nginx.
		{"empty message", func(t *testing.T, p *testProgram, _ testWorker) {
			if _, err := p.control.Write(nil); err != nil {
				t.Fatal(err)
			}
		}, `\(an empty message on the control socket\) and starts again in %s: ""`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := startProgram(t, testBinary)
			w := p.connectVerified(t, agent)
			var lines []string
			for _, wait := range []time.Duration{100 * time.Millisecond, 200 * time.Millisecond} {
				crashed := time.Now()
				tc.crash(t, p, w)
				w.wantEnd(t)
				w = p.connectVerified(t, agent)
				if got := time.Since(crashed); got < wait {
					t.Errorf("the next checker answered after %s, want a wait of %s", got, wait)
				}
				lines = append(lines, logTime+`the checker stopped `+fmt.Sprintf(tc.wantLog, wait))
			}
			p.log.want(t, strings.Join(lines, `\n`))
			for _, text := range []string{"Injected", "secret-header-value", "server's text"} {
				if got := p.log.String(); strings.Contains(got, text) {
					t.Errorf("log = %q, has %q", got, text)
				}
			}
		})
	}
}

func TestReplacedCheckerRefusesEarlierNonces(t *testing.T) {
	t.Setenv(newStores, "1")
	agent := newAgent(t, open)
	signer, err := samesame.NewSigner(agent.key, samesame.SignerOptions{
		AgentOrigin:  strings.TrimSuffix(agent.directory, samesame.WellKnownPath),
		DisableNonce: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	withoutNonce := signed(t, testAgent{Signer: signer})

	p := startProgram(t, testBinary)
	w := p.connect(t, `[{}]`)
	withNonce := w.signVerified(t, agent)
	w.sendRequest(t, 1, 0, withoutNonce)
	w.want(t, 1, "verified", "")
	p.signalChecker(t, syscall.SIGKILL)
	w.wantEnd(t)

	w = p.connect(t, `[{}]`)
	w.sendRequest(t, 1, 0, withNonce)
	id, fields, ok := w.next(t)
	if want := []string{"unverified", "nonce_store", "", "", "", "0", "403"}; !ok || id != 1 || !slices.Equal(fields, want) {
		t.Errorf("answer for %d = %q, want %q for 1", id, fields, want)
	}
	w.sendRequest(t, 2, 0, withoutNonce)
	w.want(t, 2, "verified", "")
	w.signVerified(t, agent)
}

func TestFailedCheckerIsLogged(t *testing.T) {
	control, far := socketPair(t, syscall.SOCK_SEQPACKET)
	// An end that closes with an unread message resets the connection.
	if _, err := far.Write([]byte("unread")); err != nil {
		t.Fatal(err)
	}
	_ = control.Close()
	ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
	defer cancel()
	cmd := commandAs(ctx, "program", testBinary)
	cmd.ExtraFiles = []*os.File{far}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Errorf("the supervisor ended with %v, want 0", err)
	}
	want := `\A` + logTime + `read unixpacket.*: connection reset by peer\n` +
		logTime + `the checker stopped \(exit status 1\) and starts again in 100ms: ""\n\z`
	if !regexp.MustCompile(want).Match(out) {
		t.Errorf("log = %q, want a match of %q", out, want)
	}
}

func TestEndsWithNginx(t *testing.T) {
	agent := newAgent(t, open)
	for _, connected := range []bool{false, true} {
		t.Run(fmt.Sprintf("worker connected %t", connected), func(t *testing.T) {
			p := startProgram(t, testBinary)
			w := p.connectVerified(t, agent)
			if !connected {
				_ = w.Close()
			}
			_ = p.control.Close()
			select {
			case <-p.ended:
			case <-time.After(5 * time.Second):
				t.Fatal("the program runs 5s after nginx has ended")
			}
			// The supervisor ends with 0 only when the checker did.
			if p.err != nil {
				t.Errorf("the supervisor ended with %v, want 0", p.err)
			}
			p.log.wantEmpty(t)
		})
	}
}

func TestCheckerDiesWithSupervisor(t *testing.T) {
	// The test then becomes the checker's parent and gets its wait status.
	const setChildSubreaper = 36 // PR_SET_CHILD_SUBREAPER, which syscall lacks on amd64
	if _, _, errno := syscall.Syscall(syscall.SYS_PRCTL, setChildSubreaper, 1, 0); errno != 0 {
		t.Fatal(errno)
	}
	defer syscall.Syscall(syscall.SYS_PRCTL, setChildSubreaper, 0, 0)

	p := startProgram(t, testBinary)
	w := p.connectVerified(t, newAgent(t, open))
	pid := p.checkerPID(t)
	if err := p.supervisor.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the checker runs 5s after its supervisor has died")
	}
	w.wantEnd(t)
	var status syscall.WaitStatus
	if _, err := syscall.Wait4(pid, &status, 0, nil); err != nil {
		t.Fatal(err)
	}
	if status.Signal() != syscall.SIGKILL {
		t.Errorf("wait status of the checker = %#x, want SIGKILL", status)
	}
}

// copyProgram returns the path of a new copy of the test binary.
func copyProgram(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(testBinary)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "aegis-verifier")
	if err := os.WriteFile(path, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEndsWithNginxWithoutAChecker(t *testing.T) {
	agent := newAgent(t, open)
	for _, tc := range []struct {
		name    string
		wantLog string // which nginx ends after
		mode    os.FileMode
	}{
		{"checker cannot start", "permission denied) and starts again in 200ms", 0o644},
		// Here the next checker could start, but only after more than 5 seconds.
		{"long wait", "permission denied) and starts again in 6.4s", 0o755},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := copyProgram(t)
			p := startProgram(t, path)
			p.connectVerified(t, agent)
			if err := os.Chmod(path, 0o644); err != nil {
				t.Fatal(err)
			}
			p.signalChecker(t, syscall.SIGKILL)
			waitFor(t, "log line with "+tc.wantLog, func() bool { return strings.Contains(p.log.String(), tc.wantLog) })
			if err := os.Chmod(path, tc.mode); err != nil {
				t.Fatal(err)
			}
			// What waits on the socket does not hide its end.
			p.sayHello(t, `[{}]`)
			_ = p.control.Close()
			select {
			case <-p.ended:
			case <-time.After(5 * time.Second):
				t.Fatal("the program runs 5s after nginx has ended")
			}
			if p.err != nil {
				t.Errorf("the supervisor ended with %v, want 0", p.err)
			}
		})
	}
}

func TestSignalDoesNotEndTheWait(t *testing.T) {
	// It watches nothing, so only the time can end the wait.
	epoll, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(epoll)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	thread := syscall.Gettid()
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
				// The Go runtime sends itself this signal too, and it has no effect.
				_ = syscall.Tgkill(os.Getpid(), thread, syscall.SIGURG)
			}
		}
	}()
	const wait = 200 * time.Millisecond
	started := time.Now()
	event := eventWithin(epoll, wait)
	got := time.Since(started)
	close(stop)
	<-stopped
	// The kernel counts in whole milliseconds.
	if event || got < wait-time.Millisecond {
		t.Errorf("event = %t after %s, want none within %s", event, got, wait)
	}

	// A signal can also come when the time is already over.
	late := make(chan bool, 1)
	go func() { late <- eventWithin(epoll, -time.Second) }()
	if receive(t, "end of a wait whose time is over", late) {
		t.Error("event = true after the time was over, want none")
	}
}

func TestLogWithoutAReader(t *testing.T) {
	r, stderr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	p := startProgramWithStderr(t, testBinary, stderr)
	_, _ = r.Close(), stderr.Close()
	agent := newAgent(t, open)
	w := p.connectVerified(t, agent)
	checker := p.checkerPID(t)

	// The checker logs this.
	p.hello(t, "refused")
	p.connectVerified(t, agent)
	if got := p.checkerPID(t); got != checker {
		t.Errorf("checker %d has replaced %d, which could not log", got, checker)
	}

	// The supervisor logs this.
	p.signalChecker(t, syscall.SIGKILL)
	w.wantEnd(t)
	p.connectVerified(t, agent)
}

func TestReplacedFile(t *testing.T) {
	path := copyProgram(t)
	update := filepath.Join(filepath.Dir(path), "update")
	if err := os.WriteFile(update, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	agent := newAgent(t, open)
	p := startProgram(t, path)
	w := p.connectVerified(t, agent)
	if err := os.Rename(update, path); err != nil {
		t.Fatal(err)
	}
	p.signalChecker(t, syscall.SIGKILL)
	w.wantEnd(t)
	p.connectVerified(t, agent)
}

func TestStartedByHand(t *testing.T) {
	file, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	_, stream := socketPair(t, syscall.SOCK_STREAM)
	for _, tc := range []struct {
		name  string
		files []*os.File
	}{
		{"no descriptor 3", nil},
		{"file", []*os.File{file}},
		{"stream socket", []*os.File{stream}},
	} {
		for _, args := range [][]string{nil, {"check"}} {
			t.Run(fmt.Sprintf("%s, arguments %q", tc.name, args), func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
				defer cancel()
				cmd := commandAs(ctx, "program", testBinary, args...)
				cmd.ExtraFiles = tc.files
				out, err := cmd.CombinedOutput()
				if code := cmd.ProcessState.ExitCode(); code != 1 {
					t.Errorf("the program ended with %v, want exit status 1", err)
				}
				// A second process would add a line, its own or the supervisor's.
				want := `\A` + logTime + `nginx starts this program, it does not run on its own\n\z`
				if !regexp.MustCompile(want).Match(out) {
					t.Errorf("output = %q, want a match of %q", out, want)
				}
			})
		}
	}
}

func TestNextWait(t *testing.T) {
	var wait time.Duration
	for i, want := range []time.Duration{100, 200, 400, 800, 1600, 3200, 6400, 12800, 25600, 30000, 30000} {
		wait = nextWait(wait, time.Second)
		if want *= time.Millisecond; wait != want {
			t.Errorf("wait %d = %s, want %s", i, wait, want)
		}
	}
	if got := nextWait(time.Second, time.Minute); got != 2*time.Second {
		t.Errorf("wait after a run of a minute = %s, want 2s", got)
	}
	if got := nextWait(30*time.Second, time.Minute+1); got != 100*time.Millisecond {
		t.Errorf("wait after a run of more than a minute = %s, want 100ms", got)
	}
}

// twoCrashes is what Go 1.27.5 wrote for two goroutines that panicked at the
// same time, with an error whose text has two lines.
const twoCrashes = `panic: first
	secret of the first

goroutine 19 [running]:
main.download(...)
	/src/main.go:24
created by main.main in goroutine 1
	/src/main.go:30 +0x1dc
panic: second
	secret of the second

goroutine 20 [running]:
main.download(...)
	/src/main.go:24
created by main.main in goroutine 1
	/src/main.go:31 +0x214
`

func TestCrashTrace(t *testing.T) {
	for name := range crashes {
		t.Run(name, func(t *testing.T) {
			out, _ := commandAs(t.Context(), name, testBinary).CombinedOutput()
			got := crashTrace(out)
			if !regexp.MustCompile(`\Agoroutine \d+ .*\[running.*\]:\n`).MatchString(got) || !strings.Contains(got, "main_test.go") {
				t.Errorf("trace = %q, want one with main_test.go", got)
			}
			if !strings.HasSuffix(string(out), got) {
				t.Errorf("trace = %q, is not the end of %q", got, out)
			}
			if strings.Contains(got, "secret") || strings.Contains(got, "Injected") {
				t.Errorf("trace = %q, has text of the panic", got)
			}
			if name != "crash with a fatal error" && !strings.Contains(string(out), "secret") {
				t.Errorf("output = %q, want the text of the panic in it", out)
			}
		})
	}

	const first, second = `goroutine 19 [running]:
main.download(...)
	/src/main.go:24
created by main.main in goroutine 1
	/src/main.go:30 +0x1dc
`, `goroutine 20 [running]:
main.download(...)
	/src/main.go:24
created by main.main in goroutine 1
	/src/main.go:31 +0x214
`
	for _, tc := range []struct{ name, stderr, want string }{
		{"two at the same time", twoCrashes, first + second},
		{"fatal error after a trace", first + "fatal error: panic while printing panic value: secret\n\tsecret\n\n" + second, first + second},
		{"no trace", "panic: secret\n\tgoroutine 1 [running]:\n", ""},
		{"nothing", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := crashTrace([]byte(tc.stderr)); got != tc.want {
				t.Errorf("trace = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCrashOutput(t *testing.T) {
	var o crashOutput
	want := ""
	for i := range 5 {
		b := strings.Repeat(strconv.Itoa(i), 20<<10)
		want += b
		// A short count would end the copying, and the checker would wait forever
		// once its pipe is full.
		if n, err := o.Write([]byte(b)); n != len(b) || err != nil {
			t.Errorf("Write = %d, %v, want %d", n, err, len(b))
		}
	}
	if want = want[:64<<10]; string(o) != want {
		t.Errorf("kept %d bytes, want the first %d", len(o), len(want))
	}
}

func TestProcessNames(t *testing.T) {
	p := startProgram(t, testBinary)
	p.connectVerified(t, newAgent(t, open))
	checker := p.checkerPID(t)
	for name, want := range map[string]string{
		// What ps shows with -e and with -ef.
		fmt.Sprintf("/proc/%d/comm", p.supervisor.Process.Pid): "aegis-verifier\n",
		fmt.Sprintf("/proc/%d/comm", checker):                  "aegis-verifier\n",
		fmt.Sprintf("/proc/%d/cmdline", checker):               "aegis-verifier\x00check\x00",
	} {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if string(b) != want {
			t.Errorf("%s = %q, want %q", name, b, want)
		}
	}
}

// asOrdinaryUser runs the test again as an ordinary user when root runs it, and
// reports whether it did. Root can look into every process of its own.
func asOrdinaryUser(t *testing.T) bool {
	t.Helper()
	if os.Getuid() != 0 {
		return false
	}
	cmd := exec.Command(testBinary, "-test.v", "-test.run=^"+t.Name()+"$")
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65534, Gid: 65534}}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Errorf("as an ordinary user: %v", err)
	}
	t.Logf("as an ordinary user:\n%s", out)
	return true
}

// ordinaryProcess starts a process of the same user that the test ends.
func ordinaryProcess(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("cat")
	// cat reads this until the test ends.
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = in.Close()
		_ = cmd.Wait()
	})
	return cmd
}

func TestOtherProcessCannotReachTheSockets(t *testing.T) {
	if asOrdinaryUser(t) {
		return
	}
	// The test is an ancestor of all three, so Yama, which lets ancestors through,
	// does not decide the result.
	ordinary := ordinaryProcess(t).Process.Pid
	p := startProgram(t, testBinary)
	p.connectVerified(t, newAgent(t, open))
	program := map[string]int{"supervisor": p.supervisor.Process.Pid, "checker": p.checkerPID(t)}

	t.Run("list of descriptors", func(t *testing.T) {
		list := func(pid int) error {
			_, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
			return err
		}
		if err := list(ordinary); err != nil {
			t.Fatalf("an ordinary process: %v, so this proves nothing", err)
		}
		for name, pid := range program {
			if err := list(pid); !errors.Is(err, os.ErrPermission) {
				t.Errorf("%s: %v, want permission denied", name, err)
			}
		}
	})

	t.Run("pidfd_getfd", func(t *testing.T) {
		// The numbers are the same on every architecture, and syscall lacks them.
		const pidfdOpen, pidfdGetfd = 434, 438
		take := func(pid int) error {
			pidfd, _, errno := syscall.Syscall(pidfdOpen, uintptr(pid), 0, 0)
			if errno != 0 {
				t.Fatal(errno)
			}
			defer syscall.Close(int(pidfd))
			fd, _, errno := syscall.Syscall(pidfdGetfd, pidfd, 0, 0)
			if errno != 0 {
				return errno
			}
			return syscall.Close(int(fd))
		}
		if err := take(ordinary); err != nil {
			status, _ := os.ReadFile("/proc/self/status")
			if strings.Contains(string(status), "\nSeccomp:\t2\n") {
				t.Skipf("an ordinary process: %v. A seccomp filter, as Docker has by default, forbids the call", err)
			}
			t.Fatalf("an ordinary process: %v, so this proves nothing", err)
		}
		for name, pid := range program {
			if err := take(pid); err != syscall.EPERM {
				t.Errorf("%s: %v, want EPERM", name, err)
			}
		}
	})
}

func TestNoCoreDump(t *testing.T) {
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_CORE, &limit); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: limit.Max, Max: limit.Max}); err != nil {
		t.Fatal(err)
	}
	defer syscall.Setrlimit(syscall.RLIMIT_CORE, &limit)
	// The kernel writes a core dump to the current directory.
	t.Chdir(t.TempDir())
	// With this the Go runtime ends with SIGABRT and not with an exit code.
	t.Setenv("GOTRACEBACK", "crash")

	ordinary := ordinaryProcess(t)
	if err := ordinary.Process.Signal(syscall.SIGABRT); err != nil {
		t.Fatal(err)
	}
	_ = ordinary.Wait()
	if status := ordinary.ProcessState.Sys().(syscall.WaitStatus); !status.CoreDump() {
		t.Skipf("an ordinary process: %s without a core dump, so this system writes none", ordinary.ProcessState)
	}

	p := startProgram(t, testBinary)
	w := p.connectVerified(t, newAgent(t, open))
	p.signalChecker(t, syscall.SIGABRT)
	w.wantEnd(t)
	p.log.want(t, logTime+`the checker stopped \(signal: aborted\) and starts again in 100ms: "goroutine .*"`)
}

func TestEndsWhenDumpable(t *testing.T) {
	_, far := socketPair(t, syscall.SOCK_SEQPACKET)
	for _, args := range [][]string{nil, {"check"}} {
		t.Run(fmt.Sprintf("arguments %q", args), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), testTimeout)
			defer cancel()
			cmd := commandAs(ctx, "program without prctl", testBinary, args...)
			cmd.ExtraFiles = []*os.File{far}
			out, err := cmd.CombinedOutput()
			if code := cmd.ProcessState.ExitCode(); code != 1 {
				t.Errorf("the program ended with %v, want exit status 1", err)
			}
			want := `\A` + logTime + `cannot switch off core dumps: operation not permitted\n\z`
			if !regexp.MustCompile(want).Match(out) {
				t.Errorf("output = %q, want a match of %q", out, want)
			}
		})
	}
}
