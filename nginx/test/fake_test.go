//go:build linux && nginx

package test

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// runAs names the environment variable that makes the test binary run something
// else than the tests.
const runAs = "AEGIS_NGINX_TEST_RUN_AS"

// withoutCloseRange is the value of runAs for nginx on a kernel without the
// system call close_range.
const withoutCloseRange = "nginx without close_range"

// asReaper is the value of runAs for a command that must leave no process behind.
const asReaper = "a command without children"

// ignoredSignals names the environment variable in which /build/fake passes on
// the line of its status about ignored signals.
const ignoredSignals = "AEGIS_NGINX_TEST_SIGNALS"

func TestMain(m *testing.M) {
	switch name := os.Getenv(runAs); name {
	case "":
		os.Exit(m.Run())
	case "program":
		playProgram()
	case withoutCloseRange:
		panic(runWithoutCloseRange())
	case asReaper:
		os.Exit(runAsReaper())
	default:
		panic("nothing to run as " + name)
	}
	os.Exit(0)
}

// fakeSocket is where a fake program waits for its test, in the folder of the
// server.
const fakeSocket = "fake.sock"

// playProgram gives the descriptors that nginx passes to the program to the test
// and waits until the test is done with them.
func playProgram() {
	for deadline := time.Now().Add(patience); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		conn, err := net.Dial("unix", fakeSocket)
		if err != nil {
			continue
		}
		if _, _, err := conn.(*net.UnixConn).WriteMsgUnix([]byte(os.Getenv(ignoredSignals)), syscall.UnixRights(2, 3), nil); err != nil {
			panic(err)
		}
		_, _ = io.Copy(io.Discard, conn)
		return
	}
}

// fakeProgram is the program of a server with the module variant fake. The test
// plays it.
type fakeProgram struct {
	log     *os.File // its standard error
	control *net.UnixConn
	ignored string // the ignored signals at its start, as in /proc/pid/status
	process *net.UnixConn
}

// end ends the program. nginx's sockets to it then have no other end.
func (f *fakeProgram) end() {
	_ = f.control.Close()
	_ = f.log.Close()
	_ = f.process.Close()
}

// fake returns the program that s has started.
func fake(t *testing.T, s *server) *fakeProgram {
	t.Helper()
	path := filepath.Join(s.dir, fakeSocket)
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	// The program runs as the user of the workers.
	if err := os.Chmod(path, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := l.SetDeadline(time.Now().Add(patience)); err != nil {
		t.Fatal(err)
	}
	conn, err := l.AcceptUnix()
	if err != nil {
		t.Fatalf("no program came: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	oob := make([]byte, syscall.CmsgSpace(2*4))
	b := make([]byte, 100)
	size, n, _, _, err := conn.ReadMsgUnix(b, oob)
	if err != nil {
		t.Fatal(err)
	}
	messages, err := syscall.ParseSocketControlMessage(oob[:n])
	if err != nil || len(messages) != 1 {
		t.Fatalf("%d control messages came from the program (%v), want 1", len(messages), err)
	}
	fds, err := syscall.ParseUnixRights(&messages[0])
	if err != nil || len(fds) != 2 {
		t.Fatalf("%d descriptors came from the program (%v), want 2", len(fds), err)
	}
	f := &fakeProgram{
		log:     os.NewFile(uintptr(fds[0]), "log"),
		control: packetConn(t, fds[1]),
		ignored: string(b[:size]),
		process: conn,
	}
	t.Cleanup(func() { _ = f.log.Close() })
	raw, err := f.control.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	// The kernel then notes when nginx sends each hello.
	if err := raw.Control(func(fd uintptr) {
		err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_TIMESTAMPNS, 1)
	}); err != nil {
		t.Fatal(err)
	}
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// packetConn returns the connection of fd until the test ends. It closes fd.
func packetConn(t *testing.T, fd int) *net.UnixConn {
	t.Helper()
	file := os.NewFile(uintptr(fd), "socket")
	defer file.Close()
	conn, err := net.FileConn(file)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn.(*net.UnixConn)
}

// The wire format is in cmd/aegis-verifier/message.go.
const (
	replyReady   = "\x01"
	replyRefused = "\x02"

	kindCheck  = 1
	kindCancel = 2
	checkSize  = 18
	cancelSize = 9
)

// worker is the connection of one of nginx's workers to a fake program.
type worker struct {
	t     *testing.T
	conn  *net.UnixConn
	hello string
	said  time.Time // when nginx sent the hello
	b     []byte    // for the next message
}

// worker returns the next worker that says hello.
func (f *fakeProgram) worker(t *testing.T) *worker {
	t.Helper()
	w := f.workerWithin(t, patience)
	if w == nil {
		t.Fatalf("no worker said hello within %s", patience)
	}
	return w
}

// workerWithin is worker for a hello that may not come. It then returns nil.
func (f *fakeProgram) workerWithin(t *testing.T, limit time.Duration) *worker {
	t.Helper()
	if err := f.control.SetReadDeadline(time.Now().Add(limit)); err != nil {
		t.Fatal(err)
	}
	b, oob := make([]byte, maxHello+1), make([]byte, 100)
	n, oobn, flags, _, err := f.control.ReadMsgUnix(b, oob)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return nil
	}
	if err != nil || flags&(syscall.MSG_TRUNC|syscall.MSG_CTRUNC) != 0 {
		t.Fatalf("reading a hello gave the flags %#x and %v", flags, err)
	}
	messages, err := syscall.ParseSocketControlMessage(oob[:oobn])
	if err != nil {
		t.Fatal(err)
	}
	w := &worker{t: t, hello: string(b[:n]), b: b}
	for _, m := range messages {
		switch m.Header.Type {
		case syscall.SCM_RIGHTS:
			fds, err := syscall.ParseUnixRights(&m)
			if err != nil || len(fds) != 1 || w.conn != nil {
				t.Fatalf("a hello came with the descriptors %v (%v), want one", fds, err)
			}
			w.conn = packetConn(t, fds[0])
		case syscall.SCM_TIMESTAMPNS:
			w.said = time.Unix(int64(binary.NativeEndian.Uint64(m.Data)), int64(binary.NativeEndian.Uint64(m.Data[8:])))
		}
	}
	if w.conn == nil || w.said.IsZero() {
		t.Fatalf("a hello came without a descriptor or a time: %+v", messages)
	}
	return w
}

// ready returns the next worker that says hello, after telling it so.
func (f *fakeProgram) ready(t *testing.T) *worker {
	t.Helper()
	w := f.worker(t)
	w.send(replyReady)
	return w
}

// send sends one packet to the worker, also when it is empty.
func (w *worker) send(packet string) {
	w.t.Helper()
	if err := w.conn.SetWriteDeadline(time.Now().Add(patience)); err != nil {
		w.t.Fatal(err)
	}
	if _, _, err := w.conn.WriteMsgUnix([]byte(packet), nil, nil); err != nil {
		w.t.Fatal(err)
	}
}

// answer sends the answer with these fields for the request id.
func (w *worker) answer(id uint64, fields ...string) {
	w.t.Helper()
	w.send(answerOf(id, fields...))
}

func answerOf(id uint64, fields ...string) string {
	return string(binary.NativeEndian.AppendUint64(nil, id)) + strings.Join(fields, "\n")
}

// verified returns the fields of the answer that a request is from agent.
func verified(agent string) []string {
	return []string{"verified", "", agent, "key", "sig1", "0", "0"}
}

// message is what a worker asks. It is either a check or the cancel of one.
type message struct {
	cancel bool
	id     uint64
	https  bool
	site   uint32
	lines  uint32
	head   string
	size   int
}

// read returns the next message of the worker. The error is io.EOF once nginx has
// closed the connection.
func (w *worker) read() (message, error) {
	if err := w.conn.SetReadDeadline(time.Now().Add(patience)); err != nil {
		return message{}, err
	}
	n, _, flags, _, err := w.conn.ReadMsgUnix(w.b, nil)
	// nginx had answers that it did not read.
	if errors.Is(err, syscall.ECONNRESET) {
		return message{}, io.EOF
	}
	if err != nil {
		return message{}, err
	}
	switch b := w.b[:n]; {
	case flags&syscall.MSG_TRUNC != 0 || n > maxHello:
		return message{}, errors.New("a message is over the limit")
	case n == cancelSize && b[0] == kindCancel:
		return message{cancel: true, id: binary.NativeEndian.Uint64(b[1:]), size: n}, nil
	case n > checkSize && b[0] == kindCheck && b[9] <= 1:
		return message{
			id:    binary.NativeEndian.Uint64(b[1:]),
			https: b[9] == 1,
			site:  binary.NativeEndian.Uint32(b[10:]),
			lines: binary.NativeEndian.Uint32(b[14:]),
			head:  string(b[checkSize:]),
			size:  n,
		}, nil
	}
	return message{}, fmt.Errorf("a message breaks the format: %q", w.b[:n])
}

// check returns the next message, which must be a check.
func (w *worker) check() message {
	w.t.Helper()
	m, err := w.read()
	if err != nil || m.cancel {
		w.t.Fatalf("got %+v (%v) from the worker, want a check", m, err)
	}
	return m
}

// ended fails the test when nginx does not close the connection.
func (w *worker) ended() {
	w.t.Helper()
	if m, err := w.read(); err != io.EOF {
		w.t.Fatalf("got %+v (%v) from the worker, want the end of its connection", m, err)
	}
}

// runAsReaper runs the command in the arguments and returns its exit code, or 100
// when it left a process behind.
func runAsReaper() int {
	const setChildSubreaper = 36 // PR_SET_CHILD_SUBREAPER
	// Children of the command become children of this process when it ends.
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, setChildSubreaper, 1, 0); errno != 0 {
		panic(errno)
	}
	cmd := exec.Command(os.Args[0], os.Args[1:]...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		panic(err)
	}
	_ = cmd.Wait()
	// Only ECHILD says that there is none, neither running nor ended.
	if pid, err := syscall.Wait4(-1, nil, syscall.WNOHANG, nil); err != syscall.ECHILD {
		fmt.Printf("a process is left behind (%d, %v)\n", pid, err)
		return 100
	}
	return cmd.ProcessState.ExitCode()
}

// runWithoutCloseRange replaces this process with the command in its arguments.
// It returns only when that fails.
func runWithoutCloseRange() error {
	const (
		setNoNewPrivs = 38 // PR_SET_NO_NEW_PRIVS, which syscall lacks on amd64
		filterMode    = 2  // SECCOMP_MODE_FILTER
		closeRange    = 436
		allow         = 0x7fff0000
		fail          = 0x00050000 // SECCOMP_RET_ERRNO, with the errno in the lower half
	)
	filter := []syscall.SockFilter{
		// The number of the system call.
		{Code: syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS, K: 0},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: closeRange, Jf: 1},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: fail | uint32(syscall.ENOSYS)},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: allow},
	}
	program := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	// The filter applies only to this thread and to what it executes.
	runtime.LockOSThread()
	if _, _, errno := syscall.RawSyscall6(syscall.SYS_PRCTL, setNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return errno
	}
	if _, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_SECCOMP, filterMode, uintptr(unsafe.Pointer(&program))); errno != 0 {
		return errno
	}
	if err := os.Unsetenv(runAs); err != nil {
		return err
	}
	return syscall.Exec(os.Args[0], os.Args, os.Environ())
}
