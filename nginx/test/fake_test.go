//go:build linux && nginx

package test

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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
	control *os.File
	ignored string // the ignored signals at its start, as in /proc/pid/status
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
		control: os.NewFile(uintptr(fds[1]), "control"),
		ignored: string(b[:size]),
	}
	t.Cleanup(func() {
		_ = f.log.Close()
		_ = f.control.Close()
	})
	return f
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
