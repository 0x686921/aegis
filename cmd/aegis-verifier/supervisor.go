//go:build linux

package main

import (
	"bytes"
	"errors"
	"log"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"time"
)

// supervise keeps a checker running until nginx is gone, and then returns nil.
// It holds control, so what nginx sends while no checker runs waits there, as
// far as the socket's buffer has room.
func supervise(control *os.File, log *log.Logger) error {
	conn, err := controlConn(control)
	if err != nil {
		return err
	}
	_ = conn.Close()
	epoll, err := syscall.EpollCreate1(syscall.EPOLL_CLOEXEC)
	if err != nil {
		return err
	}
	defer syscall.Close(epoll)
	// Without a requested event epoll still reports that the other end is closed.
	if err := syscall.EpollCtl(epoll, syscall.EPOLL_CTL_ADD, int(control.Fd()), new(syscall.EpollEvent)); err != nil {
		return err
	}
	// The kernel kills the checker when the thread that started it ends, and Go
	// ends no thread that a goroutine is locked to.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	var wait time.Duration
	for {
		var crash crashOutput
		cmd := exec.Cmd{
			// This is the running program, also after an update has replaced its
			// file. A checker of another version would refuse nginx's workers.
			Path:        "/proc/self/exe",
			Args:        []string{"aegis-verifier", "check"},
			Stdout:      os.Stderr,
			Stderr:      &crash,
			ExtraFiles:  []*os.File{control},
			SysProcAttr: &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL},
		}
		started := time.Now()
		err := cmd.Run()
		if err == nil {
			if eventWithin(epoll, 0) {
				return nil
			}
			// To the checker this looks like the end of nginx.
			err = errors.New("an empty message on the control socket")
		}
		wait = nextWait(wait, time.Since(started))
		log.Printf("the checker stopped (%v) and starts again in %s: %q", err, wait, crashTrace(crash))
		// Only a running checker notices that nginx is gone, and the next one may
		// not start.
		if eventWithin(epoll, wait) {
			return nil
		}
	}
}

// eventWithin waits for an event of epoll, but not longer than wait, and reports
// whether there was one.
func eventWithin(epoll int, wait time.Duration) bool {
	events := make([]syscall.EpollEvent, 1)
	for deadline := time.Now().Add(wait); ; {
		// A negative timeout would wait forever.
		left := max(0, time.Until(deadline))
		n, err := syscall.EpollWait(epoll, events, int(left.Milliseconds()))
		// A signal to the program interrupts the call.
		if err != syscall.EINTR {
			return n > 0
		}
	}
}

// nextWait returns how long to wait after a checker that ran for ran. The wait
// before that checker was wait, or 0 for the first one.
func nextWait(wait, ran time.Duration) time.Duration {
	if wait == 0 || ran > time.Minute {
		return 100 * time.Millisecond
	}
	return min(2*wait, 30*time.Second)
}

// crashOutput keeps the first 64 KiB written to it. It takes the rest too,
// because the checker would wait on a full pipe.
type crashOutput []byte

func (o *crashOutput) Write(b []byte) (int, error) {
	*o = append(*o, b[:min(len(b), 64<<10-len(*o))]...)
	return len(b), nil
}

// crashTrace returns the stack traces in what the Go runtime wrote when a
// program crashed. It leaves out the text of the panic, which can quote a
// request. When two goroutines panic at the same time, the text of the second
// follows the trace of the first.
func crashTrace(stderr []byte) string {
	var trace []byte
	inTrace := false
	for line := range bytes.Lines(stderr) {
		// The runtime writes a tab after each newline of a panic's text, so none
		// of its lines starts with one of these.
		switch {
		case bytes.HasPrefix(line, []byte("goroutine ")):
			inTrace = true
		case bytes.HasPrefix(line, []byte("panic: ")), bytes.HasPrefix(line, []byte("fatal error: ")):
			inTrace = false
		}
		if inTrace {
			trace = append(trace, line...)
		}
	}
	return string(trace)
}
