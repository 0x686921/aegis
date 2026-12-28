//go:build linux

// Command aegis-verifier checks signed requests for the nginx module, which
// asks it over a private socket. nginx starts it as a supervisor, which starts
// the program again as the checker and replaces one that stops.
package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
)

// version is set by the package build with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	// This keeps the sockets from other processes of the same user, and requests
	// out of core dumps. It comes first so that it holds for all that follows.
	_, _, errno := syscall.RawSyscall(syscall.SYS_PRCTL, syscall.PR_SET_DUMPABLE, 0, 0)
	// Go ends a program that writes to its stderr when nobody reads it any more.
	// This program goes on.
	signal.Ignore(syscall.SIGPIPE)
	isChecker := len(os.Args) == 2 && os.Args[1] == "check"
	out := os.Stderr
	if isChecker {
		// The supervisor takes what comes from stderr for a crash.
		out = os.Stdout
	}
	l := log.New(out, "aegis-verifier: ", log.LstdFlags|log.Lmsgprefix)
	if errno != 0 {
		l.Fatalf("cannot switch off core dumps: %v", errno)
	}
	// ps would show the checker as exe, the name of the link that it was started
	// from. Only the name in ps depends on this, so an error does not matter.
	_ = os.WriteFile(fmt.Sprintf("/proc/self/task/%d/comm", os.Getpid()), []byte("aegis-verifier"), 0)

	// nginx and the supervisor pass the control socket as descriptor 3.
	control := os.NewFile(3, "control")
	var err error
	if isChecker {
		err = runChecker(control, l)
	} else {
		err = supervise(control, l)
	}
	if err != nil {
		l.Fatal(err)
	}
}

// runChecker answers nginx's workers until control ends, and then returns nil.
// nginx is then gone or has sent an empty message, and the supervisor finds out
// which.
func runChecker(control *os.File, l *log.Logger) error {
	conn, err := controlConn(control)
	if err != nil {
		return err
	}
	// net/http logs text from servers there.
	log.SetOutput(io.Discard)
	return newChecker(l).run(conn)
}

// controlConn returns the connection of control, or an error when it is no
// packet socket, as when someone starts the program by hand.
func controlConn(control *os.File) (*net.UnixConn, error) {
	conn, err := net.FileConn(control)
	if err != nil || conn.LocalAddr().Network() != "unixpacket" {
		return nil, errors.New("nginx starts this program, it does not run on its own")
	}
	return conn.(*net.UnixConn), nil
}
