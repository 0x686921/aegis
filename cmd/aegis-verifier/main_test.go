//go:build linux

package main

import (
	"crypto/tls"
	"errors"
	"log"
	"net/http"
	"os"
	"runtime"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/0x686921/aegis/internal/wba"
)

// runAs names the environment variable that makes the test binary run something
// else than the tests. The checker inherits it from the supervisor.
const runAs = "AEGIS_VERIFIER_TEST_RUN_AS"

// newStores names the environment variable that gives the nonce stores of the
// program their real start.
const newStores = "AEGIS_VERIFIER_TEST_NEW_STORES"

func TestMain(m *testing.M) {
	// Most tests sign in the second in which the checker makes a nonce store, so
	// for them each store began an hour earlier.
	if os.Getenv(newStores) == "" {
		storeStart = func() time.Time { return time.Now().Add(-time.Hour) }
	}
	switch name := os.Getenv(runAs); name {
	case "":
		os.Exit(m.Run())
	case "program":
		tweakProgram()
		main()
	case "program without prctl":
		runtime.LockOSThread()
		if err := filterDumpable(syscall.EPERM); err != nil {
			panic(err)
		}
		main()
	default:
		crashes[name]()
	}
	os.Exit(0)
}

// tweakProgram lets the program reach key directories on a loopback test
// server. A signed request with the header X-Crash makes the checker panic in a
// goroutine that nothing recovers.
func tweakProgram() {
	tweakFetcher = func(o *wba.FetcherOptions) {
		o.AllowPrivateAddresses = true
		o.TLSConfig = &tls.Config{InsecureSkipVerify: true}
	}
	tweakVerifier = func(o *wba.VerifierOptions) {
		o.Scheme = func(r *http.Request) string {
			if r.Header.Get("X-Crash") != "" {
				// net/http uses this logger for text from a server.
				log.Print("\ngoroutine of a server's text")
				go func() {
					panic(errors.New("a header\nInjected line\ngoroutine 1 [running]:\n" + r.Header.Get("X-Secret")))
				}()
				select {}
			}
			return "https"
		}
	}
}

// filterDumpable makes prctl(PR_SET_DUMPABLE) do nothing and return errno from
// now on. The filter applies to the calling thread and to the threads and
// programs that it starts, so the caller must be locked to its thread.
func filterDumpable(errno syscall.Errno) error {
	const (
		setNoNewPrivs = 38 // PR_SET_NO_NEW_PRIVS, which syscall lacks on amd64
		filterMode    = 2  // SECCOMP_MODE_FILTER
		allow         = 0x7fff0000
		skip          = 0x00050000 // SECCOMP_RET_ERRNO, with the errno in the lower half
	)
	filter := []syscall.SockFilter{
		// The number of the system call, and then its first argument.
		{Code: syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS, K: 0},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: syscall.SYS_PRCTL, Jf: 3},
		{Code: syscall.BPF_LD | syscall.BPF_W | syscall.BPF_ABS, K: 16},
		{Code: syscall.BPF_JMP | syscall.BPF_JEQ | syscall.BPF_K, K: syscall.PR_SET_DUMPABLE, Jf: 1},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: skip | uint32(errno)},
		{Code: syscall.BPF_RET | syscall.BPF_K, K: allow},
	}
	program := syscall.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if _, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, setNoNewPrivs, 1, 0, 0, 0, 0); errno != 0 {
		return errno
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_PRCTL, syscall.PR_SET_SECCOMP, filterMode, uintptr(unsafe.Pointer(&program))); errno != 0 {
		return errno
	}
	return nil
}

// crashText has a line that looks like the start of a trace.
const crashText = "secret\nInjected line\ngoroutine 1 [running]:\nsecret"

// crashes are ways for a Go program to end with a trace.
var crashes = map[string]func(){
	"crash with an error": func() { panic(errors.New(crashText)) },
	"crash with a string type": func() {
		type text string
		panic(text(crashText))
	},
	"crash while panicking": func() {
		defer func() { panic("second " + crashText) }()
		panic("first " + crashText)
	},
	"crash with a fatal error": func() { new(sync.Mutex).Unlock() },
}
