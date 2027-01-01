//go:build linux && nginx

package test

import (
	"bufio"
	"context"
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
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// programConf starts the program. An ordinary user can run it too, because nginx
// makes no folder outside its own.
const programConf = `
http {
    web_bot_auth observe;
    access_log off;
    client_body_temp_path temp1;
    proxy_temp_path temp2;
    fastcgi_temp_path temp3;
    uwsgi_temp_path temp4;
    scgi_temp_path temp5;

    server {
        %%HTTP%%
        server_name example.com;
        location / { return 200 "page"; }
    }
}`

// workerUser is the user nginx of the image, which is nginx's default for its
// workers. nginx/test.sh puts it into the second group.
const (
	workerUser   = 101
	workerGroup  = 101
	workerGroup2 = 4242
)

const (
	netBindService = 10 // CAP_NET_BIND_SERVICE
	noCapability   = "0000000000000000"
)

// processes returns the process ids of the supervisors and of the checkers that
// run in the folder of s.
func (s *server) processes() (supervisors, checkers []string) {
	folders, _ := filepath.Glob("/proc/[0-9]*")
	for _, folder := range folders {
		// A process that has ended but still has an entry shows no arguments.
		args, _ := os.ReadFile(folder + "/cmdline")
		if cwd, _ := os.Readlink(folder + "/cwd"); cwd != s.dir {
			continue
		}
		switch string(args) {
		// The script of the variant hooked executes the second one.
		case "aegis-verifier\x00", built + "/aegis-verifier.test\x00":
			supervisors = append(supervisors, filepath.Base(folder))
		case "aegis-verifier\x00check\x00":
			checkers = append(checkers, filepath.Base(folder))
		}
	}
	return supervisors, checkers
}

// program waits until s has one supervisor and one checker besides those in
// known, and returns their process ids.
func (s *server) program(known ...string) (supervisor, checker string) {
	s.t.Helper()
	other := func(pids []string) []string {
		return slices.DeleteFunc(pids, func(pid string) bool { return slices.Contains(known, pid) })
	}
	within(s.t, patience, "the start of the program", func() bool {
		supervisors, checkers := s.processes()
		supervisors, checkers = other(supervisors), other(checkers)
		if len(supervisors) != 1 || len(checkers) != 1 {
			return false
		}
		supervisor, checker = supervisors[0], checkers[0]
		return true
	})
	return supervisor, checker
}

// noProgram waits until s has no supervisor and no checker.
func (s *server) noProgram(when string) {
	s.t.Helper()
	within(s.t, 5*time.Second, "the end of the program "+when, func() bool {
		supervisors, checkers := s.processes()
		return len(supervisors)+len(checkers) == 0
	})
}

// within ends the test when done is not true in time. Unlike the method wait of
// a server it also works after the end of nginx.
func within(t *testing.T, limit time.Duration, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(limit); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s took more than %s", what, limit)
		}
	}
}

// status returns a field of the status of a process, with one space between its
// values.
func status(t *testing.T, pid, field string) string {
	t.Helper()
	b, err := os.ReadFile("/proc/" + pid + "/status")
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(b)) {
		if name, value, _ := strings.Cut(line, ":"); name == field {
			return strings.Join(strings.Fields(value), " ")
		}
	}
	t.Fatalf("the status of a process has no %s", field)
	return ""
}

// descriptors returns what each descriptor of a process leads to.
func descriptors(t *testing.T, pid string) map[int]string {
	t.Helper()
	folder := "/proc/" + pid + "/fd"
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	found := make(map[int]string)
	for _, entry := range entries {
		target, err := os.Readlink(filepath.Join(folder, entry.Name()))
		if errors.Is(err, os.ErrNotExist) {
			continue // closed since the list was read
		}
		if err != nil {
			t.Fatal(err)
		}
		fd, err := strconv.Atoi(entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		found[fd] = target
	}
	return found
}

// page fails the test when s does not answer.
func (s *server) page() {
	s.t.Helper()
	r, err := http.NewRequest("GET", "http://example.com/", nil)
	if err != nil {
		s.t.Fatal(err)
	}
	if resp, body := s.do(r, "h1"); resp.StatusCode != 200 || body != "page" {
		s.t.Errorf("status %d and %q, want 200 and the page", resp.StatusCode, body)
	}
}

func TestProgramStarts(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		conf   string
		change func(*testing.T, *server, *exec.Cmd)
		groups string
		nginx  string // the capabilities that nginx itself has, when it is a test of them
	}{
		{
			name:   "root",
			conf:   "worker_processes 2;",
			groups: fmt.Sprintf("%d %d", workerGroup, workerGroup2),
			change: func(_ *testing.T, _ *server, cmd *exec.Cmd) {
				cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Groups: []uint32{0, 4343}}}
			},
		},
		{
			name:   "ordinary user",
			groups: "4343",
			nginx:  "0000000000000400",
			change: func(t *testing.T, s *server, cmd *exec.Cmd) {
				if err := os.Chown(s.dir, workerUser, workerGroup); err != nil {
					t.Fatal(err)
				}
				cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{
					Uid: workerUser, Gid: workerGroup, Groups: []uint32{4343},
				}, AmbientCaps: []uintptr{netBindService}}
			},
		},
		{
			name:   "master_process off",
			conf:   "master_process off;",
			groups: fmt.Sprintf("%d %d", workerGroup, workerGroup2),
		},
		{
			name:   "no close_range",
			groups: fmt.Sprintf("%d %d", workerGroup, workerGroup2),
			change: func(t *testing.T, _ *server, cmd *exec.Cmd) {
				self, err := os.Executable()
				if err != nil {
					t.Fatal(err)
				}
				cmd.Path, cmd.Env = self, append(os.Environ(), runAs+"="+withoutCloseRange)
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := newServer(t, "shipped", tt.conf+programConf)
			cmd := s.command()
			// nginx keeps this one open, as it does with its listeners.
			extra, err := os.Create(filepath.Join(s.dir, "extra"))
			if err != nil {
				t.Fatal(err)
			}
			defer extra.Close()
			cmd.ExtraFiles = []*os.File{extra}
			if tt.change != nil {
				tt.change(t, s, cmd)
			}
			s.run(cmd)
			supervisor, checker := s.program()

			if got := status(t, strconv.Itoa(s.cmd.Process.Pid), "CapEff"); tt.nginx != "" && got != tt.nginx {
				t.Errorf("nginx has the capabilities %s, want %s", got, tt.nginx)
			}
			for _, pid := range []string{supervisor, checker} {
				for field, want := range map[string]string{
					"Uid":    strings.TrimSpace(strings.Repeat(fmt.Sprintf("%d ", workerUser), 4)),
					"Gid":    strings.TrimSpace(strings.Repeat(fmt.Sprintf("%d ", workerGroup), 4)),
					"Groups": tt.groups,
					"CapPrm": noCapability,
					"CapEff": noCapability,
					"CapAmb": noCapability,
				} {
					if got := status(t, pid, field); got != want {
						t.Errorf("%s of process %s is %q, want %q", field, pid, got, want)
					}
				}
				if environ, err := os.ReadFile("/proc/" + pid + "/environ"); err != nil || len(environ) > 0 {
					t.Errorf("the environment of process %s is %q (%v), want none", pid, environ, err)
				}
			}
			if parent := status(t, checker, "PPid"); parent != supervisor {
				t.Errorf("the checker's parent is %s, want the supervisor %s", parent, supervisor)
			}
			pid, _ := strconv.Atoi(supervisor)
			if group, err := syscall.Getpgid(pid); err != nil || group != pid {
				t.Errorf("the supervisor is in the process group %d (%v), want one of its own", group, err)
			}

			got := descriptors(t, supervisor)
			for fd, want := range []string{"/dev/null", "/dev/null", "socket:", "socket:"} {
				if !strings.HasPrefix(got[fd], want) {
					t.Errorf("descriptor %d is %q, want %s", fd, got[fd], want)
				}
			}
			if got[2] != "" && got[2] == got[3] {
				t.Error("the descriptors 2 and 3 are the same socket")
			}
			// The supervisor opens some of its own, but shares none with nginx. While it
			// starts the checker it has /dev/null open once more.
			var shared []string
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
				shared = nil
				for _, pid := range append(s.running(), strconv.Itoa(s.cmd.Process.Pid)) {
					for _, target := range descriptors(t, pid) {
						for fd, mine := range descriptors(t, supervisor) {
							// These names say nothing about what is behind them.
							if fd > 3 && mine == target && !strings.HasPrefix(target, "anon_inode:") {
								shared = append(shared, fmt.Sprintf("%d is %s", fd, target))
							}
						}
					}
				}
				if shared == nil || time.Now().After(deadline) {
					break
				}
			}
			if shared != nil {
				t.Errorf("the supervisor keeps descriptors of nginx: %q", shared)
			}

			// Other processes can connect to a socket that has a path or a name.
			var sockets []string
			for _, pid := range append(s.running(), strconv.Itoa(s.cmd.Process.Pid), supervisor, checker) {
				for _, target := range descriptors(t, pid) {
					sockets = append(sockets, target)
				}
			}
			unix, err := os.ReadFile("/proc/net/unix")
			if err != nil {
				t.Fatal(err)
			}
			for line := range strings.Lines(string(unix)) {
				// The seventh field is the inode, and only such a socket has an eighth.
				if f := strings.Fields(line); len(f) > 7 && slices.Contains(sockets, "socket:["+f[6]+"]") {
					t.Errorf("nginx or the program has the socket %s", f[7])
				}
			}
			s.page()
			s.quit()
			s.noProgram("after nginx")
		})
	}
}

// configure replaces old with new in the config of s, for the next reload.
func (s *server) configure(old, new string) {
	s.t.Helper()
	path := filepath.Join(s.dir, "nginx.conf")
	conf, err := os.ReadFile(path)
	if err != nil {
		s.t.Fatal(err)
	}
	if !strings.Contains(string(conf), old) {
		s.t.Fatalf("the config has no %q", old)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(conf), old, new, 1)), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

// ticks returns how much processor time a process has used, in hundredths of a
// second.
func ticks(t *testing.T, pid string) int {
	t.Helper()
	b, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	// The name before the last bracket can have spaces.
	fields := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	user, _ := strconv.Atoi(fields[11])
	system, _ := strconv.Atoi(fields[12])
	return user + system
}

func TestProgramLife(t *testing.T) {
	t.Parallel()
	s := start(t, "shipped", "worker_processes 2;"+programConf)
	first, _ := s.program()

	same := func(when string) {
		t.Helper()
		if now, _ := s.program(); now != first {
			t.Errorf("the supervisor is %s after %s, want still %s", now, when, first)
		}
	}
	s.reload()
	s.reload()
	same("two reloads")

	s.allow("no_such_directive")
	s.configure("access_log off;", "no_such_directive;")
	s.signal(syscall.SIGHUP)
	s.wait("the refusal of a config", func() bool { return strings.Contains(s.log(), "no_such_directive") })
	s.configure("no_such_directive;", "access_log off;")
	s.reload()
	same("a config that nginx refuses")

	s.allow("exited on signal 9")
	pid, _ := strconv.Atoi(first)
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	s.noProgram("after a kill")
	s.page()
	workers := s.running()
	before := ticks(t, workers[0]) + ticks(t, workers[1])
	time.Sleep(300 * time.Millisecond)
	if used := ticks(t, workers[0]) + ticks(t, workers[1]) - before; used > 5 {
		t.Errorf("two idle workers without the program used %d0 ms of processor time in 300 ms", used)
	}
	s.reload()
	second, _ := s.program()
	if second == first {
		t.Error("the supervisor has the process id of the one that was killed")
	}
	// nginx's master blocks the signals that it waits for.
	if blocked := status(t, second, "SigBlk"); strings.Trim(blocked, "0") != "" {
		t.Errorf("the supervisor blocks the signals %s, want none", blocked)
	}
	s.reload()
	if now, _ := s.program(); now != second {
		t.Errorf("the supervisor is %s after one more reload, want still %s", now, second)
	}

	s.configure("web_bot_auth observe;", "")
	s.reload()
	s.noProgram("after the last site is off")
	s.page()

	s.configure("access_log off;", "access_log off; web_bot_auth observe;")
	s.reload()
	s.program()
	s.quit()
	s.noProgram("after nginx")
}

func TestProgramUser(t *testing.T) {
	t.Parallel()
	s := start(t, "shipped", "user nginx;"+programConf)
	supervisor, checker := s.program()

	// The second request keeps the old worker until its last line comes.
	conn, err := net.Dial("tcp", address(s.http))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(patience)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\nGET / HTTP/1.1\r\nHost: example.com\r\n"); err != nil {
		t.Fatal(err)
	}
	answers := bufio.NewReader(conn)
	answer := func() {
		t.Helper()
		resp, err := http.ReadResponse(answers, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "page" {
			t.Errorf("got %q (%v), want the page", body, err)
		}
	}
	answer()

	// owner checks the user and group of a program and of the worker.
	owner := func(uid, gid string, pids ...string) {
		t.Helper()
		worker := s.running()[0]
		groups := status(t, worker, "Groups")
		for _, pid := range append(pids, worker) {
			for field, want := range map[string]string{
				"Uid":    strings.Join(slices.Repeat([]string{uid}, 4), " "),
				"Gid":    strings.Join(slices.Repeat([]string{gid}, 4), " "),
				"Groups": groups,
			} {
				if got := status(t, pid, field); got != want {
					t.Errorf("%s of process %s is %q, want %q", field, pid, got, want)
				}
			}
		}
	}
	// Only the user differs, and below only the group.
	s.configure("user nginx;", "user www-data nginx;")
	s.reload()
	next, nextChecker := s.program(supervisor, checker)
	owner("33", "101", next, nextChecker)
	if supervisors, checkers := s.processes(); !slices.Contains(supervisors, supervisor) || !slices.Contains(checkers, checker) {
		t.Errorf("the supervisors %s and checkers %s run beside an old worker, want also %s and %s", supervisors, checkers, supervisor, checker)
	}

	if _, err := io.WriteString(conn, "Connection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	answer()
	// Until the client closes too, nginx keeps the connection for 5 s.
	_ = conn.Close()
	within(t, 5*time.Second, "the end of the old program", func() bool {
		supervisors, checkers := s.processes()
		return slices.Equal(supervisors, []string{next}) && slices.Equal(checkers, []string{nextChecker})
	})

	s.configure("user www-data nginx;", "user www-data;")
	s.reload()
	last, lastChecker := s.program(next, nextChecker)
	owner("33", "33", last, lastChecker)
}

func TestConfigTestStartsNoProgram(t *testing.T) {
	t.Parallel()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := newServer(t, "shipped", programConf).command("-t")
	cmd.Path, cmd.Env = self, append(os.Environ(), runAs+"="+asReaper)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("nginx -t: %v\n%s", err, out)
	}
}

func TestProgramSignals(t *testing.T) {
	t.Parallel()
	s := newServer(t, "fake", programConf)
	cmd := s.command()
	// nginx starts with signals ignored, as after nohup.
	cmd.Args = append([]string{"sh", "-c", `trap '' HUP PIPE USR2; exec "$0" "$@"`}, cmd.Args...)
	cmd.Path = "/bin/sh"
	s.run(cmd)
	name, ignored, _ := strings.Cut(fake(t, s).ignored, ":")
	if ignored = strings.TrimSpace(ignored); name != "SigIgn" || ignored == "" || strings.Trim(ignored, "0") != "" {
		t.Errorf("the program starts with %q for %q, want no ignored signal", ignored, name)
	}
}

// logged matches a line that came from the program.
var logged = regexp.MustCompile(`(?m)^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d \[error\] \d+#\d+: (.*)$`)

// programLines returns the lines from the program in the error log of s.
func (s *server) programLines() []string {
	s.t.Helper()
	var lines []string
	for _, m := range logged.FindAllStringSubmatch(s.log(), -1) {
		lines = append(lines, m[1])
	}
	return lines
}

// say writes line to the log of the program.
func (f *fakeProgram) say(t *testing.T, line string) {
	t.Helper()
	if _, err := io.WriteString(f.log, line); err != nil {
		t.Fatal(err)
	}
}

func TestProgramLog(t *testing.T) {
	t.Parallel()
	s := start(t, "fake", "worker_processes 2;"+programConf)
	f := fake(t, s)
	// said waits until the lines from the program end with last.
	said := func(last string) []string {
		t.Helper()
		var lines []string
		s.wait("the line in the log", func() bool {
			lines = s.programLines()
			return len(lines) > 0 && strings.HasSuffix(lines[len(lines)-1], last)
		})
		return lines
	}

	f.say(t, "the first line\n")
	if got, want := said("line"), []string{"the first line"}; !slices.Equal(got, want) {
		t.Errorf("the log has %q, want %q", got, want)
	}

	s.reopen()
	f.say(t, "the second line, 100%s\n")
	if got, want := said("100%s"), []string{"the second line, 100%s"}; !slices.Equal(got, want) {
		t.Errorf("the new log has %q, want %q", got, want)
	}
	if old, err := os.ReadFile(filepath.Join(s.dir, "error.log.1")); err != nil || strings.Contains(string(old), "the second line") {
		t.Errorf("the old log has the second line too (%v)", err)
	}

	for _, tt := range []struct {
		name, line, want string
		pieces           int
	}{
		{name: "64 KiB", line: numbers(64 << 10), pieces: 35},
		// Each byte takes four in the log.
		{name: "control characters", line: strings.Repeat("\x01", 5000), want: strings.Repeat(`\x01`, 5000), pieces: 11},
		{name: "one piece", line: strings.Repeat("a", 1900), pieces: 1},
		{name: "one byte more", line: strings.Repeat("a", 1901), pieces: 2},
	} {
		if tt.want == "" {
			tt.want = tt.line
		}
		s.reopen()
		f.say(t, tt.line+"\n")
		var lines []string
		var got string
		s.wait(tt.name+" in the log", func() bool {
			lines = s.programLines()
			got = strings.Join(lines, "")
			return len(got) >= len(tt.want)
		})
		if len(lines) != tt.pieces {
			t.Errorf("%s: %d lines in the log, want %d", tt.name, len(lines), tt.pieces)
		}
		if got != tt.want {
			t.Errorf("%s: %d bytes reached the log, want %d bytes, and they differ", tt.name, len(got), len(tt.want))
		}
	}

	s.reopen()
	s.allow(`\x0A2026/12/29 [alert]`)
	f.say(t, "one\n2026/12/29 [alert] 1#1: two\r\t\x00\x1b[2J\x7f \"é\" \\\n")
	if got, want := said(`\`), []string{`one\x0A2026/12/29 [alert] 1#1: two\x0D\x09\x00\x1B[2J\x7F "é" \`}; !slices.Equal(got, want) {
		t.Errorf("the log has %q, want %q", got, want)
	}

	s.quit()
	if err := f.control.SetReadDeadline(time.Now().Add(patience)); err != nil {
		t.Fatal(err)
	}
	// Copy returns no error at the end of the socket, after the hellos.
	if _, err := io.Copy(io.Discard, f.control); err != nil {
		t.Errorf("the control socket gave %v after the end of nginx, want its end", err)
	}
}

// numbers returns a text of n bytes in which no part repeats.
func numbers(n int) string {
	var b strings.Builder
	for i := 0; b.Len() < n; i++ {
		fmt.Fprintf(&b, "%d ", i)
	}
	return b.String()[:n]
}

func TestLogWithoutPause(t *testing.T) {
	t.Parallel()
	s := newServer(t, "fake", programConf)
	// The lines would fill a disk.
	s.configure("error_log error.log info;", "error_log /dev/null;")
	s.run(s.command())
	f := fake(t, s)
	var lines atomic.Int64
	var stop atomic.Bool
	var writers sync.WaitGroup
	for range 2 {
		writers.Go(func() {
			// Escaping takes much longer than writing, so the socket is never empty.
			line := strings.Repeat("\x01", 32<<10)
			for !stop.Load() {
				_, err := io.WriteString(f.log, line)
				// The line is lost when the worker does not get to read for 1 s.
				if err != nil && !errors.Is(err, syscall.EAGAIN) {
					t.Errorf("a write to the log failed: %v", err)
					return
				}
				lines.Add(1)
			}
		})
	}
	defer writers.Wait()
	defer stop.Store(true)
	// More than the socket holds, so the worker has begun to read.
	s.wait("the first lines", func() bool { return lines.Load() > 20 })
	for range 20 {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		r, err := http.NewRequestWithContext(ctx, "GET", "http://example.com/", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, body := s.do(r, "h1"); body != "page" {
			t.Errorf("got %q while the program logs, want the page", body)
		}
	}
}

func TestLogNobodyReads(t *testing.T) {
	t.Parallel()
	s := start(t, "fake", programConf)
	f := fake(t, s)
	worker, _ := strconv.Atoi(s.running()[0])
	if err := syscall.Kill(worker, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	resume := func() { _ = syscall.Kill(worker, syscall.SIGCONT) }
	t.Cleanup(resume)
	s.wait("the stop of a worker", func() bool { return strings.HasPrefix(status(t, strconv.Itoa(worker), "State"), "T") })

	written := make(chan int)
	go func() {
		defer close(written)
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(f.log, "line %d\n", i); err != nil {
				if !errors.Is(err, syscall.EAGAIN) {
					t.Errorf("a write to the full socket failed with %v, want %v", err, syscall.EAGAIN)
				}
				return
			}
			written <- i
		}
	}()
	var want []string
	for open := true; open; {
		select {
		case i, more := <-written:
			if open = more; more {
				want = append(want, fmt.Sprintf("line %d", i))
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("the write after %d lines did not return within 2 s", len(want))
		}
	}

	resume()
	s.wait("the waiting lines", func() bool { return len(s.programLines()) == len(want) })
	f.say(t, "the last line\n")
	want = append(want, "the last line")
	s.wait("the last line", func() bool { return len(s.programLines()) == len(want) })
	if got := s.programLines(); !slices.Equal(got, want) {
		t.Errorf("the log has %q, want %q", got, want)
	}
}

func TestLiveUpgrade(t *testing.T) {
	t.Parallel()
	s := newServer(t, "shipped", programConf)
	// nginx refuses a live upgrade while the process that started it is its parent.
	// Without env the new nginx does not get the options of the sanitizers.
	s.configure("daemon off;", "daemon on; env ASAN_OPTIONS;")
	if out, err := s.command().CombinedOutput(); err != nil {
		t.Fatalf("nginx did not start: %v\n%s", err, out)
	}
	// master returns the process id in a pid file, or 0 when there is none.
	master := func(file string) int {
		b, _ := os.ReadFile(filepath.Join(s.dir, file))
		pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		return pid
	}
	signal := func(pid int, sig syscall.Signal) {
		t.Helper()
		if err := syscall.Kill(pid, sig); err != nil {
			t.Fatal(err)
		}
	}
	ended := func(pid int) func() bool {
		return func() bool {
			// A process that has ended but still has an entry shows no arguments.
			args, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
			return len(args) == 0
		}
	}
	t.Cleanup(func() {
		for _, file := range []string{"nginx.pid", "nginx.pid.oldbin"} {
			if pid := master(file); pid != 0 {
				_ = syscall.Kill(pid, syscall.SIGTERM)
			}
		}
		if faults := unexpected(s.all(), nil); faults != nil || t.Failed() {
			t.Errorf("nginx logged the faults %q. All that it logged:\n%s", faults, s.all())
		}
	})
	within(t, patience, "a start", func() bool { return master("nginx.pid") != 0 })
	old := master("nginx.pid")
	supervisor, checker := s.program()

	signal(old, syscall.SIGUSR2)
	within(t, patience, "a second nginx", func() bool {
		pid := master("nginx.pid")
		return master("nginx.pid.oldbin") == old && pid != 0 && pid != old
	})
	upgraded := master("nginx.pid")
	next, nextChecker := s.program(supervisor, checker)

	signal(old, syscall.SIGQUIT)
	within(t, patience, "the end of the old nginx", ended(old))
	within(t, 5*time.Second, "the end of the old program", func() bool {
		supervisors, checkers := s.processes()
		return slices.Equal(supervisors, []string{next}) && slices.Equal(checkers, []string{nextChecker})
	})
	s.page()

	signal(upgraded, syscall.SIGQUIT)
	within(t, patience, "the end of the new nginx", ended(upgraded))
	s.noProgram("after nginx")
}
