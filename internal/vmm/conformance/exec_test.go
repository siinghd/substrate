package conformance

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/proto"
	"github.com/substrate-sh/substrate/internal/vmm"
)

func itoa(n int) string { return strconv.Itoa(n) }

var killed = vmm.ExitInfo{Code: 137, Killed: true}

func TestHandshake(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		h, err := a.session().Hello(time.Second)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"exec", "fs", "pty", "reseed", proto.FeatureStdinClose, proto.FeatureStdinFlow} {
			if !h.Has(f) {
				t.Errorf("feature %q is not advertised: %v", f, h.Features)
			}
		}
		if h.Version == "" || h.BootID == "" {
			t.Errorf("incomplete hello: %+v", h)
		}
	})
}

func TestExitCodes(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		s := a.session()
		startSh(t, s, "exit 3").wantExit(10*time.Second, vmm.ExitInfo{Code: 3})
		startSh(t, s, "kill -TERM $$").wantExit(10*time.Second, vmm.ExitInfo{Code: 143, Killed: true})

		out := startExec(t, s, vmm.ExecSpec{Argv: []string{"/no/such/program"}}).
			wantExit(10*time.Second, vmm.ExitInfo{Code: 126})
		if out != "spawn failed: no such file or directory\n" {
			t.Errorf("spawn failure reported as %q", out)
		}
		startExec(t, s, vmm.ExecSpec{Argv: []string{"true"}, Cwd: "/no/such/dir"}).
			wantExit(10*time.Second, vmm.ExitInfo{Code: 126})
		startExec(t, s, vmm.ExecSpec{}).wantExit(10*time.Second, vmm.ExitInfo{Code: 125})
	})
}

func TestEnvironment(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		s := a.session()
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "mytool"), []byte("#!/bin/sh\necho found\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		// The umask is the agent's own choice; `start` gave it 077.
		got := startExec(t, s, vmm.ExecSpec{
			Argv: []string{"sh", "-c", `echo "$HOME $TERM $X $(pwd) $(umask)"`},
			Cwd:  dir, Env: map[string]string{"X": "1"},
		}).wantExit(10*time.Second, vmm.ExitInfo{})
		real, _ := filepath.EvalSymlinks(dir)
		if want := "/root dumb 1 " + real + " 0022\n"; got != want {
			t.Errorf("environment = %q, want %q", got, want)
		}
		// The program is searched in the PATH it will run with.
		got = startExec(t, s, vmm.ExecSpec{Argv: []string{"mytool"}, Env: map[string]string{"PATH": dir + ":/usr/bin:/bin"}}).
			wantExit(10*time.Second, vmm.ExitInfo{})
		if got != "found\n" {
			t.Errorf("PATH lookup: %q", got)
		}
	})
}

// TestOutputIsComplete: all output precedes the exit, also when the consumer is
// slower than the grace period that ends a drain.
func TestOutputIsComplete(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		s := a.session()
		h, err := s.Exec(t.Context(), vmm.ExecSpec{Argv: []string{"sh", "-c", "head -c 5000000 /dev/zero; echo err >&2"}})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Second) // everything downstream fills up meanwhile
		var total int
		buf := make([]byte, 64<<10)
		for err == nil {
			var n int
			n, err = h.Stdout.Read(buf)
			total += n
		}
		if total != 5000000+len("err\n") {
			t.Errorf("got %d bytes of output", total)
		}
		if ei := <-h.ExitCh; ei.Code != 0 {
			t.Errorf("exit %+v", ei)
		}
	})
}

// TestBackgroundProcess: a process left behind holds the exec's pipes open. The
// exec must still end, and the process must survive writing to them.
func TestBackgroundProcess(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		s := a.session()
		marker := filepath.Join(t.TempDir(), "done")
		start := time.Now()
		out := startSh(t, s, `(sleep 4; echo late; echo late; echo ok >`+marker+`) & echo started`).
			wantExit(20*time.Second, vmm.ExitInfo{})
		if out != "started\n" {
			t.Errorf("output %q", out)
		}
		if d := time.Since(start); d > 3500*time.Millisecond {
			t.Errorf("exec ended only after %s", d)
		}
		eventually(t, 15*time.Second, "the background process finishes", func() bool {
			b, _ := os.ReadFile(marker)
			return string(b) == "ok\n"
		})
	})
}

func TestSignals(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		s := a.session()
		r := startSh(t, s, `trap 'echo got; exit 5' USR2; echo ready; while :; do sleep 0.05; done`)
		time.Sleep(500 * time.Millisecond)
		if err := r.Signal("SIGUSR2"); err != nil {
			t.Fatal(err)
		}
		if out := r.wantExit(10*time.Second, vmm.ExitInfo{Code: 5}); !strings.Contains(out, "got\n") {
			t.Errorf("output %q", out)
		}

		// The whole process group is signalled, not only its leader.
		pidfile := filepath.Join(t.TempDir(), "pid")
		r = startSh(t, s, `sleep 300 & echo $! >`+pidfile+`; wait`)
		child := waitPid(t, pidfile)
		if err := r.Signal("KILL"); err != nil {
			t.Fatal(err)
		}
		r.wantExit(10*time.Second, killed)
		eventually(t, 5*time.Second, "the child dies too", func() bool { return !alive(child) })
		if err := r.Signal("KILL"); err == nil {
			t.Error("signalling a finished exec reported success")
		}
	})
}

func waitPid(t *testing.T, file string) int {
	t.Helper()
	var pid int
	eventually(t, 10*time.Second, "a pid in "+file, func() bool {
		b, _ := os.ReadFile(file)
		pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		return pid > 0
	})
	return pid
}

// TestStdinEOF: guestd took the FIN for a vanished host and killed the command.
func TestStdinEOF(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		s := a.session()
		r := startSh(t, s, "wc -c; sleep 0.5; exit 7")
		must(t, r.WriteStdin([]byte("12345")))
		must(t, r.WriteStdin(nil))
		if out := r.wantExit(10*time.Second, vmm.ExitInfo{Code: 7}); strings.TrimSpace(out) != "5" {
			t.Errorf("wc saw %q", out)
		}
		r = startSh(t, s, "cat; sleep 60")
		must(t, r.WriteStdin(nil))
		if err := r.WriteStdin([]byte("x")); !errors.Is(err, vmm.ErrStdinClosed) {
			t.Errorf("write after close: %v", err)
		}
		must(t, r.Signal("KILL"))
		r.wantExit(5*time.Second, killed)
	})
}

// TestKillAfterStdinEOF: the shim forgot the stream on FIN, so the KILL was
// dropped and reported as delivered.
func TestKillAfterStdinEOF(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		r := startSh(t, a.session(), "cat >/dev/null; sleep 60")
		must(t, r.WriteStdin(nil))
		time.Sleep(300 * time.Millisecond)
		must(t, r.Signal("KILL"))
		r.wantExit(3*time.Second, killed)
	})
}

// TestUnreadStdin: a process that does not read its input blocked the agent, so
// it could not be killed and every other request to the sandbox hung.
func TestUnreadStdin(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		s := a.session()
		r := startSh(t, s, "sleep 60")
		var sent int
		var err error
		for chunk := make([]byte, 10_000); err == nil && sent < 4*proto.StdinWindow; {
			if err = r.WriteStdin(chunk); err == nil {
				sent += len(chunk)
			}
		}
		if !errors.Is(err, vmm.ErrStdinFull) {
			t.Fatalf("after %d unread bytes: %v, want ErrStdinFull", sent, err)
		}
		if err := r.WriteStdin(make([]byte, proto.StdinWindow+1)); !errors.Is(err, vmm.ErrStdinTooLarge) {
			t.Errorf("oversized write: %v", err)
		}
		start := time.Now()
		if _, err := s.Fs().List(t.Context(), "/"); err != nil || time.Since(start) > 3*time.Second {
			t.Errorf("unrelated request: %v after %s", err, time.Since(start))
		}
		must(t, r.Signal("KILL"))
		r.wantExit(3*time.Second, killed)
	})
}

// TestStdinFlow: input beyond the window gets through as the process reads.
func TestStdinFlow(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		r := startSh(t, a.session(), "sleep 0.3; md5sum; wc -c")
		data := bytes.Repeat([]byte("0123456789abcdef"), 200_000) // 3.2 MB
		for rest := data; len(rest) > 0; {
			n := min(len(rest), 300_000)
			err := r.WriteStdin(rest[:n])
			if errors.Is(err, vmm.ErrStdinFull) {
				time.Sleep(5 * time.Millisecond)
				continue
			}
			must(t, err)
			rest = rest[n:]
		}
		must(t, r.WriteStdin(nil))
		out := r.wantExit(20*time.Second, vmm.ExitInfo{})
		if want := md5hex(data); !strings.HasPrefix(out, want) {
			t.Errorf("md5sum %q, want %s", out, want)
		}
	})
}

func TestStdinClosedByProcess(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		r := startSh(t, a.session(), "exec 0<&-; sleep 60")
		eventually(t, 10*time.Second, "writes fail with ErrStdinClosed", func() bool {
			return errors.Is(r.WriteStdin([]byte("x")), vmm.ErrStdinClosed)
		})
		must(t, r.Signal("KILL"))
		r.wantExit(5*time.Second, killed)
	})
}

func TestTerminal(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		s := a.session()
		tty := func(script string) *run {
			return startExec(t, s, vmm.ExecSpec{Argv: []string{"sh", "-c", script}, TTY: true, Rows: 24, Cols: 80})
		}
		start := time.Now()
		if out := tty(`stty size; echo $TERM; tty >/dev/null && echo tty`).wantExit(10*time.Second, vmm.ExitInfo{}); out != "24 80\r\nxterm-256color\r\ntty\r\n" {
			t.Errorf("output %q", out)
		}
		// guestd kept the slave open, so every tty exec took 2s longer.
		if d := time.Since(start); d > 1900*time.Millisecond {
			t.Errorf("a tty exec took %s", d)
		}

		r := tty(`trap 'stty size; exit 0' WINCH; while :; do sleep 0.05; done`)
		time.Sleep(500 * time.Millisecond)
		must(t, r.Resize(50, 132))
		if out := r.wantExit(10*time.Second, vmm.ExitInfo{}); !strings.Contains(out, "50 132") {
			t.Errorf("after resize: %q", out)
		}

		// Closing stdin types ^D, once or twice depending on the line.
		for _, in := range []string{"", "line\n", "partial"} {
			r := tty("stty -echo; cat; echo end")
			time.Sleep(300 * time.Millisecond)
			if in != "" {
				must(t, r.WriteStdin([]byte(in)))
			}
			must(t, r.WriteStdin(nil))
			if out := r.wantExit(10*time.Second, vmm.ExitInfo{}); !strings.HasSuffix(out, "end\r\n") {
				t.Errorf("stdin %q: output %q", in, out)
			}
		}
		// ^C reaches the foreground process like on a real terminal.
		r = tty("exec sleep 60")
		time.Sleep(300 * time.Millisecond)
		must(t, r.WriteStdin([]byte{3}))
		r.wantExit(10*time.Second, vmm.ExitInfo{Code: 130, Killed: true})
	})
}

// TestNoLeaks: guestd leaked 3 descriptors per exec, and stopped working after
// about 330.
func TestNoLeaks(t *testing.T) {
	runs := 500
	if testing.Short() {
		runs = 100
	}
	eachAgent(t, func(t *testing.T, a *running) {
		s := a.session()
		count := func(what string) int {
			e, err := os.ReadDir("/proc/" + itoa(a.cmd.Process.Pid) + "/" + what)
			if err != nil {
				t.Fatal(err)
			}
			return len(e)
		}
		one := func(i int) {
			spec := vmm.ExecSpec{Argv: []string{"true"}, TTY: i%10 == 0, Rows: 24, Cols: 80}
			startExec(t, s, spec).wantExit(20*time.Second, vmm.ExitInfo{})
		}
		for i := range 20 {
			one(i)
		}
		time.Sleep(300 * time.Millisecond)
		fds, threads := count("fd"), count("task")
		for i := range runs {
			one(i)
		}
		// Teardown finishes just after the exit is reported.
		eventually(t, 10*time.Second, "descriptors and threads return to the baseline", func() bool {
			// Go keeps idle threads around, a handful at most.
			return count("fd") <= fds+3 && count("task") <= threads+15
		})
	})
}

// TestReconnect: execs die with their connection, the agent does not.
func TestReconnect(t *testing.T) {
	eachAgent(t, func(t *testing.T, a *running) {
		pidfile := filepath.Join(t.TempDir(), "pid")
		first := a.session()
		startSh(t, first, "echo $$ >"+pidfile+"; exec sleep 300")
		pid := waitPid(t, pidfile)

		// The host dials again before the agent has noticed that the old
		// connection is dead.
		second := a.session()
		if out := sh(t, second, "echo hi"); out != "hi\n" {
			t.Fatalf("second connection: %q", out)
		}
		if !alive(pid) {
			t.Fatal("a new connection killed another one's exec")
		}
		first.Close()
		eventually(t, 5*time.Second, "the exec dies with its connection", func() bool { return !alive(pid) })
		sh(t, second, "true")
		sh(t, a.session(), "true")
	})
}
