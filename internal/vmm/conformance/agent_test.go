// Package conformance runs one suite against both guest agents. The Go shim and
// guestd are written separately and had drifted apart on end of input, signals,
// port filtering, file modes and more; a sandbox must behave the same on every
// tier.
//
// The shim is built from source. guestd is a Rust binary, so its path comes from
// SUBSTRATE_GUESTD_BIN (see `make guest-conformance` or docs/protocol.md), and its half
// is skipped without it. Each agent runs directly on this machine, unprivileged
// and without a guest kernel.
package conformance

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/vmm"
)

var shimBin string

func TestMain(m *testing.M) {
	os.Exit(func() int {
		dir, err := os.MkdirTemp("", "conformance-")
		if err != nil {
			panic(err)
		}
		defer os.RemoveAll(dir)
		shimBin = filepath.Join(dir, "shim")
		build := exec.Command("go", "build", "-o", shimBin, "github.com/substrate-sh/substrate/cmd/shim")
		if out, err := build.CombinedOutput(); err != nil {
			panic("build shim: " + err.Error() + "\n" + string(out))
		}
		return m.Run()
	}())
}

// agent starts agent processes of one implementation.
type agent struct {
	name string
	// args for an agent that serves the real filesystem, and for one whose
	// identity files live under dir.
	args     func(sock string) []string
	identity func(sock, dir string) []string
	bin      func() string
}

var agents = []agent{
	{
		name:     "shim",
		bin:      func() string { return shimBin },
		args:     func(sock string) []string { return []string{"--unix", sock, "--root", "/"} },
		identity: func(sock, dir string) []string { return []string{"--unix", sock, "--root", dir} },
	},
	{
		name: "guestd",
		bin:  func() string { return os.Getenv("SUBSTRATE_GUESTD_BIN") },
		// --root keeps guestd away from this machine's clock and RNG; its file
		// operations use real paths either way.
		args:     func(sock string) []string { return []string{"--unix", sock, "--root", filepath.Dir(sock)} },
		identity: func(sock, dir string) []string { return []string{"--unix", sock, "--root", dir} },
	},
}

// eachAgent runs f once per agent, against a fresh process.
func eachAgent(t *testing.T, f func(t *testing.T, a *running)) {
	t.Helper()
	for _, ag := range agents {
		t.Run(ag.name, func(t *testing.T) {
			if ag.bin() == "" {
				t.Skip("SUBSTRATE_GUESTD_BIN is not set")
			}
			sock := filepath.Join(t.TempDir(), "a.sock")
			f(t, start(t, ag.bin(), sock, ag.args(sock)))
		})
	}
}

// running is one live agent process.
type running struct {
	t    *testing.T
	sock string
	cmd  *exec.Cmd
}

func start(t *testing.T, bin, sock string, args []string) *running {
	t.Helper()
	// Started with a hostile umask: the agent must not pass it on.
	cmd := exec.Command("sh", append([]string{"-c", `umask 077; exec "$0" "$@"`, bin}, args...)...)
	cmd.Dir = "/"
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	return &running{t: t, sock: sock, cmd: cmd}
}

func (a *running) dial() net.Conn {
	a.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		c, err := net.Dial("unix", a.sock)
		if err == nil {
			a.t.Cleanup(func() { c.Close() })
			return c
		}
		if time.Now().After(deadline) {
			a.t.Fatalf("agent never listened: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (a *running) session() *vmm.GuestSession {
	a.t.Helper()
	s := vmm.NewGuestSession(a.dial())
	a.t.Cleanup(func() { s.Close() })
	if _, err := s.Hello(10 * time.Second); err != nil {
		a.t.Fatal(err)
	}
	return s
}

// run is a started exec whose output is being collected.
type run struct {
	*vmm.ExecHandle
	t   *testing.T
	out chan []byte
}

func startExec(t *testing.T, s *vmm.GuestSession, spec vmm.ExecSpec) *run {
	t.Helper()
	h, err := s.Exec(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	r := &run{ExecHandle: h, t: t, out: make(chan []byte, 1)}
	go func() {
		b, _ := io.ReadAll(h.Stdout)
		r.out <- b
	}()
	return r
}

func startSh(t *testing.T, s *vmm.GuestSession, script string) *run {
	t.Helper()
	return startExec(t, s, vmm.ExecSpec{Argv: []string{"sh", "-c", script}})
}

// wait returns the exit and all output, or fails the test after d.
func (r *run) wait(d time.Duration) (vmm.ExitInfo, string) {
	r.t.Helper()
	select {
	case ei := <-r.ExitCh:
		return ei, string(<-r.out)
	case <-time.After(d):
		r.t.Fatalf("no exit within %s", d)
		return vmm.ExitInfo{}, ""
	}
}

func (r *run) wantExit(d time.Duration, want vmm.ExitInfo) string {
	r.t.Helper()
	ei, out := r.wait(d)
	if ei != want {
		r.t.Fatalf("exit = %+v, want %+v (output %q)", ei, want, clip(out))
	}
	return out
}

func clip(s string) string { return s[:min(len(s), 300)] }

func sh(t *testing.T, s *vmm.GuestSession, script string) string {
	t.Helper()
	return startSh(t, s, script).wantExit(20*time.Second, vmm.ExitInfo{})
}

func eventually(t *testing.T, d time.Duration, what string, ok func() bool) {
	t.Helper()
	if !vmm.WaitFor(d, 20*time.Millisecond, ok) {
		t.Fatalf("not within %s: %s", d, what)
	}
}

func alive(pid int) bool {
	stat, err := os.ReadFile("/proc/" + itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	fields := bytes.Fields(stat[bytes.LastIndexByte(stat, ')')+1:])
	return len(fields) > 0 && string(fields[0]) != "Z"
}
