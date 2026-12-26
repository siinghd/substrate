package process

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/pathguard"
	"github.com/substrate-sh/substrate/internal/vmm"
)

func gone(pid int) bool {
	stat, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return true
	}
	_, rest, _ := strings.Cut(string(stat), ") ")
	return strings.HasPrefix(rest, "Z")
}

func waitGone(t *testing.T, what string, pid int) {
	t.Helper()
	if !vmm.WaitFor(10*time.Second, 20*time.Millisecond, func() bool { return gone(pid) }) {
		syscall.Kill(pid, syscall.SIGKILL) // do not leak what the test caught leaking
		t.Errorf("%s (pid %d) outlived its owner", what, pid)
	}
}

func readPid(t *testing.T, file string) int {
	t.Helper()
	var pid int
	if !vmm.WaitFor(10*time.Second, 10*time.Millisecond, func() bool {
		b, _ := os.ReadFile(file)
		pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		return pid > 0
	}) {
		t.Fatalf("no pid in %s", file)
	}
	return pid
}

// startSleepers leaves one process inside a running exec and one that has
// detached itself from an exec that already ended.
func startSleepers(t *testing.T, m vmm.Machine) map[string]int {
	t.Helper()
	dir := workdirOf(m)
	for _, script := range []string{
		"echo $$ >running.pid; exec sleep 300",
		"setsid sh -c 'echo $$ >detached.pid; exec sleep 300' >/dev/null 2>&1 &",
	} {
		if _, err := m.Exec(context.Background(), vmm.ExecSpec{Argv: []string{"sh", "-c", script}}); err != nil {
			t.Fatal(err)
		}
	}
	return map[string]int{
		"a running exec":      readPid(t, filepath.Join(dir, "running.pid")),
		"a detached process":  readPid(t, filepath.Join(dir, "detached.pid")),
		"the substrate-shim ": m.(*machine).shim.Process.Pid,
	}
}

// TestKillLeavesNothingRunning: every exec has a process group of its own, so
// killing the shim's group left them all behind.
func TestKillLeavesNothingRunning(t *testing.T) {
	m := startTestMachine(t)
	pids := startSleepers(t, m)
	if err := m.Kill(); err != nil {
		t.Fatal(err)
	}
	for what, pid := range pids {
		waitGone(t, what, pid)
	}
}

const ownerDirEnv = "SUBSTRATE_TEST_OWNER_DIR"

// TestOwnerHelper is not a test: it is the node agent that
// TestShimDiesWithItsOwner kills.
func TestOwnerHelper(t *testing.T) {
	dir := os.Getenv(ownerDirEnv)
	if dir == "" {
		t.Skip("helper process")
	}
	m, err := NewDriver(filepath.Join(dir, "shim-test-bin")).
		Create(context.Background(), vmm.Spec{ID: "sb_owner", WorkDir: filepath.Join(dir, "w")})
	if err != nil {
		t.Fatal(err)
	}
	startSleepers(t, m)
	pid := strconv.Itoa(m.(*machine).shim.Process.Pid)
	if err := os.WriteFile(filepath.Join(dir, "shim.pid"), []byte(pid), 0o644); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Minute)
}

// TestShimDiesWithItsOwner: shims, and what ran in them, stayed behind for good
// whenever the node agent or a test binary ended without calling Kill.
func TestShimDiesWithItsOwner(t *testing.T) {
	dir := t.TempDir()
	buildShimBinary(t, dir)
	owner := exec.Command(os.Args[0], "-test.run=^TestOwnerHelper$")
	owner.Env = append(os.Environ(), ownerDirEnv+"="+dir)
	if err := owner.Start(); err != nil {
		t.Fatal(err)
	}
	pids := map[string]int{
		"the shim":           readPid(t, filepath.Join(dir, "shim.pid")),
		"a running exec":     readPid(t, filepath.Join(dir, "w/running.pid")),
		"a detached process": readPid(t, filepath.Join(dir, "w/detached.pid")),
	}
	owner.Process.Kill() // SIGKILL: the owner gets no chance to clean up
	owner.Wait()
	for what, pid := range pids {
		waitGone(t, what, pid)
	}
}

// TestDroppedSessionReconnects: after a missed heartbeat every call failed with
// "mux closed" while the sandbox still counted as running.
func TestDroppedSessionReconnects(t *testing.T) {
	m := startTestMachine(t).(*machine)
	if err := m.Fs().Write(t.Context(), "/kept", []byte("x"), false); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		old := m.session()
		old.Close()
		if !vmm.WaitFor(10*time.Second, 5*time.Millisecond, func() bool { return m.session() != old }) {
			t.Fatal("the session was never replaced")
		}
		if b, err := m.Fs().Read(t.Context(), "/kept", 0, 0); err != nil || string(b) != "x" {
			t.Fatalf("after reconnecting: %q, %v", b, err)
		}
		h, err := m.Exec(t.Context(), vmm.ExecSpec{Argv: []string{"true"}})
		if err != nil {
			t.Fatal(err)
		}
		if ei := <-h.ExitCh; ei.Code != 0 {
			t.Fatalf("exec after reconnecting: %+v", ei)
		}
	}
	select {
	case <-m.Done():
		t.Fatal("Done closed although the sandbox is fine")
	default:
	}
}

// TestDeadShimClosesDone: reconnecting must not hide a sandbox that is gone.
func TestDeadShimClosesDone(t *testing.T) {
	m := startTestMachine(t).(*machine)
	m.shim.Process.Kill()
	select {
	case <-m.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done did not close after the shim died")
	}
}

func TestTemplateRootfsIsConfined(t *testing.T) {
	outside := t.TempDir()
	root := t.TempDir()
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	for name, d := range map[string]*Driver{
		"no roots": NewDriver("/bin/false"),
		"a link":   NewDriver("/bin/false", WithTemplateRoots(root)),
	} {
		_, err := d.Create(t.Context(), vmm.Spec{ID: "sb_x", WorkDir: t.TempDir(), Template: vmm.TemplateSpec{RootfsPath: link}})
		if !errors.Is(err, pathguard.ErrOutsideRoots) {
			t.Errorf("%s: %v, want ErrOutsideRoots", name, err)
		}
	}
}

func TestReady(t *testing.T) {
	if err := NewDriver("/bin/true").Ready(t.Context()); err != nil {
		t.Error(err)
	}
	if err := NewDriver("/no/such/shim").Ready(t.Context()); err == nil {
		t.Error("ready without an agent binary")
	}
}
