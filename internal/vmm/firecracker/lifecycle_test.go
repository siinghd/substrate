package firecracker

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/vmm"
)

func pidOf(t *testing.T, m *machine) int {
	t.Helper()
	pid, ok := m.VMMpid()
	if !ok || pid <= 1 {
		t.Fatalf("VMMpid = %d, %v", pid, ok)
	}
	return pid
}

func sigkill(t *testing.T, pid int) {
	t.Helper()
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
}

func supervisors() int {
	buf := make([]byte, 1<<20)
	return strings.Count(string(buf[:runtime.Stack(buf, true)]), "(*machine).supervise(")
}

// TestDoneFiresWhenVMMDiesUnexpectedly: otherwise a crashed microVM stays "live"
// for ever and is never restarted. The test relies on the one supervisor Create
// starts; it used to start a second and race with it.
func TestDoneFiresWhenVMMDiesUnexpectedly(t *testing.T) {
	e := newEnv(t)
	e.eventually("machines of earlier tests to end", func() bool { return supervisors() == 0 })
	m := e.create("sb_crash00000001")
	run(t, m, "true") // time for the goroutine to get going
	e.eventually("a supervisor", func() bool { return supervisors() > 0 })
	if n := supervisors(); n != 1 {
		t.Errorf("%d supervisors, want 1", n)
	}
	sigkill(t, pidOf(t, m))
	e.eventually("Done after the vmm died", func() bool { return isDone(m) })
	if _, ok := m.VMMpid(); ok {
		t.Error("VMMpid still reports a dead vmm")
	}
	if _, err := m.Pause(context.Background(), ""); !errors.Is(err, vmm.ErrMachineGone) {
		t.Errorf("Pause = %v, want ErrMachineGone", err)
	}
	e.eventually("supervisor to end", func() bool { return supervisors() == 0 })
	if e.d.isLive(m.ID()) {
		t.Error("the driver still lists the machine")
	}
}

// TestKillWaitsForTheVMM covers F79: when Kill returns, the disk is free.
func TestKillWaitsForTheVMM(t *testing.T) {
	e := newEnv(t)
	m := e.create("sb_kill000000001")
	if err := m.Kill(); err != nil {
		t.Fatal(err)
	}
	if n := e.vmmCount(m.ID()); n != 0 {
		t.Fatalf("Kill returned with %d vmm processes running", n)
	}
	if !isDone(m) {
		t.Error("Done is still open")
	}
	if err := m.Kill(); err != nil {
		t.Errorf("a second Kill = %v", err)
	}
}

// TestFailedKillKeepsTheMachineLive: reporting a VMM as gone when it is not lets
// a replacement open the same disk.
func TestFailedKillKeepsTheMachineLive(t *testing.T) {
	e := newEnv(t)
	m := &machine{drv: e.d, spec: e.spec("sb_stuck00000001"), proc: unkillable(), log: e.d.log, done: make(chan struct{})}
	if err := m.Kill(); err == nil {
		t.Error("Kill reported success for a vmm it could not signal")
	}
	if isDone(m) {
		t.Error("Done fired although the vmm is running")
	}
}

// TestKillObservesTheExit: sending the signal is not enough. The exit has to be
// seen, or the next VMM can open a disk that is still being written.
func TestKillObservesTheExit(t *testing.T) {
	dir := t.TempDir()
	p, err := openVMMProc(startStranger(t, dir).Process.Pid, "cwd", dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.kill(); err != nil {
		t.Fatal(err)
	}
	if !p.gone {
		t.Error("kill returned without having seen the process exit")
	}
}

// startStranger runs a process that belongs to no jail.
func startStranger(t *testing.T, dir string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	return cmd
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// TestOnlyThisJailsProcessIsKilled: the pidfile is writable by the VMM and pids
// are reused, so neither may decide what a root daemon sends SIGKILL to.
func TestOnlyThisJailsProcessIsKilled(t *testing.T) {
	e := newEnv(t)
	const id = "sb_stranger00001"
	j := e.jail(id)
	if err := os.MkdirAll(j.root(), 0o700); err != nil {
		t.Fatal(err)
	}
	neighbour := e.jail(id + "x")
	if err := os.MkdirAll(neighbour.root(), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{"host process": t.TempDir(), "jail with a longer name": neighbour.root()} {
		cmd := startStranger(t, dir)
		e.writeFile(j.hostPath(fcPidFileInChroot), strconv.Itoa(cmd.Process.Pid))
		if _, err := openVMMProc(cmd.Process.Pid, "cwd", j.root()); !errors.Is(err, errProcOther) {
			t.Errorf("%s: openVMMProc = %v, want errProcOther", name, err)
		}
		if err := e.d.killJail(j); err != nil {
			t.Fatal(err)
		}
		if !alive(cmd.Process.Pid) {
			t.Errorf("%s: killed", name)
		}
	}
	if err := e.d.Cleanup(context.Background(), id); err != nil {
		t.Fatal(err)
	}
}

// TestLeftoverIsFoundWithoutPidfile: losing the pidfile must not hide a VMM.
func TestLeftoverIsFoundWithoutPidfile(t *testing.T) {
	e := newEnv(t)
	m := e.create("sb_nopidfile0001")
	if err := os.Remove(e.jail(m.ID()).hostPath(fcPidFileInChroot)); err != nil {
		t.Fatal(err)
	}
	if err := e.d.Cleanup(context.Background(), m.ID()); err != nil {
		t.Fatal(err)
	}
	e.eventually("Done", func() bool { return isDone(m) })
}

// TestVMMCannotHideByEndingItsMainThread: /proc/PID/root vanishes with the main
// thread, and a VMM the scan cannot see would keep the disk open.
func TestVMMCannotHideByEndingItsMainThread(t *testing.T) {
	e := newEnv(t)
	j := e.jail("sb_headless00001")
	if err := os.MkdirAll(j.root(), 0o700); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self)
	cmd.Dir = j.root()
	cmd.Env = []string{"FC_FAKE_ROLE=headless"}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	e.eventually("the main thread to end", func() bool {
		_, err := os.Readlink("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/cwd")
		return errors.Is(err, os.ErrNotExist)
	})
	if n := e.vmmCount(j.id); n != 1 {
		t.Fatalf("found %d processes, want 1", n)
	}
	if err := e.d.killJail(j); err != nil {
		t.Fatal(err)
	}
	if n := e.vmmCount(j.id); n != 0 {
		t.Errorf("%d processes left", n)
	}
}

func TestExitedProcessIsNotReused(t *testing.T) {
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := openVMMProc(cmd.Process.Pid, "cwd", t.TempDir()); !errors.Is(err, errProcGone) {
		t.Errorf("err = %v, want errProcGone", err)
	}
}

func TestPidFileRejectsGarbage(t *testing.T) {
	e := newEnv(t)
	j := e.jail("sb_pidfile000001")
	if err := os.MkdirAll(j.root(), 0o700); err != nil {
		t.Fatal(err)
	}
	r, err := j.openRoot()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	p := j.hostPath(fcPidFileInChroot)
	if got := readPidFile(r); got != 0 {
		t.Errorf("missing file: pid = %d", got)
	}
	for in, want := range map[string]int{"4242\n": 4242, "": 0, "abc": 0, "-5": 0, "0": 0, "1": 0, "12 34": 0} {
		e.writeFile(p, in)
		if got := readPidFile(r); got != want {
			t.Errorf("%q: pid = %d, want %d", in, got, want)
		}
	}
	// A FIFO would block a root process for ever.
	os.Remove(p)
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readPidFile(r); got != 0 {
		t.Errorf("fifo: pid = %d", got)
	}
}

func TestCleanupRemovesEverything(t *testing.T) {
	e := newEnv(t)
	const id = "sb_cleanup000001"
	m := e.create(id)
	cgroup := filepath.Join(e.d.host.cgroup, "substrate", "sb-cleanup000001")
	if err := os.MkdirAll(cgroup, 0o755); err != nil {
		t.Fatal(err)
	}
	uid, _, err := readUIDFile(e.jail(id).uidFile())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.d.Cleanup(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{e.jail(id).tree(), cgroup} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s still exists (%v)", p, err)
		}
	}
	e.eventually("Done", func() bool { return isDone(m) })
	if e.d.usedUIDs[uid] {
		t.Error("the uid is still reserved")
	}
	if err := e.d.Cleanup(context.Background(), id); err != nil {
		t.Errorf("cleanup is not idempotent: %v", err)
	}
}

// TestFailedCleanupKeepsTheTree: the tree is the only record that something is
// left, so it must outlive a cgroup that cannot be removed.
func TestFailedCleanupKeepsTheTree(t *testing.T) {
	e := newEnv(t)
	const id = "sb_cleanupfail01"
	e.create(id)
	busy := filepath.Join(e.d.host.cgroup, "substrate", "sb-cleanupfail01", "child")
	if err := os.MkdirAll(busy, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := e.d.Cleanup(context.Background(), id); err == nil {
		t.Fatal("cleanup hid a cgroup it could not remove")
	}
	if _, err := os.Stat(e.disk(id)); err != nil {
		t.Errorf("the tree is gone: %v", err)
	}
}

// TestRestartKeepsTheDisk: Create also runs after a crash. Copying the template
// again then would erase the tenant's work.
func TestRestartKeepsTheDisk(t *testing.T) {
	e := newEnv(t)
	const id = "sb_restart000001"
	sigkill(t, pidOf(t, e.create(id)))
	e.writeFile(e.disk(id), "TENANT DATA")
	e.restartNoded()
	e.create(id)
	if got := e.readFile(e.disk(id)); got != "TENANT DATA" {
		t.Fatalf("disk = %q", got)
	}
	if got := e.readFile(filepath.Join(e.tmpl, "rootfs.ext4")); got != "PRISTINE-TEMPLATE" {
		t.Fatalf("template = %q", got)
	}
	// A disk that went missing is reported, never replaced by an empty one.
	if err := e.d.killJail(e.jail(id)); err != nil {
		t.Fatal(err)
	}
	os.Remove(e.disk(id))
	if _, err := e.d.Create(context.Background(), e.spec(id)); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("err = %v, want the missing disk reported", err)
	}
}

// TestHalfCopiedDiskIsReplaced: a disk without its marker was never complete.
func TestHalfCopiedDiskIsReplaced(t *testing.T) {
	e := newEnv(t)
	const id = "sb_halfcopied001"
	if err := os.MkdirAll(filepath.Dir(e.disk(id)), 0o700); err != nil {
		t.Fatal(err)
	}
	e.writeFile(e.disk(id), "PRIS")
	e.create(id)
	if got := e.readFile(e.disk(id)); got != "PRISTINE-TEMPLATE" {
		t.Fatalf("disk = %q", got)
	}
}

// TestSessionReconnects covers F86: a dropped connection to a healthy guest is
// repaired in place.
func TestSessionReconnects(t *testing.T) {
	e := newEnv(t)
	m := e.create("sb_reconnect0001")
	pid := pidOf(t, m)
	old := m.session()
	stop := e.inject("drop-guest")
	<-old.Done()
	stop()
	e.eventually("a new session", func() bool {
		s := m.session()
		select {
		case <-s.Done():
			return false
		default:
			return s != old
		}
	})
	if out := run(t, m, "echo back"); out != "back" {
		t.Errorf("exec = %q", out)
	}
	if pidOf(t, m) != pid || isDone(m) {
		t.Error("the vmm was replaced")
	}
}

// TestDeadAgentEndsTheMachine: a sandbox nobody can talk to must not report
// running for ever; stopping it lets the reconciler restart it.
func TestDeadAgentEndsTheMachine(t *testing.T) {
	e := newEnv(t)
	e.d.reconnectWindow = 200 * time.Millisecond
	m := e.create("sb_deadagent0001")
	e.inject("guest-down")
	m.session().Close()
	e.eventually("Done", func() bool { return isDone(m) })
	if n := e.vmmCount(m.ID()); n != 0 {
		t.Errorf("%d vmm processes left", n)
	}
}

func TestRecoverTakesOverRunningVMMs(t *testing.T) {
	e := newEnv(t)
	healthy, frozen := e.create("sb_recover000001"), e.create("sb_recover000002")
	unknown := e.create("sb_recover000003")
	pid := pidOf(t, healthy)
	// noded died in the middle of pausing this one.
	if err := frozen.cli.PatchVM(context.Background(), VMState{State: "Paused"}); err != nil {
		t.Fatal(err)
	}
	e.restartNoded()

	ms, err := e.d.Recover(context.Background(), map[string]bool{healthy.ID(): true, frozen.ID(): true})
	if err != nil || len(ms) != 2 {
		t.Fatalf("Recover = %d machines, %v", len(ms), err)
	}
	for _, vm := range ms {
		m := vm.(*machine)
		if out := run(t, m, "echo ok"); out != "ok" {
			t.Errorf("%s: exec = %q", m.ID(), out)
		}
		if s := e.vmState(m); s != "Running" {
			t.Errorf("%s: state = %s", m.ID(), s)
		}
		if m.ID() == healthy.ID() && pidOf(t, m) != pid {
			t.Error("the healthy vmm was replaced")
		}
		if m.spec.Template.MemMiB != 512 || m.spec.Template.VCPUs != 2 {
			t.Errorf("size = %+v", m.spec.Template)
		}
	}
	// Sweep leaves what was taken over alone, and removes what nobody knows.
	if err := e.d.Sweep(context.Background(), map[string]bool{healthy.ID(): true, frozen.ID(): true}); err != nil {
		t.Fatal(err)
	}
	if e.vmmCount(healthy.ID()) != 1 || e.vmmCount(unknown.ID()) != 0 {
		t.Error("sweep stopped an adopted vmm, or missed an unknown one")
	}
}

func TestRecoverStopsUnreachableVMMs(t *testing.T) {
	e := newEnv(t)
	m := e.create("sb_unreachable01")
	e.inject("guest-down")
	e.restartNoded()
	ms, err := e.d.Recover(context.Background(), map[string]bool{m.ID(): true})
	if err != nil || len(ms) != 0 {
		t.Fatalf("Recover = %d machines, %v", len(ms), err)
	}
	if e.vmmCount(m.ID()) != 0 {
		t.Error("an unreachable vmm was left running; a restart would share its disk")
	}
	if _, err := os.Stat(e.disk(m.ID())); err != nil {
		t.Errorf("disk: %v", err)
	}
}

// TestCancelledRecoverStopsNothing: shutting noded down says nothing about the
// guests.
func TestCancelledRecoverStopsNothing(t *testing.T) {
	e := newEnv(t)
	m := e.create("sb_recovercancel")
	if !ids.ValidSandboxID(m.ID()) {
		t.Fatal("bad test id")
	}
	e.restartNoded()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := e.d.Recover(ctx, map[string]bool{m.ID(): true}); err == nil {
		t.Error("cancellation was not reported")
	}
	if e.vmmCount(m.ID()) != 1 {
		t.Error("the vmm was stopped")
	}
}

// TestSweep covers F85.
func TestSweep(t *testing.T) {
	e := newEnv(t)
	const paused, orphan, gone = "sb_sweep0000001p", "sb_sweep0000002o", "sb_sweep0000003g"
	ref := e.pause(e.create(paused))
	e.create(orphan) // the store calls it running, but noded crashed
	e.create(gone)   // destroyed in the store
	foreign := filepath.Join(e.base, "lost+found")
	if err := os.Mkdir(foreign, 0o700); err != nil {
		t.Fatal(err)
	}
	e.restartNoded()

	if err := e.d.Sweep(context.Background(), nil); err == nil {
		t.Fatal("a nil keep set would have deleted every sandbox")
	}
	for _, id := range []string{paused, orphan, gone} {
		if _, err := os.Stat(e.disk(id)); err != nil {
			t.Fatalf("the refused sweep deleted something: %v", err)
		}
	}
	if err := e.d.Sweep(context.Background(), map[string]bool{paused: true, orphan: true}); err != nil {
		t.Fatal(err)
	}
	if n := e.vmmCount(orphan); n != 0 {
		t.Errorf("%d vmms nobody owns still run", n)
	}
	if _, err := os.Stat(e.disk(orphan)); err != nil {
		t.Errorf("a kept sandbox lost its disk: %v", err)
	}
	if _, err := os.Stat(e.jail(gone).tree()); !os.IsNotExist(err) {
		t.Errorf("an unknown sandbox was kept (%v)", err)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Errorf("a directory that is no sandbox was removed: %v", err)
	}
	e.mustRestore(paused, ref)
}

// TestCancelledCreateLeavesNothingRunning: a caller who hangs up leaves no VMM.
func TestCancelledCreateLeavesNothingRunning(t *testing.T) {
	e := newEnv(t)
	e.inject("guest-down")
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		waitWhile(func() bool {
			b, err := os.ReadFile(filepath.Join(e.ctl, "calls"))
			return err != nil || !strings.Contains(string(b), "/actions")
		})
		cancel()
	}()
	const id = "sb_cancelled0001"
	if _, err := e.d.Create(ctx, e.spec(id)); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
	if n := e.vmmCount(id); n != 0 {
		t.Errorf("%d vmm processes left", n)
	}
	if !slices.Contains(e.callKeys(), "PUT /actions") {
		t.Error("the test cancelled too early to prove anything")
	}
}
