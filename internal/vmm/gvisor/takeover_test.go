package gvisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/substrate-sh/substrate/internal/vmm"
)

// crash leaves the sandbox as a killed noded would, and makes f the next noded.
func (f *fixture) crash(m *machine) {
	f.t.Helper()
	m.markKilled() // so that nothing of the old process acts any more
	m.teardownMu.Lock()
	m.tornDown = true
	m.teardownMu.Unlock()
	m.ln.(*net.UnixListener).SetUnlinkOnClose(false)
	m.ln.Close()
	m.session().Close()

	old := f.Driver
	f.Driver = NewDriver(old.cfg)
	f.cg.root = old.cg.root
	f.mountSock, f.unmountSock, f.openSock = old.mountSock, old.unmountSock, old.openSock
	f.disks = old.disks
	f.reacceptWindow, f.reacceptPoll, f.adoptWait = old.reacceptWindow, old.reacceptPoll, 5*time.Second
}

var knownTest = map[string]bool{testID: true}

// redial is the agent of a running sandbox, looking for its host until stop.
func (f *fixture) redial(token string) (stop context.CancelFunc) {
	sock := filepath.Join(f.sockPath(testID), agentSock)
	ctx, stop := context.WithCancel(context.Background())
	f.t.Cleanup(stop)
	go func() {
		for ctx.Err() == nil {
			if conn, err := net.Dial("unix", sock); err == nil {
				serveAgent(conn, token)
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}()
	return stop
}

func (f *fixture) takeOver(token string) *machine {
	f.t.Helper()
	f.redial(token)
	ms, err := f.Recover(context.Background(), knownTest)
	must(f.t, err)
	if len(ms) != 1 {
		f.t.Fatalf("took over %d sandboxes, want 1", len(ms))
	}
	f.t.Cleanup(func() { _ = ms[0].Kill() })
	return ms[0].(*machine)
}

func TestTakeOverAfterACrash(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	pid, _ := m.VMMpid()
	fi, err := os.Stat(f.livePath(testID))
	must(t, err)
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("the record with the token has mode %v", fi.Mode())
	}

	// Twice: a machine that was taken over has to survive the next crash too.
	for range 2 {
		f.crash(m)
		next := f.takeOver(m.token)
		if got, ok := next.VMMpid(); !ok || got != pid {
			t.Errorf("VMMpid = %d, %v, want %d", got, ok, pid)
		}
		if p, ok := next.CgroupPath(); !ok || p != f.cg.leaf(testID) {
			t.Errorf("CgroupPath = %q, %v", p, ok)
		}
		if next.limits.memoryBytes != m.limits.memoryBytes || next.limits.cpuQuotaUS != m.limits.cpuQuotaUS || next.versions != m.versions || next.WorkDir() != m.WorkDir() {
			t.Errorf("took over %+v, was %+v", next, m)
		}
		sock, err := os.Lstat(filepath.Join(f.sockPath(testID), agentSock))
		must(t, err)
		if sock.Mode() != os.ModeSocket|0o600 {
			t.Errorf("agent socket has mode %v", sock.Mode())
		}
		must(t, f.Sweep(context.Background(), knownTest))
		h, err := next.Exec(context.Background(), vmm.ExecSpec{Argv: []string{"true"}})
		must(t, err)
		if ei := <-h.ExitCh; ei.Code != 0 || ei.Killed {
			t.Errorf("exit = %+v", ei)
		}
		m = next
	}
	if f.calls("run") != 1 || f.calls("delete") != 1 { // the delete is Create's own
		t.Error("the sandbox was started again")
	}

	// The agent of an adopted machine can reconnect, and the machine can pause.
	before := m.session()
	before.Close()
	f.redial(m.token)
	if !vmm.WaitFor(5*time.Second, 5*time.Millisecond, func() bool { return m.session() != before }) {
		t.Fatal("agent could not reconnect")
	}
	image, err := m.Pause(context.Background(), f.pauseDir())
	must(t, err)
	f.noMounts()
	if exists(f.livePath(testID)) || exists(f.sockPath(testID)) {
		t.Error("the record or the socket directory outlived the sandbox")
	}
	r, err := f.restore(image, m.token)
	must(t, err)
	must(t, r.Kill())
	if exists(f.livePath(testID)) {
		t.Error("the record outlived a killed sandbox")
	}
}

func TestWhatCannotBeTakenOverIsStopped(t *testing.T) {
	record := func(change func(*liveRecord)) func(*fixture) {
		return func(f *fixture) {
			var rec liveRecord
			must(f.t, readRecord(f.livePath(testID), &rec))
			change(&rec)
			must(f.t, writeRecord(f.livePath(testID), rec))
		}
	}
	for name, change := range map[string]func(*fixture){
		"host was restarted": record(func(r *liveRecord) { r.BootID = "another" }),
		"pid was reused":     record(func(r *liveRecord) { r.SentryStart++ }),
		"empty token":        record(func(r *liveRecord) { r.Token = "" }),
		"another tmpfs":      record(func(r *liveRecord) { r.SockIno++ }),
		"no record":          func(f *fixture) { must(f.t, os.Remove(f.livePath(testID))) },
		"half a record":      func(f *fixture) { write(f.t, f.livePath(testID), `{"token":`) },
		"unlimited":          func(f *fixture) { write(f.t, filepath.Join(f.cg.leaf(testID), "memory.max"), "max") },
		"cannot be thawed":   func(f *fixture) { f.flag("frozen"); f.flag("fail-resume") },
		"agent stays away":   func(f *fixture) { f.adoptWait = 100 * time.Millisecond },
		"not wanted":         nil,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			m := f.create()
			write(t, f.guestFile("kept"), "x")
			f.crash(m)
			known := knownTest
			if change == nil {
				known = nil
			} else {
				change(f)
			}
			dies := func() {}
			if name != "agent stays away" {
				dies = f.redial(m.token)
			}
			ms, err := f.Recover(context.Background(), known)
			dies()
			time.Sleep(20 * time.Millisecond)
			if err != nil || len(ms) != 0 {
				t.Fatalf("Recover = %v, %v", ms, err)
			}
			if m.sentry.liveness() == running {
				t.Error("it still runs, without an owner")
			}
			if exists(f.livePath(testID)) || exists(f.sockPath(testID)) || f.LiveCountForTest() != 0 {
				t.Error("something of it was left behind")
			}
			f.create()
			if !exists(f.guestFile("kept")) {
				t.Error("it lost its files too")
			}
		})
	}
}

func TestSandboxFrozenByACrashIsThawed(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	f.crash(m)
	f.flag("frozen")
	write(t, filepath.Join(f.cg.leaf(testID), "cpu.max"), "800000 100000") // runsc was saving it
	f.takeOver(m.token)
	f.resumedWithinLimit()
	if f.calls("SIGWINCH") != 1 {
		t.Error("the agent was not told to check its connection")
	}
	if exists(filepath.Join(f.dir, "frozen")) {
		t.Error("it was taken over, but its guest does not run")
	}
}

// The next noded gets another chance.
func TestInterruptedTakeOverStopsNothing(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	f.crash(m)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	if ms, err := f.Recover(ctx, knownTest); !errors.Is(err, context.Canceled) && err == nil || len(ms) != 0 {
		t.Fatalf("Recover = %v, %v", ms, err)
	}
	if m.sentry.liveness() != running {
		t.Fatal("the sandbox was stopped")
	}
	f.crash(m)
	f.takeOver(m.token)
}

// The guest is root in the directory where the new socket goes.
func TestTakeOverDoesNotFollowWhatTheGuestPlanted(t *testing.T) {
	victim := t.TempDir()
	file := filepath.Join(victim, "file")
	for name, plant := range map[string]func(sock string) error{
		"link to a file": func(s string) error { return os.Symlink(file, s) },
		"dangling link":  func(s string) error { return os.Symlink(filepath.Join(victim, "new"), s) },
		"directory with links": func(s string) error {
			return errors.Join(os.MkdirAll(filepath.Join(s, "a/b"), 0o700), os.Symlink(victim, filepath.Join(s, "a/b/c")))
		},
		"nothing": func(string) error { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			must(t, os.WriteFile(file, []byte("keep"), 0o644))
			f := newFixture(t)
			m := f.create()
			f.crash(m)
			sock := filepath.Join(f.sockPath(testID), agentSock)
			must(t, os.Remove(sock))
			must(t, plant(sock))
			f.takeOver(m.token)
			fi, err := os.Stat(file)
			must(t, err)
			if left, _ := os.ReadDir(victim); read(t, file) != "keep" || fi.Mode().Perm() != 0o644 || len(left) != 1 {
				t.Errorf("reached outside the sandbox: %v, %v", fi.Mode(), left)
			}
		})
	}
}

func TestImpostorDoesNotEndATakeOver(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	f.crash(m)
	sock := filepath.Join(f.sockPath(testID), agentSock)
	go func() {
		if conn := dialSoon(sock); conn != nil {
			go serveAgent(conn, strings.Repeat("0", 64))
			f.redial(m.token)
		}
	}()
	ms, err := f.Recover(context.Background(), knownTest)
	must(t, err)
	if len(ms) != 1 {
		t.Fatal("a guest process stopped the take-over")
	}
	must(t, ms[0].Kill())
}

// One after the other, N stuck sandboxes would hold up the boot N times.
func TestSurvivorsAreTakenOverAtOnce(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	f.crash(m)
	var rec liveRecord
	must(t, readRecord(f.livePath(testID), &rec))
	known := map[string]bool{}
	for i := range recoverParallelism + 4 {
		id := fmt.Sprintf("sb_many0000000%02d", i)
		known[id] = true
		must(t, os.CopyFS(f.cg.leaf(id), os.DirFS(filepath.Join(f.dir, "limits"))))
		must(t, writeRecord(f.livePath(id), rec))
	}
	var now, most atomic.Int32
	f.openSock = func(string, uint64) (*os.File, error) {
		n := now.Add(1)
		defer now.Add(-1)
		for old := most.Load(); n > old && !most.CompareAndSwap(old, n); old = most.Load() {
		}
		time.Sleep(300 * time.Millisecond)
		return nil, errors.New("stuck")
	}
	if ms, _ := f.Recover(context.Background(), known); len(ms) != 0 {
		t.Errorf("took over %d", len(ms))
	}
	if n := most.Load(); n < 2 || n > recoverParallelism {
		t.Errorf("%d at once, want up to %d", n, recoverParallelism)
	}
}

// survivors pretends that n more sandboxes run, all of them in m's process.
func (f *fixture) survivors(m *machine, n int) map[string]bool {
	f.t.Helper()
	var rec liveRecord
	must(f.t, readRecord(f.livePath(testID), &rec))
	known := map[string]bool{}
	for i := range n {
		id := fmt.Sprintf("sb_wait0000000%02d", i)
		known[id] = true
		must(f.t, os.CopyFS(f.cg.leaf(id), os.DirFS(filepath.Join(f.dir, "limits"))))
		must(f.t, os.Mkdir(f.sockPath(id), 0o700))
		var st unix.Stat_t
		must(f.t, unix.Lstat(f.sockPath(id), &st))
		rec.SockDev, rec.SockIno = st.Dev, st.Ino
		must(f.t, writeRecord(f.livePath(id), rec))
	}
	return known
}

// Guests decide when their agents answer. If only some could be waited for at a
// time, a few that stay silent would hold up all others, and the node with them.
func TestAllAgentsAreAwaitedTogether(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	f.crash(m)
	known := f.survivors(m, 3*recoverParallelism)
	known[testID] = true
	must(t, os.Remove(filepath.Join(f.sockPath(testID), agentSock))) // the old one
	f.adoptWait = 20 * time.Second

	// No agent answers before every sandbox has its socket, and then each only after
	// the one before it was taken over.
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		for id := range known {
			for !exists(filepath.Join(f.sockPath(id), agentSock)) {
				if ctx.Err() != nil {
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
		for id := range known {
			if conn := dialSoon(filepath.Join(f.sockPath(id), agentSock)); conn != nil {
				go serveAgent(conn, m.token)
			}
			for f.tracked(id) == nil && ctx.Err() == nil {
				time.Sleep(time.Millisecond)
			}
		}
	}()
	ms, err := f.Recover(context.Background(), known)
	if err != nil || len(ms) != len(known) {
		t.Fatalf("took over %d of %d: %v", len(ms), len(known), err)
	}
	for _, m := range ms {
		_ = m.Kill()
	}
}

func TestRecoverEndsInTime(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	f.crash(m)
	f.adoptWait, f.recoverWait = time.Hour, 500*time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ms, err := f.Recover(ctx, knownTest)
	if err != nil || len(ms) != 0 {
		t.Fatalf("Recover = %v, %v", ms, err)
	}
	if m.sentry.liveness() == running {
		t.Error("it still runs, without an owner")
	}
}

// The guest runs on after a crash during a pause, and its disk changes. What had
// been saved of its memory must not be loaded over that, not even if a database
// restored from a backup names it.
func TestImageOfAnInterruptedPauseIsNeverLoaded(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	_, err := m.saveFrozen(context.Background(), f.pauseDir())
	must(t, err)
	f.crash(m)
	must(t, f.takeOver(m.token).Kill())

	go func() {
		dir := f.sockPath(testID)
		token := waitForToken(filepath.Join(dir, agentToken))
		if conn := dialSoon(filepath.Join(dir, agentSock)); conn != nil {
			serveAgent(conn, token)
		}
	}()
	r, err := f.Restore(context.Background(), f.spec(), filepath.Join(f.pauseDir(), imageName), "")
	must(t, err)
	must(t, r.Kill())
	if f.calls("restore") != 0 || f.calls("run") != 2 {
		t.Error("old memory was loaded over a newer disk")
	}
}

func TestLiveRecordIsNotInTheBundle(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	blob, err := json.Marshal(f.configJSON())
	must(t, err)
	if strings.Contains(string(blob), m.token) || strings.Contains(string(blob), f.liveDir()) {
		t.Error("the sandbox can see its record")
	}
}

func (f *fixture) configJSON() (v map[string]any) { f.decodeConfig(&v); return v }

// The real way to the directory: through another process's view of the mounts.
func TestOpenMountOf(t *testing.T) {
	if _, err := openMountOf(os.Getpid(), 0xfffff); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("found a filesystem that does not exist: %v", err)
	}
	if _, err := openMountOf(1<<30, 1); err == nil {
		t.Error("found a process that does not exist")
	}
}
