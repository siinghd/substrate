package reconcile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// restart stops the node and boots the next one, which has not ticked yet.
func (w *world) restart() {
	w.t.Helper()
	shutdownWithin(w.t, w, 20*time.Second, 15*time.Second)
	if n := w.drv.running(); n != 0 {
		w.t.Fatalf("%d machines outlived the node", n)
	}
	w.boot()
}

// asleep starts sandboxes and restarts the node, so that all wait to be woken.
func (w *world) asleep(ids ...string) {
	w.t.Helper()
	for _, id := range ids {
		w.start(w.seed(id))
	}
	w.restart()
	w.wantStates(store.StatePaused, ids...)
}

func (w *world) wantStates(want store.SandboxState, ids ...string) {
	w.t.Helper()
	for _, id := range ids {
		if got := w.row(id).State; got != want {
			w.t.Errorf("%s is %s, want %s", id, got, want)
		}
	}
}

func (w *world) wakeRecords() (ids []string) {
	w.t.Helper()
	files, err := os.ReadDir(filepath.Join(w.dir, "wake-records"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		w.t.Fatal(err)
	}
	for _, f := range files {
		ids = append(ids, f.Name())
	}
	return ids
}

// ticks gives every retry its chance: a day of them.
func (w *world) ticks() {
	for range 24 {
		w.tick()
		w.advance(time.Hour)
	}
}

func TestOnlyTheNodesOwnPausesAreUndone(t *testing.T) {
	for _, tier := range []string{"hv", "kernel"} {
		t.Run(tier, func(t *testing.T) {
			w := newWorld(t)
			w.drv.tier = tier
			ctx := context.Background()

			w.start(w.seed("sb_pressure"))
			if !w.sup.PressurePause(ctx) {
				t.Fatal("nothing paused for pressure")
			}
			w.start(w.seed("sb_suspended"))
			w.suspend(true)
			w.tick()
			w.suspend(false)
			w.start(w.seed("sb_idle", idleAfterMinute))
			w.start(w.seed("sb_due", idleAfterMinute))
			w.sup.Touch("sb_due")
			w.advance(61 * time.Second)
			w.sup.enforceIdleTTL(ctx, w.row("sb_idle"), w.sup.nowFn())
			w.start(w.seed("sb_asked"))
			must(t, w.sup.Pause(ctx, "sb_asked"))
			w.start(w.seed("sb_busy", idleAfterMinute))
			w.start(w.seed("sb_plain"))
			created, _ := w.drv.counts()

			w.restart()
			asleep := []string{"sb_pressure", "sb_suspended", "sb_idle", "sb_due", "sb_asked"}
			w.wantStates(store.StatePaused, append(asleep, "sb_busy", "sb_plain")...)
			running := w.events("running", func() { w.tick(); w.tick() })
			w.wantStates(store.StatePaused, asleep...)
			w.wantStates(store.StateRunning, "sb_busy", "sb_plain")
			w.want(created, 2)
			if n := strings.Count(strings.Join(running, ""), `"reason":"node_restarted"`); n != 2 {
				t.Errorf("%d of the events say why: %v", n, running)
			}
			if left := w.wakeRecords(); len(left) != 0 {
				t.Errorf("records left: %v", left)
			}
		})
	}
}

// A second restart comes before the first has woken anything.
func TestWakeUpsOutliveAnotherRestart(t *testing.T) {
	w := newWorld(t)
	w.asleep("sb_1")
	w.restart()
	w.tick()
	w.wantStates(store.StateRunning, "sb_1")
	w.want(1, 1)
}

// The node dies between any two writes. A wake-up may get lost. One that nobody
// is owed, or an image loaded a second time, may not happen.
func TestCrashAroundTheWakeRecord(t *testing.T) {
	ctx := context.Background()
	t.Run("before it is written", func(t *testing.T) {
		w := newWorld(t)
		must(t, os.WriteFile(filepath.Join(w.dir, "wake-records"), nil, 0o600)) // a file where the directory goes
		w.asleep("sb_1")
		must(t, os.Remove(filepath.Join(w.dir, "wake-records")))
		w.ticks()
		w.wantStates(store.StatePaused, "sb_1")
		must(t, w.sup.Resume(ctx, w.row("sb_1"), w.tpl, nil))
		w.want(1, 1)
	})
	t.Run("before the row says paused", func(t *testing.T) {
		w := newWorld(t)
		w.start(w.seed("sb_1"))
		w.st.onTransition(failState(store.StatePaused))
		w.restart()
		w.st.onTransition(nil)
		if left := w.wakeRecords(); len(left) != 0 {
			t.Fatalf("noted before the pause was: %v", left)
		}
		w.ticks()
		w.wantStates(store.StatePaused, "sb_1")
		w.want(1, 0)
	})
	t.Run("after the wake-up, with the record still there", func(t *testing.T) {
		w := newWorld(t)
		w.asleep("sb_1")
		path := w.sup.wakeRecordPath("sb_1")
		record, err := os.ReadFile(path)
		must(t, err)
		w.advance(time.Second)
		w.tick()
		w.want(1, 1)

		// Power is lost: the machine is gone and the removed file is back.
		w.crash("sb_1")
		must(t, os.WriteFile(path, record, 0o600))
		w.boot()
		w.advance(time.Second)
		w.tick()
		w.want(2, 1) // from its disk
		if left := w.wakeRecords(); len(left) != 0 {
			t.Errorf("records left: %v", left)
		}
	})
	// This is also what a version that does not know these files leaves behind.
	t.Run("a record of an earlier run", func(t *testing.T) {
		w := newWorld(t)
		w.asleep("sb_1")
		path := w.sup.wakeRecordPath("sb_1")
		record, err := os.ReadFile(path)
		must(t, err)
		w.advance(time.Second)
		must(t, w.sup.Resume(ctx, w.row("sb_1"), w.tpl, nil))
		must(t, w.sup.Pause(ctx, "sb_1"))
		must(t, os.WriteFile(path, record, 0o600))
		w.boot()
		w.ticks()
		w.wantStates(store.StatePaused, "sb_1")
		w.want(1, 1)
		if left := w.wakeRecords(); len(left) != 0 {
			t.Errorf("records left: %v", left)
		}
	})
	t.Run("an unreadable record", func(t *testing.T) {
		w := newWorld(t)
		w.asleep("sb_1")
		must(t, os.WriteFile(w.sup.wakeRecordPath("sb_1"), []byte("{"), 0o600))
		w.ticks()
		w.wantStates(store.StatePaused, "sb_1")
		if left := w.wakeRecords(); len(left) != 0 {
			t.Errorf("records left: %v", left)
		}
	})
}

func TestWakeUpIsCancelled(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		do   func(w *world)
		want store.SandboxState
	}{
		"by a pause request": {func(w *world) { must(w.t, w.sup.Pause(ctx, "sb_1")) }, store.StatePaused},
		"by a pause request after the first tick": {func(w *world) {
			w.sup.pressure.Store(true)
			w.tick()
			w.sup.pressure.Store(false)
			must(w.t, w.sup.Pause(ctx, "sb_1"))
		}, store.StatePaused},
		"by use and a pause": {func(w *world) {
			must(w.t, w.sup.Resume(ctx, w.row("sb_1"), w.tpl, nil))
			must(w.t, w.sup.Pause(ctx, "sb_1"))
		}, store.StatePaused},
		"by a destroy":    {func(w *world) { must(w.t, w.sup.Destroy(ctx, "sb_1")) }, store.StateDestroyed},
		"by a suspension": {func(w *world) { w.suspend(true); w.tick(); w.suspend(false) }, store.StatePaused},
		"by its deadline": {func(w *world) {
			w.advance(2 * time.Hour)
			w.tick()
		}, store.StateDestroyed},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.start(w.seed("sb_1", func(sb *store.Sandbox) { sb.TTLAbsoluteSecs = 3600 }))
			w.restart()
			if len(w.wakeRecords()) != 1 {
				t.Fatal("no record to begin with")
			}
			tc.do(w)
			if left := w.wakeRecords(); len(left) != 0 {
				t.Errorf("records left: %v", left)
			}
			_, before := w.drv.counts()
			w.tick()
			w.boot()
			w.tick()
			w.wantStates(tc.want, "sb_1")
			w.want(1, before)
		})
	}
}

func TestWakeRecordsOfUnknownSandboxesGo(t *testing.T) {
	w := newWorld(t)
	must(t, writeFileSynced(w.sup.wakeRecordPath("sb_gone"), wakeRecord{StartedAtMS: 1}))
	w.seed("sb_old", func(sb *store.Sandbox) { sb.State, sb.Desired = store.StateDestroyed, store.DesiredDestroyed })
	must(t, writeFileSynced(w.sup.wakeRecordPath("sb_old"), wakeRecord{StartedAtMS: 1}))
	w.tick()
	if left := w.wakeRecords(); len(left) != 0 {
		t.Errorf("records left: %v", left)
	}
	w.want(0, 0)
}

// The node has room for one. The other waits without being counted as broken.
func TestWakeUpWaitsForRoom(t *testing.T) {
	w := newWorld(t)
	w.asleep("sb_1", "sb_2")
	must(t, w.sup.SetCapacity(Capacity{TotalMiB: 512}))
	w.ticks()
	if w.sup.LiveCount() != 1 || len(w.wakeRecords()) != 1 {
		t.Fatalf("%d live, records %v", w.sup.LiveCount(), w.wakeRecords())
	}
	live := w.sup.LiveSandboxes()[0]
	if n := w.sup.starts.failures("sb_1") + w.sup.starts.failures("sb_2"); n != 0 {
		t.Errorf("a full node counted as %d failures", n)
	}
	must(t, w.sup.Destroy(context.Background(), live))
	w.tick()
	if w.sup.LiveCount() != 1 {
		t.Error("not woken once there was room")
	}
	w.want(2, 2)
}

func TestNoWakeUpsUnderMemoryPressure(t *testing.T) {
	w := newWorld(t)
	w.asleep("sb_1")
	w.sup.pressure.Store(true)
	w.ticks()
	w.want(1, 0)
	w.sup.pressure.Store(false)
	w.tick()
	w.want(1, 1)
}

func TestWakeUpWaitsForTheEgressQuota(t *testing.T) {
	w := newWorld(t)
	w.asleep("sb_1")
	ctx := context.Background()
	must(t, w.st.InsertUsageSamples(ctx, []store.UsageSample{{SandboxID: "sb_1", OrgID: "org_1", ProjectID: "prj_1", TS: time.Now(), TxBytes: 100}}))
	must(t, w.st.SetOrgEgressQuota(ctx, "org_1", 10))
	w.tick()
	before := w.st.gets.Load()
	for range 9 {
		w.advance(time.Minute)
		w.tick()
	}
	if n := w.st.gets.Load() - before; n != 0 {
		t.Errorf("%d reads within ten minutes for a quota that can last a month", n)
	}
	w.want(1, 0)
	must(t, w.st.SetOrgEgressQuota(ctx, "org_1", store.UnlimitedEgress))
	w.advance(2 * time.Minute)
	w.tick()
	w.want(1, 1)
}

func TestFailingWakeUpsEnd(t *testing.T) {
	w := newWorld(t)
	w.asleep("sb_1")
	attempts := 0
	w.drv.beforeRestore = func(context.Context, string) error { attempts++; return errInjected }
	w.tick()
	w.tick()
	if attempts != 1 {
		t.Fatalf("%d attempts without a pause between them", attempts)
	}
	failed := w.events("start_failed", w.ticks)
	if attempts != maxWakeFailures || len(failed) != 0 || len(w.wakeRecords()) != 0 {
		t.Fatalf("%d attempts, events %v, records %v", attempts, failed, w.wakeRecords())
	}
	w.wantStates(store.StatePaused, "sb_1")
	w.drv.beforeRestore = nil
	must(t, w.sup.Wake(context.Background(), "sb_1"))
	w.want(1, 1)
}

// The node is stopped again while it is waking a sandbox.
func TestShutdownDuringAWakeUp(t *testing.T) {
	w := newWorld(t)
	w.asleep("sb_1")
	entered := make(chan struct{})
	w.drv.beforeRestore = func(ctx context.Context, _ string) error {
		close(entered)
		<-ctx.Done()
		return ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.sup.StartWorkers(ctx, 4)
	w.tick()
	<-entered
	w.restart()
	w.wantStates(store.StatePaused, "sb_1")
	w.drv.beforeRestore = nil
	w.tick()
	w.wantStates(store.StateRunning, "sb_1")
	w.want(1, 1)
}

// Waking everything at once would keep the disk busy when requests need it.
func TestWakeUpsAreBoundedAndRequestsComeFirst(t *testing.T) {
	w := newWorld(t)
	const n = 20
	var ids []string
	for i := range n {
		ids = append(ids, fmt.Sprintf("sb_%02d", i))
	}
	w.asleep(ids...)
	seed := w.seed("sb_new")

	var waking, peak atomic.Int64
	gate, creating, create := make(chan struct{}), make(chan struct{}), make(chan struct{})
	w.drv.beforeRestore = func(context.Context, string) error {
		now := waking.Add(1)
		defer waking.Add(-1)
		for old := peak.Load(); now > old && !peak.CompareAndSwap(old, now); old = peak.Load() {
		}
		<-gate
		return nil
	}
	w.drv.beforeCreate = func(context.Context, string) error { close(creating); <-create; return nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.sup.StartWorkers(ctx, 16)
	for range 5 {
		w.tick()
	}
	w.eventually("the places to fill", func() bool { return waking.Load() == maxWakeups })

	// A request is starting a sandbox: it neither waits for the wake-ups nor sees
	// more than one of them begin beside it.
	started := make(chan error, 1)
	go func() { started <- w.sup.EnsureRunning(ctx, seed, w.tpl, nil) }()
	<-creating
	for range maxWakeups {
		gate <- struct{}{}
	}
	w.eventually("the first wake-ups to end", func() bool { return w.sup.LiveCount() == maxWakeups })
	for range 5 {
		w.tick()
	}
	w.eventually("one wake-up to go on", func() bool { return waking.Load() == 1 })
	time.Sleep(20 * time.Millisecond)
	if got := waking.Load(); got != 1 {
		t.Errorf("%d wake-ups beside a request", got)
	}
	close(create)
	must(t, <-started)

	// Without another tick each wake-up is followed by the next.
	w.tick()
	close(gate)
	w.eventually("all to be awake", func() bool { return w.sup.LiveCount() == n+1 })
	if got := peak.Load(); got != maxWakeups {
		t.Errorf("%d at once, want %d", got, maxWakeups)
	}
	w.sup.DrainForTest(10 * time.Second)
	w.want(n+1, n)
}

// The client asks for the very sandbox that is being woken.
func TestRequestDuringItsWakeUp(t *testing.T) {
	w := newWorld(t)
	w.asleep("sb_1")
	entered, release := make(chan struct{}), make(chan struct{})
	w.drv.beforeRestore = func(context.Context, string) error { close(entered); <-release; return nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.sup.StartWorkers(ctx, 4)
	w.tick()
	<-entered
	asked := make(chan error, 1)
	go func() { asked <- w.sup.EnsureRunning(ctx, w.row("sb_1"), w.tpl, nil) }()
	close(release)
	must(t, <-asked)
	w.want(1, 1)
}

// A request that found the node full is retried, and must not find the memory
// that has become free taken by a wake-up.
func TestWakeUpsLeaveRoomToARefusedRequest(t *testing.T) {
	w := newWorld(t)
	w.asleep("sb_1", "sb_2")
	must(t, w.sup.SetCapacity(Capacity{TotalMiB: 512}))
	w.tick()
	live := w.sup.LiveSandboxes()[0]
	wanted := w.seed("sb_new")
	ctx := context.Background()
	if err := w.sup.EnsureRunning(ctx, wanted, w.tpl, nil); !errors.Is(err, ErrNoCapacity) {
		t.Fatalf("err = %v", err)
	}
	must(t, w.sup.Destroy(ctx, live))
	w.advance(wakeYield / 2)
	w.sup.dispatchWakes(ctx, w.sup.nowFn())
	if n := w.sup.LiveCount(); n != 0 {
		t.Fatal("a wake-up took the room")
	}
	must(t, w.sup.EnsureRunning(ctx, wanted, w.tpl, nil))
}

// Someone keeps asking for a sandbox there is no room for, as a visitor's browser
// does when it is told to retry.
func TestRefusedRequestsDoNotStopWakeUps(t *testing.T) {
	ctx := context.Background()
	asleep := []string{"sb_1", "sb_2", "sb_3"}
	// refuse asks for sb_new every 5 seconds until the others are awake.
	refuse := func(t *testing.T, w *world, wanted *store.Sandbox, within time.Duration) {
		t.Helper()
		for range int(within / (5 * time.Second)) {
			if err := w.sup.EnsureRunning(ctx, wanted, w.tpl, nil); !errors.Is(err, ErrNoCapacity) {
				t.Fatalf("err = %v", err)
			}
			w.tick()
			w.advance(5 * time.Second)
		}
		w.wantStates(store.StateRunning, asleep...)
	}
	big := func(sb *store.Sandbox) { sb.MemMiB = 4096 }
	t.Run("for too much memory", func(t *testing.T) {
		w := newWorld(t)
		w.asleep(asleep...)
		must(t, w.sup.SetCapacity(Capacity{TotalMiB: 4607}))
		w.start(w.seed("sb_live"))
		refuse(t, w, w.seed("sb_new", big), 2*wakeYield)
	})
	t.Run("for more memory than there is", func(t *testing.T) {
		w := newWorld(t)
		w.asleep(asleep...)
		must(t, w.sup.SetCapacity(Capacity{TotalMiB: 4000}))
		refuse(t, w, w.seed("sb_new", big), 5*time.Second)
	})
	t.Run("for a disk", func(t *testing.T) {
		w := newWorld(t)
		w.asleep(asleep...)
		w.drv.beforeCreate = func(context.Context, string) error { return vmm.ErrNoCapacity }
		refuse(t, w, w.seed("sb_new"), 5*time.Second)
	})
}

// The node stops while a snapshot has the sandbox paused.
func TestSandboxStoppedDuringASnapshotIsWoken(t *testing.T) {
	w := newWorld(t)
	w.start(w.seed("sb_1"))
	paused := make(chan struct{})
	w.drv.afterPause = func(context.Context, string) error {
		close(paused)
		<-w.sup.startCtx.Done() // the shutdown has begun
		return nil
	}
	sup, done := w.sup, make(chan error, 1)
	go func() { _, err := sup.Snapshot(context.Background(), "sb_1", "snap_1"); done <- err }()
	<-paused
	w.restart()
	if err := <-done; !errors.Is(err, ErrDraining) {
		t.Fatalf("err = %v", err)
	}
	w.wantStates(store.StatePaused, "sb_1")
	w.tick()
	w.wantStates(store.StateRunning, "sb_1")
	w.want(1, 1)
}

// The last agent died between the first start and its record in the row.
func TestSandboxAdoptedWhileCreatingIsWokenLater(t *testing.T) {
	w := newWorld(t)
	w.seed("sb_1")
	m, err := w.drv.Create(context.Background(), vmm.Spec{ID: "sb_1"})
	must(t, err)
	w.sup.Adopt([]vmm.Machine{m})
	if w.row("sb_1").StartedAt == nil {
		t.Error("a running sandbox has no start time")
	}
	w.restart()
	w.tick()
	w.wantStates(store.StateRunning, "sb_1")
	w.want(1, 1)
}

// The idle clock stands still while the node is down, but a woken sandbox always
// gets some time.
func TestIdleClockAcrossARestart(t *testing.T) {
	const ttl = 20 * time.Minute
	for name, tc := range map[string]struct{ idle, left time.Duration }{
		"goes on where it was":   {8 * time.Minute, 12 * time.Minute},
		"leaves a least of time": {19 * time.Minute, minWakeIdle},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.start(w.seed("sb_1", func(sb *store.Sandbox) { sb.TTLIdleSecs = int(ttl.Seconds()) }))
			w.advance(tc.idle)
			w.restart()
			w.advance(6 * time.Hour) // the downtime
			// The kernel tier's machines call their own start use.
			w.drv.afterStart = func(context.Context, string) error {
				w.drv.set(func() { w.drv.machines[len(w.drv.machines)-1].active.Store(w.sup.nowFn().UnixMilli()) })
				return nil
			}
			w.tick()
			w.wantStates(store.StateRunning, "sb_1")
			w.advance(tc.left - 30*time.Second)
			w.tick()
			w.wantStates(store.StateRunning, "sb_1")
			w.advance(time.Minute)
			w.tick()
			w.wantStates(store.StatePaused, "sb_1")

			w.restart() // and that pause is not undone
			w.tick()
			w.wantStates(store.StatePaused, "sb_1")
			w.want(1, 1)
		})
	}
	t.Run("use after the wake-up counts", func(t *testing.T) {
		w := newWorld(t)
		w.start(w.seed("sb_1", idleAfterMinute))
		w.advance(50 * time.Second)
		w.restart()
		w.tick()
		w.advance(50 * time.Second)
		w.sup.Touch("sb_1")
		w.advance(50 * time.Second)
		w.tick()
		w.wantStates(store.StateRunning, "sb_1")
	})
}
