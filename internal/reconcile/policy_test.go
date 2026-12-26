package reconcile

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// F49: a healthy fleet must cost the tick no per-sandbox reads.
func TestHealthyFleetIsNotRead(t *testing.T) {
	w := newWorld(t)
	for i := range 50 {
		w.start(w.seed(fmt.Sprintf("sb_%d", i), func(sb *store.Sandbox) { sb.TTLIdleSecs = 86400 }))
	}
	w.st.gets.Store(0)
	w.tick()
	if n := w.st.gets.Load(); n != 0 {
		t.Errorf("%d row reads for a healthy fleet", n)
	}
	// On a tier that cannot pause, an expired idle TTL must not cost any either.
	w.drv.noPause = true
	w.advance(48 * time.Hour)
	w.tick()
	if n := w.st.gets.Load(); n != 0 {
		t.Errorf("%d row reads for idle sandboxes nothing can be done about", n)
	}
	if w.sup.LiveCount() != 50 {
		t.Errorf("%d live", w.sup.LiveCount())
	}
}

func idleAfterMinute(sb *store.Sandbox) { sb.TTLIdleSecs = 60 }

func TestActivityPreventsIdlePause(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	for _, id := range []string{"sb_idle", "sb_touched", "sb_held", "sb_exec"} {
		w.start(w.seed(id, idleAfterMinute))
	}
	release := w.sup.Hold("sb_held")
	w.advance(59 * time.Second)
	w.sup.Touch("sb_touched")
	w.advance(10 * time.Second)
	m, _ := w.sup.Get("sb_exec")
	m.(*simMachine).active.Store(w.sup.nowFn().UnixMilli())
	w.tick()
	for id, want := range map[string]store.SandboxState{
		"sb_idle": store.StatePaused, "sb_touched": store.StateRunning, "sb_held": store.StateRunning, "sb_exec": store.StateRunning,
	} {
		if got := w.row(id); got.State != want {
			t.Errorf("%s: %s, want %s", id, got.State, want)
		}
	}

	release()
	release() // harmless
	w.advance(2 * time.Minute)
	w.tick()
	if w.sup.LiveCount() != 0 {
		t.Errorf("%d still live after the activity stopped", w.sup.LiveCount())
	}
	// A resume counts as use, or the next tick would pause it again.
	must(t, w.sup.Wake(ctx, "sb_idle"))
	w.tick()
	if got := w.row("sb_idle"); got.State != store.StateRunning {
		t.Errorf("paused right after being resumed: %s", got.State)
	}
}

func TestTouchReachesTheStoreInBatches(t *testing.T) {
	w := newWorld(t)
	w.start(w.seed("sb_1", idleAfterMinute))
	w.tick()
	w.advance(time.Minute)
	want := w.sup.nowFn().UnixMilli()
	for range 100 {
		w.sup.Touch("sb_1")
	}
	if got := w.row("sb_1").LastActivityMS; got >= want {
		t.Fatal("Touch wrote to the store")
	}
	w.tick()
	if got := w.row("sb_1").LastActivityMS; got < want {
		t.Fatalf("activity not flushed: %d < %d", got, want)
	}
	// What is not flushed yet goes out with Shutdown.
	w.advance(time.Second)
	want = w.sup.nowFn().UnixMilli()
	w.sup.Touch("sb_1")
	shutdownWithin(t, w, 5*time.Second, 5*time.Second)
	if got := w.row("sb_1").LastActivityMS; got < want {
		t.Error("last activity lost on shutdown")
	}
}

func TestIdleActionWithoutPauseIsOptIn(t *testing.T) {
	w := newWorld(t)
	w.drv.noPause = true
	w.start(w.seed("sb_1", idleAfterMinute))
	w.advance(time.Hour)
	w.tick()
	if got := w.row("sb_1"); got.State != store.StateRunning {
		t.Fatalf("tenant data destroyed without opt-in: %s", got.State)
	}
	w.sup.SetIdleDestroy(true)
	w.tick()
	if got := w.row("sb_1"); got.State != store.StateDestroyed {
		t.Fatalf("state %s", got.State)
	}
}

func TestFailedIdlePauseBacksOff(t *testing.T) {
	w := newWorld(t)
	w.start(w.seed("sb_1", idleAfterMinute))
	tries := 0
	w.drv.beforePause = func(context.Context, string) error { tries++; return errInjected }
	w.advance(time.Hour)
	w.tick()
	w.tick()
	if tries != 1 {
		t.Fatalf("%d attempts: each one freezes the guest", tries)
	}
	w.advance(time.Minute)
	w.tick()
	if tries != 2 {
		t.Fatalf("%d attempts", tries)
	}
}

// Previews wake a paused sandbox. Many visitors, one start; a visitor who runs
// out of patience does not undo it.
func TestWake(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	sb := w.seed("sb_1")
	w.start(sb)
	must(t, w.sup.Pause(ctx, sb.ID))
	w.drv.beforeRestore = func(context.Context, string) error { time.Sleep(200 * time.Millisecond); return nil }
	short, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if err := w.sup.Wake(short, sb.ID); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("impatient visitor: %v", err)
	}
	var wg sync.WaitGroup
	for range 30 {
		wg.Go(func() {
			if err := w.sup.Wake(ctx, sb.ID); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	w.want(1, 1)
	must(t, w.sup.Destroy(ctx, sb.ID))
	if err := w.sup.Wake(ctx, sb.ID); !errors.Is(err, ErrDestroyed) {
		t.Errorf("destroyed: %v", err)
	}
}

func TestSuspendedOrgCannotStart(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	sb := w.seed("sb_1")
	w.start(sb)
	must(t, w.sup.Pause(ctx, sb.ID))
	must(t, w.st.SetOrgSuspended(ctx, "org_1", true, "abuse"))
	if err := w.sup.Resume(ctx, sb, w.tpl, nil); !errors.Is(err, ErrSuspended) {
		t.Fatalf("err = %v", err)
	}
	must(t, w.st.SetOrgSuspended(ctx, "org_1", false, ""))
	must(t, w.sup.Resume(ctx, sb, w.tpl, nil))
}

// If the organisation cannot be read, the start is refused.
func TestStartFailsClosedOnUnknownOrg(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1", func(sb *store.Sandbox) { sb.OrgID = "org_missing" })
	if err := w.sup.EnsureRunning(context.Background(), sb, w.tpl, nil); err == nil {
		t.Fatal("started")
	}
	w.want(0, 0)
}

// G24: room for two, three at once.
func TestMemoryAdmission(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	must(t, w.sup.SetCapacity(Capacity{TotalMiB: 1224, ReserveMiB: 200, OvercommitRatio: 1}))
	w.drv.beforeCreate = func(context.Context, string) error { time.Sleep(20 * time.Millisecond); return nil }
	var sbs []*store.Sandbox
	for i := range 3 {
		sbs = append(sbs, w.seed(fmt.Sprintf("sb_%d", i)))
	}
	errs := make([]error, 3)
	var wg sync.WaitGroup
	for i := range sbs {
		wg.Go(func() { errs[i] = w.sup.EnsureRunning(ctx, sbs[i], w.tpl, nil) })
	}
	wg.Wait()
	refused := -1
	for i, err := range errs {
		if err == nil {
			continue
		}
		if !errors.Is(err, ErrNoCapacity) || refused >= 0 {
			t.Fatalf("errs = %v", errs)
		}
		refused = i
	}
	if refused < 0 || w.sup.ReservedMiB() != 1024 {
		t.Fatalf("errs = %v, reserved %d", errs, w.sup.ReservedMiB())
	}
	// Being refused is not the sandbox's fault and never puts it in error.
	for range maxStartFailures + 2 {
		w.advance(time.Hour)
		w.tick()
	}
	if got := w.row(sbs[refused].ID); got.State == store.StateError {
		t.Error("a full node put a sandbox in the error state")
	}

	// A destroy, a pause and a crash each give their memory back.
	other := sbs[(refused+1)%3].ID
	must(t, w.sup.Destroy(ctx, other))
	w.advance(time.Hour)
	w.tick()
	if _, live := w.sup.Get(sbs[refused].ID); !live {
		t.Error("not started once there was room")
	}
	must(t, w.sup.Pause(ctx, sbs[refused].ID))
	w.crash(sbs[(refused+2)%3].ID)
	if got := w.sup.ReservedMiB(); got != 0 {
		t.Errorf("%d MiB still reserved", got)
	}
}

func TestOvercommitNeedsPause(t *testing.T) {
	for _, c := range []struct {
		noPause bool
		ratio   float64
		want    int
	}{{false, 3, 2700}, {true, 3, 900}, {false, 0, 900}, {false, 0.5, 900}} {
		w := newWorld(t)
		w.drv.noPause = c.noPause
		must(t, w.sup.SetCapacity(Capacity{TotalMiB: 1000, ReserveMiB: 100, OvercommitRatio: c.ratio}))
		if got := w.sup.SchedulableMiB(); got != c.want {
			t.Errorf("%+v: %d", c, got)
		}
		if r := w.sup.Capacity().OvercommitRatio; c.noPause && r != 1 {
			t.Errorf("reports ratio %v", r)
		}
	}
	w := newWorld(t)
	if err := w.sup.SetCapacity(Capacity{TotalMiB: 100, ReserveMiB: 100}); err == nil {
		t.Error("a node with no memory for sandboxes was accepted")
	}
	must(t, w.sup.SetCapacity(Capacity{})) // probes the host
	if w.sup.Capacity().TotalMiB <= 0 {
		t.Error("host memory not probed")
	}
}

func TestDiskFloorOnlyStopsNewSandboxes(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	must(t, w.sup.SetCapacity(Capacity{TotalMiB: 4096, MinFreeDiskMiB: 1000}))
	free := 2000
	w.sup.freeDiskMiB = func(string) (int, error) { return free, nil }
	old := w.seed("sb_old")
	w.start(old)
	must(t, w.sup.Pause(ctx, old.ID))
	free = 999
	if err := w.sup.EnsureRunning(ctx, w.seed("sb_new"), w.tpl, nil); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("new sandbox: %v", err)
	}
	must(t, w.sup.Resume(ctx, old, w.tpl, nil))
}

// A driver that has no room for another disk says the same as a node without
// memory: try later. It is not a failure of the sandbox.
func TestDriverWithoutRoomIsNotAFailure(t *testing.T) {
	w := newWorld(t)
	w.drv.beforeCreate = func(context.Context, string) error { return fmt.Errorf("disk: %w", vmm.ErrNoCapacity) }
	sb := w.seed("sb_1")
	if err := w.sup.EnsureRunning(context.Background(), sb, w.tpl, nil); !errors.Is(err, ErrNoCapacity) {
		t.Fatalf("err = %v", err)
	}
	for range maxStartFailures + 2 {
		w.advance(time.Hour)
		w.tick()
	}
	if got := w.row(sb.ID); got.State == store.StateError {
		t.Error("a full volume put a sandbox in the error state")
	}
	if n := w.net.count(); n != 0 {
		t.Errorf("%d networks left up", n)
	}
}

// G33
func TestMemoryPressure(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	for i := range 3 {
		w.start(w.seed(fmt.Sprintf("sb_%d", i)))
		w.advance(time.Minute)
	}
	defer w.sup.Hold("sb_0")() // the oldest, but in use
	w.advance(time.Minute)
	reading := MemoryReading{TotalMiB: 10000, AvailableMiB: 900}
	var readErr error
	cfg := PressureConfig{Cooldown: 10 * time.Second, Read: func() (MemoryReading, error) { return reading, readErr }}
	var state pressureState
	check := func() { w.sup.checkMemory(ctx, cfg, &state) }
	states := func() (paused string) {
		for i := range 3 {
			if id := fmt.Sprintf("sb_%d", i); w.row(id).State == store.StatePaused {
				paused += id + " "
			}
		}
		return paused
	}

	check()
	check()
	if got := states(); got != "sb_1 " {
		t.Fatalf("paused %q, want the least recently used one, once", got)
	}
	fresh := w.seed("sb_9")
	if err := w.sup.EnsureRunning(ctx, fresh, w.tpl, nil); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("start under pressure: %v", err)
	}
	w.advance(11 * time.Second)
	readErr = errInjected
	check() // no reading, no decision
	if err := w.sup.EnsureRunning(ctx, fresh, w.tpl, nil); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("admitted because memory could not be read: %v", err)
	}
	readErr = nil
	check()
	w.advance(11 * time.Second)
	check()
	if got := states(); got != "sb_1 sb_2 " {
		t.Fatalf("paused %q; a sandbox in use must be left alone", got)
	}
	// Stalls with plenty of memory are some tenant hitting its own limit.
	reading = MemoryReading{TotalMiB: 10000, AvailableMiB: 5000, StallPercent: 90}
	check()
	must(t, w.sup.EnsureRunning(ctx, fresh, w.tpl, nil))
}

func TestPressureWithoutPauseRefusesStarts(t *testing.T) {
	w := newWorld(t)
	w.drv.noPause = true
	w.start(w.seed("sb_1"))
	var state pressureState
	w.sup.checkMemory(context.Background(), PressureConfig{Read: func() (MemoryReading, error) {
		return MemoryReading{TotalMiB: 1000, AvailableMiB: 150, StallPercent: 50}, nil
	}}, &state)
	if err := w.sup.EnsureRunning(context.Background(), w.seed("sb_2"), w.tpl, nil); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("err = %v", err)
	}
	if w.sup.LiveCount() != 1 {
		t.Error("running sandbox disturbed")
	}
}

func TestParseMemory(t *testing.T) {
	r, err := parseMeminfo("MemTotal:       2048000 kB\nMemFree: 1 kB\nMemAvailable:    1024000 kB\n")
	if err != nil || r.TotalMiB != 2000 || r.AvailableMiB != 1000 {
		t.Errorf("%+v %v", r, err)
	}
	for _, bad := range []string{"", "MemTotal: 5 kB\n", "MemTotal: x kB\nMemAvailable: 1 kB\n"} {
		if _, err := parseMeminfo(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if got := parseStall("some avg10=9.00 avg60=0 total=1\nfull avg10=12.50 avg60=0.00 total=5\n"); got != 12.5 {
		t.Errorf("stall = %v", got)
	}
}

// G36
func TestFailingStartIsGivenUp(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	sub := w.sup.Subscribe()
	evCtx, stop := context.WithCancel(ctx)
	defer stop()
	go w.sup.Events(evCtx)
	base := time.Now()
	w.sup.nowFn = func() time.Time { return base.Add(time.Duration(w.clock.Load())) }
	sb := w.seed("sb_1")
	var at []time.Duration
	fail := func(context.Context, string) error {
		at = append(at, time.Duration(w.clock.Load()))
		return errors.New("/srv/secret/path: broken")
	}
	w.drv.beforeCreate = fail
	for w.clock.Load() < int64(3*time.Hour) {
		w.tick()
		w.advance(5 * time.Second)
	}
	s := time.Second
	want := []time.Duration{0, 10 * s, 30 * s, 70 * s, 150 * s, 310 * s, 630 * s, 1230 * s}
	if fmt.Sprint(at) != fmt.Sprint(want) {
		t.Fatalf("attempts at %v, want %v", at, want)
	}
	got := w.row(sb.ID)
	if got.State != store.StateError || got.Error == "" || got.Error == "/srv/secret/path: broken" {
		t.Fatalf("state %s error %q", got.State, got.Error)
	}
	w.eventually("one start_failed event", func() bool {
		select {
		case ev := <-sub:
			return ev.Type == "start_failed" && ev.OrgID == "org_1"
		default:
			return false
		}
	})

	// A template change gives it another chance, and so does a request.
	w.sup.InvalidateTemplate("tpl_1")
	w.tick()
	if len(at) != len(want)+1 {
		t.Errorf("%d attempts after a template change", len(at))
	}
	w.drv.beforeCreate = nil
	must(t, w.sup.Resume(ctx, sb, w.tpl, nil))
	if got := w.row(sb.ID); got.State != store.StateRunning || got.Error != "" {
		t.Errorf("state %s error %q", got.State, got.Error)
	}
}

// Starting fine and dying at once is a failure as well.
func TestCrashLoopIsGivenUp(t *testing.T) {
	w := newWorld(t)
	w.seed("sb_1")
	for range 3 * maxStartFailures {
		w.tick()
		if _, live := w.sup.Get("sb_1"); live {
			w.crash("sb_1")
		}
		w.advance(time.Hour)
	}
	w.want(maxStartFailures, 0)
	if got := w.row("sb_1"); got.State != store.StateError {
		t.Errorf("state %s", got.State)
	}
}

// F61, F93: every start gets a fresh namespace and every stop gives it back.
func TestNetworkFollowsTheMachine(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	sb := w.seed("sb_1")
	w.start(sb)
	w.advance(time.Hour)
	w.crash(sb.ID)
	w.tick()
	if w.net.reused != 0 || w.net.setups != 2 {
		t.Fatalf("restart: %d setups, %d in a used namespace", w.net.setups, w.net.reused)
	}
	w.crash(sb.ID)
	must(t, w.sup.Resume(ctx, sb, w.tpl, nil)) // a request gets there before the tick
	if w.net.reused != 0 {
		t.Fatal("restarted by a request in a used namespace")
	}
	w.net.fail(errInjected)
	must(t, w.sup.Pause(ctx, sb.ID)) // the pause itself worked
	w.tick()
	w.net.fail(nil)
	w.advance(time.Minute)
	w.tick()
	if w.net.count() != 0 {
		t.Fatal("the address of a paused sandbox was never released")
	}
	must(t, w.sup.Resume(ctx, sb, w.tpl, nil))
	if w.net.reused != 0 || w.net.count() != 1 {
		t.Fatal("resume did not get a fresh network")
	}
}

// F24: a project key only sees events that carry its org and project.
func TestLifecycleEventsAreAttributed(t *testing.T) {
	w := newWorld(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.sup.Events(ctx); close(done) }()
	sb := w.seed("sb_1")
	w.start(sb)
	must(t, w.sup.Pause(ctx, sb.ID))
	must(t, w.sup.Resume(ctx, sb, w.tpl, nil))
	w.crash(sb.ID)
	must(t, w.sup.Destroy(ctx, sb.ID))
	ttl := w.seed("sb_2", func(sb *store.Sandbox) { sb.TTLAbsoluteSecs = 60 })
	w.start(ttl)
	w.advance(time.Hour)
	w.tick()
	cancel() // at once: what is still in the ring must be written too
	<-done

	evs, err := w.st.ListEvents(context.Background(), store.EventFilter{OrgID: "org_1", ProjectID: "prj_1", Limit: 100})
	must(t, err)
	got := map[string]int{}
	for _, ev := range evs {
		got[ev.Type]++
	}
	want := map[string]int{"running": 3, "paused": 1, "machine_exited": 1, "destroyed": 2, "ttl_expired": 1}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("events %v, want %v", got, want)
	}
}

type cgroupMachine struct{ *simMachine }

func (cgroupMachine) CgroupPath() (string, bool) { return "/sys/fs/cgroup/x", true }

func TestCgroupPath(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1")
	w.start(sb)
	if _, ok := w.sup.CgroupPath(sb.ID); ok {
		t.Error("reported for a machine without one")
	}
	m, _ := w.sup.Get(sb.ID)
	w.boot()
	w.sup.Adopt([]vmm.Machine{cgroupMachine{m.(*simMachine)}})
	if p, ok := w.sup.CgroupPath(sb.ID); !ok || p != "/sys/fs/cgroup/x" {
		t.Errorf("%q %v", p, ok)
	}
}

func TestLockDoesNotOutliveItsUsers(t *testing.T) {
	w := newWorld(t)
	unlock, err := w.sup.locks.lock(context.Background(), "a")
	must(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	if _, err := w.sup.locks.lock(ctx, "a"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	other, err := w.sup.locks.lock(context.Background(), "b")
	must(t, err)
	other()
	unlock()
	if n := len(w.sup.locks.m); n != 0 {
		t.Errorf("%d locks kept", n)
	}
}
