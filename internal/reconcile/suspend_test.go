package reconcile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// TestSuspendedOrgsSandboxesAreStopped.
//
// Blocking new creations while leaving the running workload alone is not an
// abuse control: the miner keeps mining, the scanner keeps scanning. Because
// the reconciler is level-triggered, suspension has to be enforced there --
// against sandboxes that were ALREADY RUNNING when the lever was pulled, which
// is the only case that matters in an incident.
func TestSuspendedOrgsSandboxesAreStopped(t *testing.T) {
	drv := &slowDriver{delay: time.Millisecond, release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sup, st := dispatchSetup(t, drv, 4)
	sup.StartWorkers(ctx, 4)

	// Bring them up.
	sup.Tick(ctx)
	if !sup.DrainForTest(10 * time.Second) {
		t.Fatal("sandboxes never converged")
	}
	if got := sup.LiveCount(); got != 4 {
		t.Fatalf("expected 4 live sandboxes, got %d", got)
	}

	// Pull the lever on the org that owns them.
	if err := st.SetOrgSuspended(ctx, "org_1", true, "outbound scanning"); err != nil {
		t.Fatal(err)
	}
	sup.Tick(ctx)
	if !sup.DrainForTest(20 * time.Second) {
		t.Fatal("the suspension never converged")
	}
	if got := sup.LiveCount(); got != 0 {
		t.Fatalf("%d sandboxes of a suspended org are still running", got)
	}
}

// TestSuspensionFailsOpenOnAStoreError: a database blip must not destroy every
// tenant's sandboxes on the node. Enforcement retries on the next tick; a
// false positive here is an outage for everyone.
func TestSuspensionFailsOpenOnAStoreError(t *testing.T) {
	drv := &slowDriver{delay: time.Millisecond, release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sup, st := dispatchSetup(t, drv, 2)
	sup.StartWorkers(ctx, 2)
	sup.Tick(ctx)
	sup.DrainForTest(10 * time.Second)

	// An org id that does not exist stands in for a lookup that cannot answer.
	if _, suspended := sup.orgSuspended(ctx, "org_does_not_exist"); suspended {
		t.Fatal("an unresolvable org was treated as suspended; a store blip would stop every sandbox")
	}
	_ = st
	if got := sup.LiveCount(); got != 2 {
		t.Fatalf("sandboxes were destroyed by a failed lookup: %d live", got)
	}
}

func (w *world) suspend(on bool) {
	w.t.Helper()
	must(w.t, w.st.SetOrgSuspended(context.Background(), "org_1", on, "abuse"))
}

// events runs do and returns the data of the events of one type it caused.
func (w *world) events(typ string, do func()) (data []string) {
	w.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.sup.Events(ctx); close(done) }()
	do()
	cancel()
	<-done
	evs, err := w.st.ListEvents(context.Background(), store.EventFilter{OrgID: "org_1", Limit: 100})
	must(w.t, err)
	for _, ev := range evs {
		if ev.Type == typ {
			data = append(data, string(ev.Data))
		}
	}
	return data
}

// A mistaken suspension costs nothing on the hv tier.
func TestSuspensionPausesAndIsReversible(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1", func(sb *store.Sandbox) { sb.TTLAbsoluteSecs = 3600 })
	w.start(sb)
	w.suspend(true)
	w.tick()
	if got := w.row(sb.ID); got.State != store.StatePaused || w.drv.running() != 0 || w.net.count() != 0 {
		t.Fatalf("state %s, %d machines, %d networks", got.State, w.drv.running(), w.net.count())
	}
	// Its TTL would delete the disk within the grace period.
	w.advance(2 * time.Hour)
	w.tick()
	if got := w.row(sb.ID); got.State != store.StatePaused {
		t.Fatalf("state %s during the grace period", got.State)
	}
	w.clock.Store(0)
	w.suspend(false)
	must(t, w.sup.Resume(context.Background(), sb, w.tpl, nil))
	w.want(1, 1)
}

func TestSuspensionKeepsTheDiskWithoutPause(t *testing.T) {
	for name, setup := range map[string]func(*world){
		"process tier": func(w *world) { w.drv.noPause, w.drv.tier = true, "process" },
		"kernel tier":  func(w *world) { w.drv.noPause, w.drv.tier = true, "kernel" },
		"pause fails": func(w *world) {
			w.drv.beforePause = func(context.Context, string) error { return errInjected }
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			setup(w)
			sb := w.seed("sb_1")
			w.start(sb)
			w.suspend(true)
			for range 3 {
				w.tick()
				w.advance(time.Hour)
			}
			if got := w.row(sb.ID); got.State != store.StateArchived || w.drv.running() != 0 || w.net.count() != 0 {
				t.Fatalf("state %s, %d machines, %d networks", got.State, w.drv.running(), w.net.count())
			}
			w.want(1, 0)
			w.suspend(false)
			w.tick()
			if got := w.row(sb.ID); got.State != store.StateRunning {
				t.Fatalf("state %s after the suspension", got.State)
			}
			w.want(2, 0)
		})
	}
}

func TestSuspensionWithoutGraceDestroys(t *testing.T) {
	w := newWorld(t)
	must(t, w.sup.SetSuspendGrace(0))
	w.start(w.seed("sb_1"))
	w.suspend(true)
	w.tick()
	if got := w.row("sb_1"); got.State != store.StateDestroyed || w.drv.running() != 0 {
		t.Fatalf("state %s, %d machines", got.State, w.drv.running())
	}
}

// Sandboxes that are only stopped are deleted after the grace period as well.
func TestSuspensionGraceEndsWithoutPause(t *testing.T) {
	w := newWorld(t)
	w.drv.noPause, w.drv.tier = true, "kernel"
	w.start(w.seed("sb_1"))
	w.suspend(true)
	w.tick()
	w.advance(DefaultSuspendGrace + time.Hour)
	w.tick()
	if got := w.row("sb_1"); got.State != store.StateDestroyed {
		t.Fatalf("state %s after the grace period", got.State)
	}
}

func TestSuspensionGraceEnds(t *testing.T) {
	w := newWorld(t)
	must(t, w.sup.SetSuspendGrace(24*time.Hour))
	if w.sup.SetSuspendGrace(-time.Hour) == nil {
		t.Error("a negative grace period was accepted")
	}
	w.start(w.seed("sb_1"))
	paused := w.seed("sb_2") // was paused already
	w.start(paused)
	must(t, w.sup.Pause(context.Background(), paused.ID))
	w.suspend(true)
	w.tick()
	w.advance(23 * time.Hour)
	w.tick()
	for _, id := range []string{"sb_1", "sb_2"} {
		if got := w.row(id); got.State != store.StatePaused {
			t.Errorf("%s: %s after 23 hours", id, got.State)
		}
	}
	w.advance(2 * time.Hour)
	w.tick()
	for _, id := range []string{"sb_1", "sb_2"} {
		if got := w.row(id); got.State != store.StateDestroyed {
			t.Errorf("%s: %s after 25 hours", id, got.State)
		}
	}
}

// The suspension is lifted between the decision to act on it and the lock.
func TestLiftedSuspensionIsNotEnforced(t *testing.T) {
	for _, noPause := range []bool{false, true} {
		w := newWorld(t)
		w.drv.noPause = noPause
		sb := w.seed("sb_1")
		w.start(sb)
		for _, since := range []time.Time{time.Now(), time.Now().Add(-DefaultSuspendGrace)} {
			w.sup.enforceSuspension(context.Background(), sb, since)
		}
		if got := w.row(sb.ID); got.State != store.StateRunning || w.drv.running() != 1 {
			t.Fatalf("no pause %v: state %s, %d machines", noPause, got.State, w.drv.running())
		}
	}
}

func TestSuspensionRetriesAFailedKill(t *testing.T) {
	w := newWorld(t)
	w.drv.noPause, w.drv.tier = true, "process"
	w.start(w.seed("sb_1"))
	w.drv.set(func() { w.drv.killErr = errInjected })
	w.suspend(true)
	w.tick()
	if got := w.row("sb_1"); got.State != store.StateRunning {
		t.Fatalf("state %s although the machine still runs", got.State)
	}
	w.drv.set(func() { w.drv.killErr = nil })
	w.advance(time.Hour)
	w.tick()
	if got := w.row("sb_1"); got.State != store.StateArchived || w.drv.running() != 0 {
		t.Fatalf("state %s, %d machines", got.State, w.drv.running())
	}
}

// InvalidateOrg must not wait for the next tick.
func TestInvalidateOrgActsAtOnce(t *testing.T) {
	w := newWorld(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.sup.StartWorkers(ctx, 2)
	w.start(w.seed("sb_1"))
	w.suspend(true)
	w.sup.InvalidateOrg("org_1")
	w.eventually("the sandbox to stop", func() bool { return w.drv.running() == 0 })
}

func TestSuspensionIsReported(t *testing.T) {
	w := newWorld(t)
	got := w.events("org_suspended", func() {
		w.start(w.seed("sb_1"))
		w.suspend(true)
		w.tick()
		w.tick()
	})
	since, _ := w.sup.orgSuspended(context.Background(), "org_1")
	want := `{"action":"paused","disk_kept_until":"` + since.Add(DefaultSuspendGrace).UTC().Format(time.RFC3339) + `"}`
	if len(got) != 1 || got[0] != want {
		t.Errorf("events %v, want one %s", got, want)
	}
}

func TestRouteChangeHook(t *testing.T) {
	w := newWorld(t)
	var mu sync.Mutex
	var calls []string
	w.sup.SetRouteChangeHook(func(id string) { mu.Lock(); calls = append(calls, id); mu.Unlock() })
	took := func() []string { mu.Lock(); defer mu.Unlock(); got := calls; calls = nil; return got }
	ctx := context.Background()

	w.start(w.seed("sb_paused"))
	w.start(w.seed("sb_destroyed"))
	if got := took(); len(got) != 0 {
		t.Errorf("starting: %v", got)
	}
	must(t, w.sup.Pause(ctx, "sb_paused"))
	if got := took(); !slices.Equal(got, []string{"sb_paused"}) {
		t.Errorf("pause: %v", got)
	}
	must(t, w.sup.Destroy(ctx, "sb_destroyed"))
	if got := took(); !slices.Equal(got, []string{"sb_destroyed"}) {
		t.Errorf("destroy: %v", got)
	}
	// Connections of a suspended org end before its memory is written out.
	w.start(w.seed("sb_suspended"))
	var before []string
	w.drv.beforePause = func(context.Context, string) error { before = took(); return nil }
	w.suspend(true)
	w.tick()
	if !slices.Equal(before, []string{"sb_suspended"}) {
		t.Errorf("suspension, before the pause: %v", before)
	}
}

// G2: a sandbox that is not running must not be started to add more traffic;
// one the node restarts by itself must not be lost for it.
func TestEgressQuotaRefusesNewStarts(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	paused := w.seed("sb_paused")
	w.start(paused)
	must(t, w.sup.Pause(ctx, paused.ID))
	snapshotted := w.seed("sb_snap")
	w.start(snapshotted)
	crashed := w.seed("sb_crashed")
	w.start(crashed)

	now := time.Now()
	must(t, w.st.SetOrgEgressQuota(ctx, "org_1", 100))
	must(t, w.st.InsertUsageSamples(ctx, []store.UsageSample{{SandboxID: "sb_paused", OrgID: "org_1", ProjectID: "prj_1", TS: now, TxBytes: 200, IntervalS: 1}}))

	if err := w.sup.Resume(ctx, paused, w.tpl, nil); !errors.Is(err, ErrEgressQuota) {
		t.Errorf("resume: %v", err)
	}
	if _, err := w.sup.Snapshot(ctx, snapshotted.ID, "sn_1"); err != nil {
		t.Errorf("snapshot: %v", err)
	}
	if _, live := w.sup.Get(snapshotted.ID); !live {
		t.Error("the sandbox did not come back after its snapshot")
	}
	w.crash(crashed.ID)
	w.advance(time.Hour)
	w.tick()
	if _, live := w.sup.Get(crashed.ID); !live {
		t.Error("the crashed sandbox was not restarted")
	}
	must(t, w.st.SetOrgEgressQuota(ctx, "org_1", store.UnlimitedEgress))
	must(t, w.sup.Resume(ctx, paused, w.tpl, nil))
}

// The hv driver uses up the image just before the guest resumes. If that resume
// fails, the next one can only boot from the disk, and must say so.
func TestSpentPauseImageIsReported(t *testing.T) {
	w := newWorld(t)
	image := t.TempDir() + "/mem"
	must(t, os.WriteFile(image, nil, 0o600))
	sb := w.seed("sb_1", func(sb *store.Sandbox) {
		sb.State, sb.PauseRef, sb.DiskInitialised = store.StatePaused, image+"|snap", true
	})
	w.drv.images[image+"|snap"] = 0 // the driver boots from the disk by itself
	ctx := context.Background()
	got := w.events("running", func() {
		w.drv.beforeRestore = func(context.Context, string) error { return errors.Join(errInjected, os.Remove(image)) }
		if err := w.sup.Resume(ctx, sb, w.tpl, nil); !errors.Is(err, errInjected) {
			t.Errorf("first resume: %v", err)
		}
		w.drv.beforeRestore = nil
		must(t, w.sup.Resume(ctx, sb, w.tpl, nil))
	})
	want := `{"cold_restart":true,"memory_lost":true,"restore_ms":`
	if len(got) != 1 || len(got[0]) < len(want) || got[0][:len(want)] != want {
		t.Errorf("events %v, want one starting %s", got, want)
	}
}

// The kernel tier notices by itself that an image cannot be loaded. The caller
// gets a sandbox at once, and the event says what it lost.
func TestUnusableImageBootsFromTheDisk(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1")
	w.start(sb)
	ctx := context.Background()
	must(t, w.sup.Pause(ctx, sb.ID))
	got := w.events("running", func() {
		w.drv.beforeRestore = func(context.Context, string) error { return fmt.Errorf("%w: version", vmm.ErrImageLost) }
		must(t, w.sup.Resume(ctx, sb, w.tpl, nil))
	})
	want := `{"cold_restart":true,"memory_lost":true,"restore_ms":`
	if len(got) != 2 || !strings.HasPrefix(got[0], want) { // newest first; the other is the first start
		t.Errorf("events %v, want the last to start with %s", got, want)
	}
	if row := w.row(sb.ID); row.State != store.StateRunning || row.PauseRef != "" {
		t.Errorf("state %s, ref %q", row.State, row.PauseRef)
	}
	w.want(2, 0)
}
