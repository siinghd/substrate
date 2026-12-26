package reconcile

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// The caller hangs up at each point of a pause and of a resume. Whatever the
// moment, the row must describe what is running.
func TestCallerHangsUp(t *testing.T) {
	for _, point := range []string{"before pause", "after pause", "before restore", "after restore"} {
		t.Run(point, func(t *testing.T) {
			w := newWorld(t)
			sb := w.seed("sb_1")
			w.start(sb)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			hangUp := func(opCtx context.Context, _ string) error {
				cancel()
				return opCtx.Err() // what a driver that honours its context does
			}
			pauseCtx, resumeCtx := context.Background(), context.Background()
			switch point {
			case "before pause":
				w.drv.beforePause, pauseCtx = hangUp, ctx
			case "after pause":
				w.drv.afterPause, pauseCtx = hangUp, ctx
			case "before restore":
				w.drv.beforeRestore, resumeCtx = hangUp, ctx
			case "after restore":
				w.drv.afterStart, resumeCtx = hangUp, ctx
			}
			must(t, w.sup.Pause(pauseCtx, sb.ID))
			if got := w.row(sb.ID); got.State != store.StatePaused || got.PauseRef == "" {
				t.Fatalf("after pause: state %s ref %q", got.State, got.PauseRef)
			}
			w.tick()
			w.want(1, 0)
			must(t, w.sup.Resume(resumeCtx, sb, w.tpl, nil))
			if got := w.row(sb.ID); got.State != store.StateRunning || got.PauseRef != "" || got.PausedAt != nil {
				t.Fatalf("after resume: state %s ref %q paused_at %v", got.State, got.PauseRef, got.PausedAt)
			}
			w.want(1, 1)
		})
	}
}

func TestExpiredCallerStartsNothing(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := w.sup.EnsureRunning(ctx, sb, w.tpl, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	w.want(0, 0)
}

// The store fails for good right after the VMM was stopped by a pause. The ref
// must survive, in this process and across a restart, and lead to a restore.
func TestPauseSurvivesAStoreFailure(t *testing.T) {
	for _, restart := range []bool{false, true} {
		for _, noDisk := range []bool{false, true} {
			if restart && noDisk {
				continue // nothing was written anywhere; only the memory state is lost
			}
			w := newWorld(t)
			sb := w.seed("sb_1")
			w.start(sb)
			if noDisk {
				must(t, os.WriteFile(filepath.Join(w.dir, "pause-records"), nil, 0o600)) // a file where the directory goes
			}
			w.st.onTransition(failState(store.StatePaused))
			if err := w.sup.Pause(context.Background(), sb.ID); !errors.Is(err, errInjected) {
				t.Fatalf("pause err = %v", err)
			}
			w.advance(time.Hour)
			w.tick() // must not cold-boot while the store still refuses
			w.want(1, 0)

			w.st.onTransition(nil)
			if noDisk {
				must(t, os.Remove(filepath.Join(w.dir, "pause-records")))
			}
			if restart {
				w.boot()
			}
			w.advance(time.Hour)
			w.tick()
			if got := w.row(sb.ID); got.State != store.StatePaused || got.PauseRef == "" {
				t.Fatalf("restart=%v: state %s ref %q", restart, got.State, got.PauseRef)
			}
			must(t, w.sup.Resume(context.Background(), sb, w.tpl, nil))
			w.want(1, 1)
			if left, _ := os.ReadDir(filepath.Join(w.dir, "pause-records")); len(left) != 0 {
				t.Errorf("pause record left behind: %v", left)
			}
		}
	}
}

func TestPauseRetriesATransientStoreError(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1")
	w.start(sb)
	calls := 0
	w.st.onTransition(func(store.SandboxPatch) error {
		if calls++; calls == 1 {
			return errInjected
		}
		return nil
	})
	must(t, w.sup.Pause(context.Background(), sb.ID))
	if got := w.row(sb.ID); got.State != store.StatePaused {
		t.Fatalf("state %s", got.State)
	}
}

// A record from an earlier run of the sandbox must never be used.
func TestStalePauseRecordIsDiscarded(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1")
	w.start(sb)
	must(t, w.sup.Pause(context.Background(), sb.ID))
	old := pauseRecord{Ref: w.row(sb.ID).PauseRef, StartedAtMS: startedMS(w.row(sb.ID))}
	w.advance(time.Second)
	must(t, w.sup.Resume(context.Background(), sb, w.tpl, nil))
	w.sup.savePauseRecord(sb.ID, old)
	w.advance(time.Hour)
	w.crash(sb.ID)
	w.tick()
	w.want(2, 1)
}

// F82: the ref is good for one restore. After a crash it must not be used again.
func TestCrashAfterResumeKeepsTheDisk(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1")
	w.start(sb)
	must(t, w.sup.Pause(context.Background(), sb.ID))
	must(t, w.sup.Resume(context.Background(), sb, w.tpl, nil))
	if got := w.row(sb.ID); got.PauseRef != "" || !got.DiskInitialised {
		t.Fatalf("ref %q disk_initialised %v", got.PauseRef, got.DiskInitialised)
	}
	w.advance(time.Hour)
	w.crash(sb.ID)
	w.tick()
	w.want(2, 1)
	if w.drv.running() != 1 {
		t.Fatal("not restarted")
	}
}

// Rows written by earlier versions say running and still carry a used ref.
func TestRunningRowWithOldRefIsNotRestored(t *testing.T) {
	w := newWorld(t)
	w.seed("sb_1", func(sb *store.Sandbox) { sb.State, sb.PauseRef = store.StateRunning, "mem0|snap" })
	w.tick()
	w.want(1, 0)
}

// The store fails right after a start: the machine must not stay.
func TestStartIsUndoneWhenItCannotBeRecorded(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1")
	w.st.onTransition(failState(store.StateRunning))
	if err := w.sup.EnsureRunning(context.Background(), sb, w.tpl, nil); !errors.Is(err, errInjected) {
		t.Fatalf("err = %v", err)
	}
	if w.drv.running() != 0 || w.sup.LiveCount() != 0 || w.net.count() != 0 {
		t.Fatalf("left behind: %d machines, %d live, %d networks", w.drv.running(), w.sup.LiveCount(), w.net.count())
	}
}

// ...and if it cannot be killed either, nothing else may start until it is gone.
func TestUnkillableMachineBlocksItsSandboxOnly(t *testing.T) {
	w := newWorld(t)
	must(t, w.sup.SetCapacity(Capacity{TotalMiB: 1024}))
	sb := w.seed("sb_1")
	w.st.onTransition(failState(store.StateRunning))
	w.drv.set(func() { w.drv.killErr = errInjected })
	if err := w.sup.EnsureRunning(context.Background(), sb, w.tpl, nil); err == nil {
		t.Fatal("start reported success")
	}
	w.st.onTransition(nil)
	if err := w.sup.EnsureRunning(context.Background(), sb, w.tpl, nil); err == nil {
		t.Fatal("second machine started next to one that would not die")
	}
	if w.net.count() != 1 || w.sup.ReservedMiB() != 512 {
		t.Fatalf("freed what the machine still uses: %d networks, %d MiB", w.net.count(), w.sup.ReservedMiB())
	}
	w.start(w.seed("sb_2"))

	w.drv.set(func() { w.drv.killErr = nil })
	w.advance(time.Hour)
	w.tick()
	if _, live := w.sup.Get(sb.ID); !live || w.drv.running() != 2 {
		t.Fatalf("not recovered: %d machines", w.drv.running())
	}
	w.want(3, 0)
}

// A paused sandbox that cannot be restored stays paused, whoever asks.
func TestFailedRestoreNeverColdBoots(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1")
	w.start(sb)
	must(t, w.sup.Pause(context.Background(), sb.ID))
	ref := w.row(sb.ID).PauseRef
	w.drv.beforeRestore = func(context.Context, string) error { return errInjected }
	for range maxStartFailures + 2 {
		if err := w.sup.Resume(context.Background(), sb, w.tpl, nil); !errors.Is(err, errInjected) {
			t.Fatalf("err = %v", err)
		}
		w.advance(time.Hour)
		w.tick()
	}
	if got := w.row(sb.ID); got.State != store.StatePaused || got.PauseRef != ref {
		t.Fatalf("state %s ref %q, want paused with %q", got.State, got.PauseRef, ref)
	}
	w.want(1, 0)
	if w.net.count() != 0 {
		t.Error("network leaked by failed restores")
	}

	w.drv.beforeRestore = nil
	must(t, w.sup.Resume(context.Background(), sb, w.tpl, nil))
	w.want(1, 1)
}

func TestPausedSandboxWithoutUsableImageIsRefused(t *testing.T) {
	w := newWorld(t)
	noRef := w.seed("sb_noref", func(sb *store.Sandbox) { sb.State = store.StatePaused })
	if err := w.sup.Resume(context.Background(), noRef, w.tpl, nil); err == nil {
		t.Error("a paused sandbox without a ref was started")
	}
	// The node was moved to a tier that cannot load the image.
	w.drv.noPause = true
	other := w.seed("sb_tier", func(sb *store.Sandbox) { sb.State, sb.PauseRef = store.StatePaused, "m|s" })
	if err := w.sup.Resume(context.Background(), other, w.tpl, nil); err == nil {
		t.Error("a paused sandbox was cold-booted on a tier without pause")
	}
	w.want(0, 0)
}

// F84: the caller's copy of the row predates a pause or a destroy.
func TestStaleRowIsNotTrusted(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1")
	w.start(sb)
	stale := w.row(sb.ID)
	must(t, w.sup.Pause(context.Background(), sb.ID))
	must(t, w.sup.EnsureRunning(context.Background(), stale, w.tpl, nil))
	w.want(1, 1)

	stale = w.row(sb.ID)
	must(t, w.sup.Destroy(context.Background(), sb.ID))
	if err := w.sup.Resume(context.Background(), stale, w.tpl, nil); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("err = %v, want ErrDestroyed", err)
	}
	if got := w.row(sb.ID); got.State != store.StateDestroyed || w.drv.running() != 0 {
		t.Fatalf("state %s, %d machines", got.State, w.drv.running())
	}
	w.want(1, 1) // refused before touching the driver, not undone afterwards
}

// A destroy request commits while the driver is starting or pausing.
func TestDestroyArrivesDuringADriverCall(t *testing.T) {
	w := newWorld(t)
	markDestroyed := func(ctx context.Context, id string) error {
		return w.st.Store.TransitionSandbox(ctx, id, nil, store.SandboxPatch{State: ptr(store.StateDestroying)})
	}
	sb := w.seed("sb_1")
	w.drv.afterStart = markDestroyed
	if err := w.sup.EnsureRunning(context.Background(), sb, w.tpl, nil); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("start: %v", err)
	}
	w.drv.afterStart = nil
	sb2 := w.seed("sb_2")
	w.start(sb2)
	w.drv.afterPause = markDestroyed
	if err := w.sup.Pause(context.Background(), sb2.ID); !errors.Is(err, ErrDestroyed) {
		t.Fatalf("pause: %v", err)
	}
	w.tick()
	for _, id := range []string{"sb_1", "sb_2"} {
		if got := w.row(id); got.State != store.StateDestroyed {
			t.Errorf("%s: %s", id, got.State)
		}
	}
	if w.drv.running() != 0 || w.net.count() != 0 {
		t.Errorf("%d machines and %d networks left", w.drv.running(), w.net.count())
	}
}

// F73: each step of a destroy fails once. The row must say destroying, nothing
// that may still be in use may be freed, and Tick must finish the job.
func TestDestroyIsRetriedFromEveryStep(t *testing.T) {
	type step struct {
		name              string
		fail, heal        func(*world)
		networkMustRemain bool
	}
	steps := []step{
		{"kill", func(w *world) { w.drv.set(func() { w.drv.killErr = errInjected }) }, func(w *world) { w.drv.set(func() { w.drv.killErr = nil }) }, true},
		{"cleanup", func(w *world) { w.drv.set(func() { w.drv.cleanupErr = errInjected }) }, func(w *world) { w.drv.set(func() { w.drv.cleanupErr = nil }) }, true},
		{"network", func(w *world) { w.net.fail(errInjected) }, func(w *world) { w.net.fail(nil) }, true},
		{"final write", func(w *world) { w.st.onTransition(failState(store.StateDestroyed)) }, func(w *world) { w.st.onTransition(nil) }, false},
	}
	for _, restart := range []bool{false, true} {
		for _, s := range steps {
			t.Run(s.name, func(t *testing.T) {
				w := newWorld(t)
				sb := w.seed("sb_1")
				w.start(sb)
				s.fail(w)
				if err := w.sup.Destroy(context.Background(), sb.ID); !errors.Is(err, errInjected) {
					t.Fatalf("err = %v", err)
				}
				if got := w.row(sb.ID); got.State != store.StateDestroying || got.Desired != store.DesiredDestroyed {
					t.Fatalf("row says %s/%s", got.State, got.Desired)
				}
				if s.networkMustRemain && w.net.count() != 1 {
					t.Error("network released although the destroy had not got that far")
				}
				if err := w.sup.Resume(context.Background(), sb, w.tpl, nil); !errors.Is(err, ErrDestroyed) {
					t.Errorf("resume: %v", err)
				}
				s.heal(w)
				w.tick() // backing off
				if got := w.row(sb.ID); got.State != store.StateDestroying {
					t.Errorf("retried without backoff: %s", got.State)
				}
				if restart && s.name != "kill" { // a surviving VMM is the driver's Sweep to find
					w.boot()
				}
				w.advance(time.Minute)
				w.tick()
				if got := w.row(sb.ID); got.State != store.StateDestroyed {
					t.Errorf("never finished: %s", got.State)
				}
				if w.net.count() != 0 || w.drv.running() != 0 {
					t.Errorf("%d networks, %d machines left", w.net.count(), w.drv.running())
				}
			})
		}
	}
}

// Nothing may be touched before the intent is on record, or a crash would leave
// a row that says running for a sandbox whose disk is gone.
func TestDestroyNeedsItsIntentRecorded(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1")
	w.start(sb)
	w.st.onTransition(failState(store.StateDestroying))
	if err := w.sup.Destroy(context.Background(), sb.ID); !errors.Is(err, errInjected) {
		t.Fatalf("err = %v", err)
	}
	if w.drv.running() != 1 || w.net.count() != 1 {
		t.Fatal("destroyed without a record of it")
	}
}

func TestDestroySurvivesACancelledCaller(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1")
	w.start(sb)
	ctx, cancel := context.WithCancel(context.Background())
	w.st.onTransition(func(store.SandboxPatch) error { cancel(); return nil })
	must(t, w.sup.Destroy(ctx, sb.ID))
	if got := w.row(sb.ID); got.State != store.StateDestroyed {
		t.Fatalf("state %s", got.State)
	}
	must(t, w.sup.Destroy(context.Background(), sb.ID)) // again: nothing to do
	if err := w.sup.Destroy(context.Background(), "sb_unknown"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown sandbox: %v", err)
	}
}

// F2, and the failure of every step in between.
func TestSnapshot(t *testing.T) {
	setup := func(t *testing.T) (*world, *store.Sandbox) {
		w := newWorld(t)
		must(t, w.sup.SetCapacity(Capacity{TotalMiB: 512})) // room for this one only
		sb := w.seed("sb_1")
		w.start(sb)
		return w, sb
	}
	running := func(t *testing.T, w *world) {
		t.Helper()
		if got := w.row("sb_1"); got.State != store.StateRunning || got.PauseRef != "" || w.drv.running() != 1 {
			t.Fatalf("state %s ref %q, %d machines", got.State, got.PauseRef, w.drv.running())
		}
	}
	t.Run("running sandbox", func(t *testing.T) {
		w, sb := setup(t)
		ctx, cancel := context.WithCancel(context.Background())
		w.drv.afterPause = func(context.Context, string) error { cancel(); return nil }
		ref, err := w.sup.Snapshot(ctx, sb.ID, "snap_1")
		must(t, err)
		if _, err := os.Stat(ref); err != nil {
			t.Fatal(err)
		}
		running(t, w)
		w.want(1, 1)
		w.tick()
		w.want(1, 1)
	})
	t.Run("paused sandbox stays paused", func(t *testing.T) {
		w, sb := setup(t)
		must(t, w.sup.Pause(context.Background(), sb.ID))
		if _, err := w.sup.Snapshot(context.Background(), sb.ID, "snap_1"); err != nil {
			t.Fatal(err)
		}
		if got := w.row(sb.ID); got.State != store.StatePaused {
			t.Fatalf("state %s", got.State)
		}
		w.want(1, 0)
	})
	t.Run("pause fails", func(t *testing.T) {
		w, sb := setup(t)
		w.drv.beforePause = func(context.Context, string) error { return errInjected }
		if _, err := w.sup.Snapshot(context.Background(), sb.ID, "snap_1"); !errors.Is(err, errInjected) {
			t.Fatalf("err = %v", err)
		}
		running(t, w)
		w.want(1, 0)
	})
	t.Run("pause cannot be recorded at first", func(t *testing.T) {
		w, sb := setup(t)
		calls := 0
		w.st.onTransition(func(p store.SandboxPatch) error {
			if p.State != nil && *p.State == store.StatePaused {
				if calls++; calls <= 1+len(w.sup.persistDelays) {
					return errInjected
				}
			}
			return nil
		})
		if _, err := w.sup.Snapshot(context.Background(), sb.ID, "snap_1"); !errors.Is(err, errInjected) {
			t.Fatalf("err = %v", err)
		}
		running(t, w)
		w.want(1, 1)
	})
	t.Run("copy fails", func(t *testing.T) {
		w, sb := setup(t)
		w.drv.exportErr = errInjected
		if _, err := w.sup.Snapshot(context.Background(), sb.ID, "snap_1"); !errors.Is(err, errInjected) {
			t.Fatalf("err = %v", err)
		}
		running(t, w)
		w.want(1, 1)
	})
	t.Run("resume fails", func(t *testing.T) {
		w, sb := setup(t)
		w.drv.beforeRestore = func(context.Context, string) error { return errInjected }
		if _, err := w.sup.Snapshot(context.Background(), sb.ID, "snap_1"); !errors.Is(err, errInjected) {
			t.Fatalf("err = %v", err)
		}
		if got := w.row(sb.ID); got.State != store.StatePaused || got.PauseRef == "" {
			t.Fatalf("state %s ref %q", got.State, got.PauseRef)
		}
		if _, err := os.Stat(w.drv.exports[0]); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("abandoned copy left on disk: %v", err)
		}
		w.want(1, 0)
	})
	t.Run("refusals", func(t *testing.T) {
		w, sb := setup(t)
		for _, id := range []string{"", "../x", "a/b", "."} {
			if _, err := w.sup.Snapshot(context.Background(), sb.ID, id); err == nil {
				t.Errorf("snapshot id %q accepted", id)
			}
		}
		w.drv.noPause = true
		if _, err := w.sup.Snapshot(context.Background(), sb.ID, "snap_1"); !errors.Is(err, vmm.ErrUnsupported) {
			t.Errorf("err = %v", err)
		}
		running(t, w)
	})
}

// G28/F85: a surviving machine is taken over instead of being started twice.
// An image fits the disk only until the sandbox runs again.
func TestPauseImageIsGoneBeforeTheDiskChanges(t *testing.T) {
	w := newWorld(t)
	w.start(w.seed("sb_1"))
	image := filepath.Join(w.sup.pauseDir("sb_1"), "image")
	leave := func() {
		must(t, os.MkdirAll(image, 0o700))
		must(t, os.WriteFile(filepath.Join(image, "pages"), []byte("memory"), 0o600))
	}

	leave()
	w.drv.beforeCreate = func(context.Context, string) error {
		if _, err := os.Stat(image); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("the image is still there when the sandbox starts from its disk: %v", err)
		}
		return nil
	}
	w.crash("sb_1")
	w.advance(time.Minute)
	w.tick()
	w.want(2, 0)

	leave()
	m, _ := w.sup.Get("sb_1")
	w.boot()
	w.sup.Adopt([]vmm.Machine{m})
	if _, err := os.Stat(image); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the image outlived a take-over: %v", err)
	}
}

func TestAdopt(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1")
	w.start(sb)
	gone := w.seed("sb_2")
	w.start(gone)
	m1, _ := w.sup.Get(sb.ID)
	m2, _ := w.sup.Get(gone.ID)
	must(t, w.st.Store.TransitionSandbox(context.Background(), gone.ID, nil, store.SandboxPatch{State: ptr(store.StateDestroying)}))

	w.boot()
	w.sup.Adopt([]vmm.Machine{m1, m2})
	w.tick()
	w.want(2, 0)
	if got, ok := w.sup.Get(sb.ID); !ok || got != m1 {
		t.Fatal("survivor not adopted")
	}
	if w.drv.running() != 1 || w.sup.ReservedMiB() != 512 {
		t.Fatalf("%d machines, %d MiB reserved", w.drv.running(), w.sup.ReservedMiB())
	}
	if got := w.row(gone.ID); got.State != store.StateDestroyed {
		t.Errorf("destroyed sandbox: %s", got.State)
	}
	w.advance(time.Hour)
	w.crash(sb.ID) // adopted machines are watched like any other
	w.tick()
	w.want(3, 0)
	if w.net.reused != 0 {
		t.Error("restarted in the namespace of the machine that died")
	}
}
