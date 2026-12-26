package reconcile

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

func shutdownWithin(t *testing.T, w *world, budget, limit time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	start := time.Now()
	w.sup.Shutdown(ctx)
	if took := time.Since(start); took > limit {
		t.Errorf("Shutdown took %v with a budget of %v", took, budget)
	}
}

func TestShutdownPausesAndReleases(t *testing.T) {
	w := newWorld(t)
	for i := range 20 {
		w.start(w.seed(fmt.Sprintf("sb_%d", i)))
	}
	// Slow enough that returning at the VMM's exit, before the row is written,
	// would be noticed.
	w.st.onTransition(func(store.SandboxPatch) error { time.Sleep(5 * time.Millisecond); return nil })
	shutdownWithin(t, w, 20*time.Second, 15*time.Second)
	for i := range 20 {
		if got := w.row(fmt.Sprintf("sb_%d", i)); got.State != store.StatePaused || got.PauseRef == "" {
			t.Fatalf("%s: state %s ref %q", got.ID, got.State, got.PauseRef)
		}
	}
	if w.drv.running() != 0 || w.net.count() != 0 {
		t.Fatalf("%d machines, %d networks left", w.drv.running(), w.net.count())
	}
}

func TestShutdownKillsWhereItCannotPause(t *testing.T) {
	w := newWorld(t)
	w.drv.noPause = true
	sb := w.seed("sb_1")
	w.start(sb)
	shutdownWithin(t, w, 10*time.Second, 5*time.Second)
	if w.drv.running() != 0 || w.net.count() != 0 {
		t.Fatalf("%d machines, %d networks left", w.drv.running(), w.net.count())
	}
	w.boot()
	w.tick()
	w.want(2, 0) // the next agent brings it back
}

// One sandbox hangs in its pause. The others must still be paused, and the stuck
// one killed, before the budget is over.
func TestShutdownWithAStuckPause(t *testing.T) {
	w := newWorld(t)
	for i := range 5 {
		w.start(w.seed(fmt.Sprintf("sb_%d", i)))
	}
	release := make(chan struct{})
	defer close(release)
	w.drv.beforePause = func(_ context.Context, id string) error {
		if id == "sb_0" {
			<-release // ignores its context, like a hung ioctl
		}
		return nil
	}
	shutdownWithin(t, w, 2*time.Second, 3*time.Second)
	if n := w.drv.running(); n != 0 {
		t.Errorf("%d machines left running", n)
	}
	for i := 1; i < 5; i++ {
		if got := w.row(fmt.Sprintf("sb_%d", i)); got.State != store.StatePaused {
			t.Errorf("%s: %s", got.ID, got.State)
		}
	}
}

// F128: the budget was used up by something else. Machines must die all the same.
func TestShutdownWithAnExpiredContextStillKills(t *testing.T) {
	w := newWorld(t)
	w.start(w.seed("sb_1"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.sup.Shutdown(ctx)
	if w.drv.running() != 0 {
		t.Fatal("machine left running with no owner")
	}
}

// A start is in the driver when shutdown begins.
func TestShutdownDuringAStart(t *testing.T) {
	for _, honoursCtx := range []bool{true, false} {
		w := newWorld(t)
		sb := w.seed("sb_1")
		entered := make(chan struct{})
		w.drv.beforeCreate = func(ctx context.Context, _ string) error {
			close(entered)
			if honoursCtx {
				<-ctx.Done()
				return ctx.Err()
			}
			time.Sleep(200 * time.Millisecond)
			return nil
		}
		result := make(chan error, 1)
		go func() { result <- w.sup.EnsureRunning(context.Background(), sb, w.tpl, nil) }()
		<-entered
		shutdownWithin(t, w, 10*time.Second, 5*time.Second)
		<-result
		if w.drv.running() != 0 || w.sup.LiveCount() != 0 {
			t.Fatalf("honoursCtx=%v: %d machines left", honoursCtx, w.drv.running())
		}
	}
}

// ...and is still there when shutdown has given up waiting.
func TestStartThatOutlastsShutdownIsKilled(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1")
	entered, release := make(chan struct{}), make(chan struct{})
	w.drv.beforeCreate = func(context.Context, string) error { close(entered); <-release; return nil }
	result := make(chan error, 1)
	go func() { result <- w.sup.EnsureRunning(context.Background(), sb, w.tpl, nil) }()
	<-entered
	shutdownWithin(t, w, 100*time.Millisecond, 4*time.Second)
	close(release)
	if err := <-result; err == nil {
		t.Error("start reported success after shutdown")
	}
	if w.drv.running() != 0 {
		t.Error("machine left running with no owner")
	}
}

// A pause requested through the API is under way: its VMM is already gone, but
// the row has not been written.
func TestShutdownWaitsForAPauseUnderWay(t *testing.T) {
	w := newWorld(t)
	sb := w.seed("sb_1")
	w.start(sb)
	stopped := make(chan struct{})
	w.drv.afterPause = func(context.Context, string) error {
		close(stopped)
		time.Sleep(300 * time.Millisecond)
		return nil
	}
	go w.sup.Pause(context.Background(), sb.ID)
	<-stopped
	w.eventually("the machine to leave the table", func() bool { return w.sup.LiveCount() == 0 })
	shutdownWithin(t, w, 10*time.Second, 5*time.Second)
	if got := w.row(sb.ID); got.State != store.StatePaused {
		t.Fatalf("exited with the row saying %s", got.State)
	}
}

func TestShutdownRetriesAFailedKill(t *testing.T) {
	w := newWorld(t)
	w.drv.noPause = true
	w.start(w.seed("sb_1"))
	w.drv.set(func() { w.drv.killErr = errInjected })
	go func() {
		time.Sleep(300 * time.Millisecond)
		w.drv.set(func() { w.drv.killErr = nil })
	}()
	shutdownWithin(t, w, 5*time.Second, 5*time.Second)
	if w.drv.running() != 0 {
		t.Fatal("gave up after one failed kill")
	}
}
