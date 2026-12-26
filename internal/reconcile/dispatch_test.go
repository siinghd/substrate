package reconcile

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// slowDriver blocks in Create for a fixed delay, and optionally blocks one
// specific sandbox until released — standing in for a hung VMM.
type slowDriver struct {
	delay time.Duration
	// gate, if set, holds every Create until it is closed.
	gate chan struct{}

	stuckID string
	release chan struct{}

	// inFlight / peak record how many Creates are running AT ONCE. That is
	// the property "the pool parallelises" actually means, and unlike wall
	// clock it is not a measurement of how busy the machine running the test
	// happens to be.
	inFlight int64
	peak     int64

	mu    sync.Mutex
	given []*fakeMachine
}

// peakConcurrency returns the high-water mark of simultaneous Creates.
func (d *slowDriver) peakConcurrency() int64 { return atomic.LoadInt64(&d.peak) }

func (d *slowDriver) Name() string   { return "slow" }
func (d *slowDriver) Caps() vmm.Caps { return vmm.Caps{Tier: "process", Pause: true} }

func (d *slowDriver) Create(ctx context.Context, spec vmm.Spec) (vmm.Machine, error) {
	cur := atomic.AddInt64(&d.inFlight, 1)
	for {
		old := atomic.LoadInt64(&d.peak)
		if cur <= old || atomic.CompareAndSwapInt64(&d.peak, old, cur) {
			break
		}
	}
	defer atomic.AddInt64(&d.inFlight, -1)

	if d.gate != nil {
		<-d.gate
	}
	if spec.ID == d.stuckID {
		select {
		case <-d.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	} else {
		time.Sleep(d.delay)
	}
	m := &fakeMachine{id: spec.ID, done: make(chan struct{})}
	d.mu.Lock()
	d.given = append(d.given, m)
	d.mu.Unlock()
	return m, nil
}

func (d *slowDriver) Restore(ctx context.Context, spec vmm.Spec, mem, snap string) (vmm.Machine, error) {
	return d.Create(ctx, spec)
}

func dispatchSetup(t *testing.T, drv vmm.Driver, n int) (*Supervisor, store.Store) {
	t.Helper()
	st, err := store.OpenSQLite(t.TempDir() + "/d.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	now := time.Now()
	st.CreateOrg(ctx, &store.Org{ID: "org_1", Name: "o", CreatedAt: now})
	st.CreateProject(ctx, &store.Project{ID: "prj_1", OrgID: "org_1", Name: "p", CreatedAt: now})
	st.PutTemplate(ctx, &store.Template{ID: "tpl_1", ProjectID: "prj_1", Name: "t", MemMiB: 512, VCPUs: 1, CreatedAt: now})
	for i := 0; i < n; i++ {
		st.CreateSandbox(ctx, &store.Sandbox{
			ID: fmt.Sprintf("sb_disp%08d", i), OrgID: "org_1", ProjectID: "prj_1", TemplateID: "tpl_1",
			State: store.StateCreating, Desired: "running", Tier: "process",
			MemMiB: 512, VCPUs: 1, CreatedAt: now, UpdatedAt: now,
		})
	}
	sup := NewSupervisor(st, drv, newTestLogger(), t.TempDir())
	go sup.Events(ctx)
	return sup, st
}

// TestTickDispatchesInsteadOfSerializing: Tick used to call the blocking VMM
// create inline, so one pass cost the SUM of every start it decided to do.
// After a node restart with 2,000 sandboxes that is ~10 minutes of strictly
// serial work, and nothing else in the loop — TTLs, destroys, idle pauses —
// runs until it finishes.
//
// No create can finish here until the test lets it, so both properties are
// observed directly. This used to compare wall-clock times, which on a loaded
// machine failed on correct code in half of all runs with -race.
func TestTickDispatchesInsteadOfSerializing(t *testing.T) {
	const n, workers = 64, 16
	drv := &slowDriver{gate: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sup, _ := dispatchSetup(t, drv, n)
	sup.StartWorkers(ctx, workers)

	ticked := make(chan struct{})
	go func() { sup.Tick(ctx); close(ticked) }()
	select {
	case <-ticked:
	case <-time.After(30 * time.Second):
		close(drv.gate)
		t.Fatal("Tick did not return while creates were blocked: it is still doing blocking work inline")
	}

	// Every worker must be inside a create at the same time; serial execution
	// would never get past one.
	deadline := time.Now().Add(30 * time.Second)
	for atomic.LoadInt64(&drv.inFlight) < workers && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	got := atomic.LoadInt64(&drv.inFlight)
	close(drv.gate)
	if got != workers {
		t.Fatalf("%d creates at once with %d workers: the pool is not parallelising", got, workers)
	}
	if !sup.DrainForTest(60 * time.Second) {
		t.Fatal("convergence did not drain")
	}
	if got := sup.LiveCount(); got != n {
		t.Fatalf("converged %d of %d sandboxes", got, n)
	}
	if peak := drv.peakConcurrency(); peak != workers {
		t.Fatalf("peak concurrency %d, want exactly the pool size %d", peak, workers)
	}
}

// TestStuckSandboxDoesNotStallOthers: with convergence inline, a single VMM
// that never returns wedged the whole reconciler. The pool must isolate it.
func TestStuckSandboxDoesNotStallOthers(t *testing.T) {
	const n = 24
	drv := &slowDriver{delay: time.Millisecond, stuckID: "sb_disp00000000", release: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sup, _ := dispatchSetup(t, drv, n)
	sup.StartWorkers(ctx, 8)
	defer close(drv.release)

	sup.Tick(ctx)

	// Every sandbox except the stuck one must come up while it is still hung.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if sup.LiveCount() >= n-1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if got := sup.LiveCount(); got < n-1 {
		t.Fatalf("only %d of %d sandboxes converged while one VMM was hung: the hang is still contagious", got, n-1)
	}
	if _, live := sup.Get("sb_disp00000000"); live {
		t.Fatal("the deliberately stuck sandbox reported live")
	}
}

// TestEnqueueDedupsAndBounds: the queue is deliberately lossy because
// reconciliation is level-triggered, but it must never double-queue a sandbox
// (which would let one slow sandbox starve every other).
func TestEnqueueDedupsAndBounds(t *testing.T) {
	drv := &countingDriver{}
	sup, _ := dispatchSetup(t, drv, 0)

	if !sup.enqueue("sb_x") {
		t.Fatal("first enqueue rejected")
	}
	if sup.enqueue("sb_x") {
		t.Fatal("same sandbox queued twice")
	}
	// Fill past capacity: overflow must be refused, not grow the queue.
	accepted := 1
	for i := 0; i < reconcileQueueDepth+64; i++ {
		if sup.enqueue(fmt.Sprintf("sb_fill%d", i)) {
			accepted++
		}
	}
	if accepted > reconcileQueueDepth {
		t.Fatalf("accepted %d enqueues, queue capacity is %d", accepted, reconcileQueueDepth)
	}
	sup.workMu.Lock()
	inflight := len(sup.inflight)
	sup.workMu.Unlock()
	if inflight != accepted {
		t.Fatalf("inflight bookkeeping drifted: %d tracked, %d accepted — refused enqueues must not leak entries", inflight, accepted)
	}
}
