// Package reconcile is noded's level-triggered core (plan §5.4): the control
// plane writes desired state, the node continuously converges actual state.
// It also owns idle-pause enforcement, TTL expiry and the userspace OOM
// policy (§7.5) — pause is cheap and lossless, so pressure relief never
// destroys user state.
package reconcile

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// Supervisor owns live machines on this node and converges them toward
// desired state. One goroutine per machine for I/O; the loop itself is O(live
// machines) per tick with no nested scans.
type Supervisor struct {
	// network programs per-sandbox namespaces; nil means no networking.
	network      Network
	idleDestroy  bool
	suspendGrace time.Duration
	routeChanged func(sandboxID string) // never nil
	finalReading func(sandboxID string) // never nil

	mu   sync.RWMutex
	live map[string]*liveMachine
	// doomed machines were started but may not run, and could not be killed yet.
	doomed map[string]*liveMachine
	// reserved is the memory of sandboxes that are being started.
	reserved       map[string]int
	capacity       Capacity
	schedulableMiB int // 0 = no limit
	// netUp marks sandboxes whose network has been set up and not yet released.
	netUp map[string]bool
	// lostPauses are finished pauses the store does not know about yet.
	lostPauses map[string]pauseRecord
	// ops counts operations under way that Shutdown has to wait for. draining is
	// set when Shutdown begins and stopped when it ends; see beginStart.
	ops               int
	draining, stopped bool

	// startCtx ends when Shutdown begins and cancels the starts under way.
	startCtx     context.Context
	cancelStarts context.CancelFunc

	pressure    atomic.Bool // the host is short of memory
	freeDiskMiB func(path string) (int, error)

	store   store.Store
	driver  vmm.Driver
	log     Logger
	dataDir string
	nowFn   func() time.Time

	events chan Event
	subsMu sync.Mutex
	subs   map[chan Event]struct{}

	tplMu    sync.RWMutex
	tplCache map[string]tplEntry

	act *activity
	// Each kind of operation backs off on its own: a sandbox that will not start
	// must still be destroyed at once.
	starts, pauses, stops *backoff
	persistDelays         []time.Duration

	// locks serialises everything that changes a sandbox's machine, so that a
	// pause, a resume and a destroy of the same sandbox cannot interleave.
	locks keyedLocks
	wakes chan struct{} // slots for starts requested through Wake
	// wakeups are the sandboxes that slept only because the node was stopped.
	wakeups wakeList

	// Convergence worker pool. Tick enqueues; workers do the blocking VMM and
	// disk work. inflight dedups so a sandbox already queued or being worked
	// is never queued twice — without it a saturated pool would fill the queue
	// with duplicates of the same slow sandbox and starve every other one.
	work     chan string
	workMu   sync.Mutex
	inflight map[string]struct{}
	workers  atomic.Int32
	workerWG sync.WaitGroup
}

// liveMachine is a machine plus what is needed about its row without a query.
type liveMachine struct {
	m                            vmm.Machine
	orgID, projectID, templateID string
	createdAt, startedAt         time.Time
	lastActivityMS               int64
	memMiB                       int
	stopping                     bool // its exit is expected; guarded by Supervisor.mu
	woken                        bool // started by the node itself, see wakerecord.go
}

// Refusals, to be tested with errors.Is.
var (
	// ErrDestroyed: the sandbox is being or has been destroyed.
	ErrDestroyed = store.ErrDestroyed
	// ErrSuspended: the sandbox's organisation is suspended.
	ErrSuspended = store.ErrOrgSuspended
	// ErrNoCapacity: the node has no memory or disk left for it; try later.
	ErrNoCapacity = errors.New("node has no capacity")
	// ErrEgressQuota: the organisation has used up its egress for this month.
	ErrEgressQuota = errors.New("egress quota is used up")
	// ErrDraining: the node is shutting down; try later.
	ErrDraining = errors.New("node is shutting down")
)

const desiredRunning = "running"

// Upper bounds for work that no longer follows its caller's context. Drivers
// bound their own steps more tightly; these only stop a hung one from holding a
// sandbox's lock for ever.
const (
	startTimeout   = 10 * time.Minute
	pauseTimeout   = 30 * time.Minute // all of guest memory goes to disk
	destroyTimeout = 5 * time.Minute
	persistTimeout = 30 * time.Second
)

const (
	// maxStartFailures in a row put a sandbox in the error state.
	maxStartFailures = 8
	// stableAfter is how long a machine must live for its start to count as good.
	stableAfter = time.Minute
	// maxWakes bounds the starts that visitors of previews can cause at once.
	maxWakes = 16
)

var gaugeStartFailed = promauto.NewGauge(prometheus.GaugeOpts{
	Namespace: "substrate", Name: "sandboxes_start_failed",
	Help: "Sandboxes this node has given up starting",
})

// reconcileQueueDepth bounds queued convergence work. Level-triggered
// reconciliation makes overflow safe: the next tick re-derives the same needs.
const reconcileQueueDepth = 4096

// defaultReconcileWorkers is the convergence concurrency. Each worker may hold
// a VMM create/restore, so this also bounds simultaneous restores — which is
// the thing that would otherwise thrash disk and page cache after a restart.
const defaultReconcileWorkers = 16

func (s *Supervisor) workersRunning() bool { return s.workers.Load() > 0 }

// StartWorkers brings up the convergence pool. Callers that never start it
// keep the old inline behaviour, so this is an additive interface change.
func (s *Supervisor) StartWorkers(ctx context.Context, n int) {
	if n <= 0 {
		n = defaultReconcileWorkers
	}
	for i := 0; i < n; i++ {
		s.workerWG.Add(1)
		s.workers.Add(1)
		go func() {
			defer s.workerWG.Done()
			defer s.workers.Add(-1)
			for {
				select {
				case <-ctx.Done():
					return
				case id := <-s.work:
					s.converge(ctx, id, s.nowFn())
					s.workMu.Lock()
					delete(s.inflight, id)
					s.workMu.Unlock()
					metrics.SetReconcileQueueDepth(len(s.work))
					if s.releaseWake(id) {
						s.dispatchWakes(ctx, s.nowFn())
					}
				}
			}
		}()
	}
}

// enqueue schedules convergence for one sandbox, reporting whether it was
// accepted. Already-queued ids and a full queue both return false: neither is
// an error, because the next tick re-derives the work from current state.
func (s *Supervisor) enqueue(id string) bool {
	s.workMu.Lock()
	if _, dup := s.inflight[id]; dup {
		s.workMu.Unlock()
		return false
	}
	s.inflight[id] = struct{}{}
	s.workMu.Unlock()

	select {
	case s.work <- id:
		return true
	default:
		s.workMu.Lock()
		delete(s.inflight, id)
		s.workMu.Unlock()
		return false
	}
}

// DrainForTest blocks until the queue is empty and nothing is in flight.
func (s *Supervisor) DrainForTest(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		s.workMu.Lock()
		n := len(s.inflight)
		s.workMu.Unlock()
		if n == 0 && len(s.work) == 0 {
			return true
		}
		time.Sleep(time.Millisecond)
	}
	return false
}

// tplEntry is a cached template plus its expiry. The cache used to be
// write-once with no invalidation and no TTL: once a node had booted a
// template, an updated rootfs, kernel or warm command never took effect until
// noded restarted — so a template rebuilt to patch a vulnerable image kept
// booting the vulnerable one.
type tplEntry struct {
	tpl     *store.Template
	expires time.Time
}

// tplTTL bounds staleness even when the write did not pass through this node
// (a cell-mode node never sees the API call that changed a template).
const tplTTL = 30 * time.Second

// maxTplCache bounds the map. Templates are per-project and few, but nothing
// upstream guarantees that.
const maxTplCache = 1024

func (s *Supervisor) template(ctx context.Context, id string) (*store.Template, error) {
	now := s.nowFn()
	s.tplMu.RLock()
	e, ok := s.tplCache[id]
	s.tplMu.RUnlock()
	if ok && now.Before(e.expires) {
		return e.tpl, nil
	}
	tpl, err := s.store.GetTemplate(ctx, id)
	if err != nil {
		// Serve a stale entry rather than failing a start on a transient
		// store blip; freshness is best-effort, availability is not.
		if ok {
			return e.tpl, nil
		}
		return nil, err
	}
	s.tplMu.Lock()
	if len(s.tplCache) >= maxTplCache {
		for k, v := range s.tplCache {
			if now.After(v.expires) {
				delete(s.tplCache, k)
			}
		}
		if len(s.tplCache) >= maxTplCache {
			s.tplCache = map[string]tplEntry{}
		}
	}
	s.tplCache[id] = tplEntry{tpl: tpl, expires: now.Add(tplTTL)}
	s.tplMu.Unlock()
	return tpl, nil
}

// InvalidateTemplate drops a cached template so the next start re-reads it.
// Called by the API on write; the TTL covers writes this node never sees.
func (s *Supervisor) InvalidateTemplate(id string) {
	s.tplMu.Lock()
	delete(s.tplCache, id)
	s.tplMu.Unlock()
	// The change may be what makes failing sandboxes start.
	s.starts.resetTemplate(id)
}

type Event struct {
	SandboxID string
	// OrgID and ProjectID decide which tenant keys can see the event.
	OrgID     string
	ProjectID string
	Type      string
	Data      map[string]any
	TS        time.Time
}

// Logger is the subset of logging.Logger the supervisor needs.
type Logger interface {
	Debug(msg string, kv ...any)
	Info(msg string, kv ...any)
	Warn(msg string, kv ...any)
	Error(msg string, kv ...any)
}

func NewSupervisor(st store.Store, drv vmm.Driver, log Logger, dataDir string) *Supervisor {
	startCtx, cancelStarts := context.WithCancel(context.Background())
	return &Supervisor{
		suspendGrace:  DefaultSuspendGrace,
		routeChanged:  func(string) {},
		finalReading:  func(string) {},
		live:          map[string]*liveMachine{},
		doomed:        map[string]*liveMachine{},
		reserved:      map[string]int{},
		netUp:         map[string]bool{},
		lostPauses:    map[string]pauseRecord{},
		startCtx:      startCtx,
		cancelStarts:  cancelStarts,
		freeDiskMiB:   freeDiskMiB,
		store:         st,
		driver:        drv,
		log:           log,
		dataDir:       dataDir,
		nowFn:         time.Now,
		events:        make(chan Event, 1024),
		subs:          map[chan Event]struct{}{},
		tplCache:      map[string]tplEntry{},
		act:           newActivity(),
		starts:        newBackoff(10*time.Second, 10*time.Minute),
		pauses:        newBackoff(30*time.Second, 10*time.Minute),
		stops:         newBackoff(5*time.Second, 5*time.Minute),
		persistDelays: []time.Duration{50 * time.Millisecond, 200 * time.Millisecond, time.Second, 3 * time.Second},
		locks:         keyedLocks{m: map[string]*keyedLock{}},
		wakes:         make(chan struct{}, maxWakes),
		wakeups:       wakeList{next: map[string]time.Time{}, active: map[string]struct{}{}},
		work:          make(chan string, reconcileQueueDepth),
		inflight:      map[string]struct{}{},
	}
}

func (s *Supervisor) Subscribe() <-chan Event {
	s.subsMu.Lock()
	defer s.subsMu.Unlock()
	ch := make(chan Event, 256)
	s.subs[ch] = struct{}{}
	return ch
}

// emitFor emits an event about sb, attributed to its owner.
func (s *Supervisor) emitFor(sb *store.Sandbox, typ string, data map[string]any) {
	s.emit(Event{SandboxID: sb.ID, OrgID: sb.OrgID, ProjectID: sb.ProjectID, Type: typ, Data: data})
}

func (s *Supervisor) emit(ev Event) {
	if ev.TS.IsZero() {
		ev.TS = s.nowFn()
	}
	select {
	case s.events <- ev:
	default:
		// The ring is still non-blocking — emit is called while holding
		// per-sandbox locks, so blocking here would stall convergence. But a
		// dropped event is a lost AUDIT record, so it is counted, not just
		// logged: a Warn nobody greps is indistinguishable from never having
		// happened. The drain batches its inserts, which is what keeps the
		// consumer ahead of the producer in the first place.
		metrics.IncEventsDropped()
		s.log.Warn("event ring full; dropping", "sandbox", ev.SandboxID, "type", ev.Type)
	}
}

// eventBatchMax / eventBatchWait bound the drain's batching. Small enough that
// an idle node still persists an event within a tick, large enough that a
// lifecycle burst costs one round trip instead of dozens.
const eventBatchMax = 128
const eventBatchWait = 250 * time.Millisecond

// Events drains emitted events into persistence + subscribers. Run once.
//
// Events are persisted in BATCHES. One INSERT per event made the drain slower
// than the producer during a lifecycle burst, so the ring filled and emit
// discarded audit records — while usage samples on the very same store were
// already batched. Subscribers are still fed one event at a time, immediately,
// because SSE consumers want latency, not throughput.
func (s *Supervisor) Events(ctx context.Context) {
	batch := make([]*store.Event, 0, eventBatchMax)
	timer := time.NewTimer(eventBatchWait)
	defer timer.Stop()
	if !timer.Stop() {
		<-timer.C
	}
	timerArmed := false

	flush := func(ctx context.Context) {
		if len(batch) == 0 {
			return
		}
		if err := s.store.AppendEvents(ctx, batch); err != nil {
			s.log.Error("event batch persist failed", "events", len(batch), "err", err.Error())
			metrics.AddEventsDropped(len(batch))
		}
		batch = batch[:0]
	}

	for {
		select {
		case <-ctx.Done():
			// Persist what is already buffered under a fresh context: the run
			// context is dead, and flushing with it would fail every insert
			// and lose the tail of the audit trail on every restart.
			// Shutdown emits a burst of "paused" events just before this, so take
			// what is still in the ring as well.
			for n := len(s.events); n > 0; n-- {
				batch = append(batch, eventRow(<-s.events))
			}
			flushCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			flush(flushCtx)
			cancel()
			return
		case ev := <-s.events:
			batch = append(batch, eventRow(ev))
			// Fan out immediately; only persistence is batched.
			s.subsMu.Lock()
			for ch := range s.subs {
				select {
				case ch <- ev:
				default:
				}
			}
			s.subsMu.Unlock()

			if len(batch) >= eventBatchMax {
				flush(ctx)
				if timerArmed && !timer.Stop() {
					<-timer.C
				}
				timerArmed = false
				continue
			}
			if !timerArmed {
				timer.Reset(eventBatchWait)
				timerArmed = true
			}
		case <-timer.C:
			timerArmed = false
			flush(ctx)
		}
	}
}

func (s *Supervisor) Tier() string { return s.driver.Caps().Tier }

// CanPause reports whether this tier can pause. Without it, idle sandboxes are
// only reclaimed by their absolute TTL and memory must not be overcommitted.
func (s *Supervisor) CanPause() bool { return s.driver.Caps().Pause }

func (s *Supervisor) Get(id string) (vmm.Machine, bool) {
	if e := s.entry(id); e != nil {
		return e.m, true
	}
	return nil, false
}

func (s *Supervisor) entry(id string) *liveMachine {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.live[id]
}

// removeEntry drops e and reports whether it was still the registered one.
func (s *Supervisor) removeEntry(id string, e *liveMachine) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live[id] != e {
		return false
	}
	delete(s.live, id)
	return true
}

func (s *Supervisor) setStopping(e *liveMachine, v bool) {
	s.mu.Lock()
	e.stopping = v
	s.mu.Unlock()
}

// VMMpid exposes the host-side VMM/shim PID of a live sandbox for the usage
// sampler. It is not-ok for drivers that do not track a process.
func (s *Supervisor) VMMpid(id string) (int, bool) {
	m, ok := s.Get(id)
	if !ok {
		return 0, false
	}
	pr, hasPID := m.(interface{ VMMpid() (int, bool) })
	if !hasPID {
		return 0, false
	}
	return pr.VMMpid()
}

// CgroupPath exposes the host cgroup directory of a live sandbox. The usage
// sampler should prefer it to VMMpid: on tiers where guest code runs in several
// processes, one pid misses most of the CPU time.
func (s *Supervisor) CgroupPath(id string) (string, bool) {
	m, ok := s.Get(id)
	if !ok {
		return "", false
	}
	cg, ok := m.(interface{ CgroupPath() (string, bool) })
	if !ok {
		return "", false
	}
	return cg.CgroupPath()
}

func (s *Supervisor) LiveCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.live)
}

// LiveSandboxes snapshots the live sandbox ids for samplers.
func (s *Supervisor) LiveSandboxes() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.live))
	for id := range s.live {
		out = append(out, id)
	}
	return out
}

// Network programs and reclaims a sandbox's networking. Optional: a supervisor
// with none runs sandboxes with no network.
type Network interface {
	Setup(sandboxID string) (*vmm.NetInfo, error)
	Teardown(sandboxID string) error
}

// SetNetwork installs the network provider. Called once at wiring time.
func (s *Supervisor) SetNetwork(n Network) { s.network = n }

// SetRouteChangeHook has f called whenever a sandbox stops being reachable at
// the address it had: it was paused, stopped or marked for destruction. The
// preview gateway uses it to drop cached routes and open connections. Set it at
// wiring time. f runs under the sandbox's lock, so it must be quick and must not
// call the supervisor.
func (s *Supervisor) SetRouteChangeHook(f func(sandboxID string)) {
	if f == nil {
		f = func(string) {}
	}
	s.routeChanged = f
}

// SetFinalReadingHook has f called just before a machine is paused or killed,
// while its CPU counter still exists: what it used since the last sample is
// otherwise never billed. Nothing can be read of a machine that ends by itself.
// Set it at wiring time. f must be quick, as it may run at a shutdown for every
// sandbox at once, and it must not start or stop sandboxes.
func (s *Supervisor) SetFinalReadingHook(f func(sandboxID string)) {
	if f == nil {
		f = func(string) {}
	}
	s.finalReading = f
}

// SetIdleDestroy makes the idle TTL destroy sandboxes on a tier that cannot
// pause. It is off by default because it deletes tenant data; without it such a
// tier ignores the idle TTL.
func (s *Supervisor) SetIdleDestroy(v bool) { s.idleDestroy = v }

// setupNetwork gives a start a fresh namespace. Reusing one does not work: gVisor
// takes the address off the interface when it starts, so a second sandbox in the
// same namespace finds none and comes up without a network.
func (s *Supervisor) setupNetwork(id string) (*vmm.NetInfo, error) {
	if s.network == nil {
		return nil, nil
	}
	if err := s.teardownNetworkIfUp(id); err != nil {
		return nil, fmt.Errorf("release previous sandbox network: %w", err)
	}
	ni, err := s.network.Setup(id)
	if err != nil {
		return nil, fmt.Errorf("program sandbox network: %w", err)
	}
	s.mu.Lock()
	s.netUp[id] = true
	s.mu.Unlock()
	return ni, nil
}

func (s *Supervisor) teardownNetworkIfUp(id string) error {
	s.mu.RLock()
	up := s.netUp[id]
	s.mu.RUnlock()
	if !up {
		return nil
	}
	return s.teardownNetwork(id)
}

func (s *Supervisor) teardownNetwork(id string) error {
	if s.network == nil {
		return nil
	}
	if err := s.network.Teardown(id); err != nil {
		return err
	}
	s.mu.Lock()
	delete(s.netUp, id)
	s.mu.Unlock()
	return nil
}

// releaseNetwork gives a stopped sandbox's address back. Addresses are finite, so
// a failure stays recorded in netUp and Tick tries again. Call it only once the
// machine is confirmed dead.
func (s *Supervisor) releaseNetwork(id string) {
	if err := s.teardownNetworkIfUp(id); err != nil {
		s.log.Warn("network teardown failed; will retry", "sandbox", id, "err", err.Error())
	}
}

func isDestroyed(sb *store.Sandbox) bool {
	return sb.Desired == store.DesiredDestroyed || sb.State == store.StateDestroying || sb.State == store.StateDestroyed
}

func ptr[T any](v T) *T { return &v }

// persist applies a transition that records something which has already happened,
// so it keeps trying for a while and ignores the cancellation of ctx.
func (s *Supervisor) persist(ctx context.Context, id string, p store.SandboxPatch) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), persistTimeout)
	defer cancel()
	var err error
	for i := 0; ; i++ {
		err = s.store.TransitionSandbox(ctx, id, nil, p)
		permanent := errors.Is(err, store.ErrDestroyed) || errors.Is(err, store.ErrNotFound) || errors.Is(err, store.ErrConflict)
		if err == nil || permanent || i >= len(s.persistDelays) {
			return err
		}
		select {
		case <-time.After(s.persistDelays[i]):
		case <-ctx.Done():
			return err
		}
	}
}

func (s *Supervisor) persistPaused(ctx context.Context, id, ref string) error {
	return s.persist(ctx, id, store.SandboxPatch{
		State: ptr(store.StatePaused), PauseRef: &ref, PausedAt: ptr(s.nowFn()),
	})
}

// beginOp registers work that Shutdown must wait for.
func (s *Supervisor) beginOp() (end func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.beginOpLocked()
}

func (s *Supervisor) beginOpLocked() (end func()) {
	s.ops++
	return func() {
		s.mu.Lock()
		s.ops--
		s.mu.Unlock()
	}
}

// beginStart is beginOp for work that may start a machine. Checking and counting
// are one step, so Shutdown either prevents the start or knows about it.
func (s *Supervisor) beginStart() (end func(), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.draining {
		return nil, ErrDraining
	}
	return s.beginOpLocked(), nil
}

func (s *Supervisor) isDraining() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.draining
}

// cancelOnDrain derives a context that also ends when Shutdown begins.
func (s *Supervisor) cancelOnDrain(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.startCtx, cancel)
	return ctx, func() { stop(); cancel() }
}

// EnsureRunning starts a sandbox that is not live, restoring it if it is paused.
//
// Only sb.ID is used. The row is read again under the sandbox's lock, because
// the caller's copy may predate a pause or a destroy; sb is not updated. Errors
// match ErrDestroyed, ErrSuspended, ErrEgressQuota, ErrNoCapacity and ErrDraining.
//
// ctx covers the wait for the lock. Once the start begins it runs to its end:
// a caller who hangs up must not leave a machine that no row knows about.
//
// If a paused sandbox cannot be restored, it stays paused and the error is
// returned; it is not booted from its disk instead. The exception is an image
// that an earlier, failed restore already used up: the memory is lost then, and
// the "running" event says so.
func (s *Supervisor) EnsureRunning(ctx context.Context, sb *store.Sandbox, tpl *store.Template, netInfo *vmm.NetInfo) error {
	s.Touch(sb.ID)
	s.starts.reset(sb.ID) // someone asked, so earlier failures no longer count
	return s.start(ctx, sb.ID, tpl, netInfo, startAsked)
}

// Resume brings a paused sandbox back; implicit on any API touch (§3.6).
func (s *Supervisor) Resume(ctx context.Context, sb *store.Sandbox, tpl *store.Template, netInfo *vmm.NetInfo) error {
	return s.EnsureRunning(ctx, sb, tpl, netInfo)
}

// Wake makes a sandbox live for the preview gateway. Concurrent calls for one
// sandbox share one start, and the number of starts it causes at once is bounded.
// When ctx ends Wake returns, but a start already under way continues.
func (s *Supervisor) Wake(ctx context.Context, sandboxID string) error {
	if _, live := s.Get(sandboxID); live {
		s.Touch(sandboxID)
		return nil
	}
	result := make(chan error, 1)
	go func() {
		select {
		case s.wakes <- struct{}{}:
			defer func() { <-s.wakes }()
		case <-ctx.Done():
			return
		}
		result <- s.wake(ctx, sandboxID)
	}()
	select {
	case err := <-result:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Supervisor) wake(ctx context.Context, id string) error {
	sb, err := s.store.GetSandbox(ctx, id)
	if err != nil {
		return err
	}
	if isDestroyed(sb) {
		return ErrDestroyed
	}
	tpl, err := s.template(ctx, sb.TemplateID)
	if err != nil {
		return fmt.Errorf("template %s: %w", sb.TemplateID, err)
	}
	return s.EnsureRunning(ctx, sb, tpl, nil)
}

// startReason says why a sandbox is being started.
type startReason int

const (
	// startAsked: somebody wants to use it. Refused once the egress quota is
	// used up.
	startAsked startReason = iota
	// startAuto: it should be running and is not. Never resumes a paused sandbox.
	startAuto
	// startAfterSnapshot: it ran until a moment ago.
	startAfterSnapshot
	// startWake: the node's stop paused it. Only resumes a paused sandbox, with the
	// same refusals as startAsked.
	startWake
)

// start takes the lock, starts the sandbox and keeps count of failures.
func (s *Supervisor) start(ctx context.Context, id string, tpl *store.Template, netInfo *vmm.NetInfo, why startReason) error {
	if why == startAsked {
		defer s.beginAsked()()
	}
	unlock, err := s.locks.lock(ctx, id)
	if err != nil {
		return err
	}
	defer unlock()
	err = s.startLocked(ctx, id, tpl, netInfo, why)
	switch {
	case err == nil, errors.Is(err, ErrDestroyed), errors.Is(err, ErrSuspended), errors.Is(err, ErrEgressQuota),
		errors.Is(err, store.ErrNotFound), errors.Is(err, errNoWake), s.isDraining():
	case errors.Is(err, ErrNoCapacity):
		s.starts.postpone(id, s.nowFn())
		if why == startAsked && errors.Is(err, errNoMemory) {
			s.yieldWakes()
		}
	default:
		s.starts.fail(id, tpl.ID, s.nowFn())
	}
	return err
}

func (s *Supervisor) startLocked(ctx context.Context, id string, tpl *store.Template, netInfo *vmm.NetInfo, why startReason) error {
	if e := s.entry(id); e != nil {
		select {
		case <-e.m.Done(): // dead, but watch has not come round to it yet
			s.machineExited(id, e)
		default:
			s.mu.RLock()
			stopping := e.stopping
			s.mu.RUnlock()
			if stopping {
				return ErrDestroyed // a destroy that could not kill it yet
			}
			return nil
		}
	}
	if err := s.killDoomed(id); err != nil {
		return fmt.Errorf("previous machine is still running: %w", err)
	}
	end, err := s.beginStart()
	if err != nil {
		return err
	}
	defer end()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), startTimeout)
	defer cancel()

	sb, err := s.store.GetSandbox(ctx, id)
	if err != nil {
		return err
	}
	if isDestroyed(sb) {
		return ErrDestroyed
	}
	if sb, err = s.recoverLostPause(ctx, sb); err != nil {
		return err
	}
	paused := sb.State == store.StatePaused
	if why == startAuto && (paused || sb.Desired == string(store.StatePaused)) {
		return nil
	}
	var wake wakeRecord
	if why == startWake {
		if wake, err = s.wakeDue(sb); err != nil {
			return err
		}
	}
	if err := s.refuseSuspended(ctx, sb); err != nil {
		return err
	}
	if why == startAsked || why == startWake {
		if err := s.refuseOverEgress(ctx, sb); err != nil {
			return err
		}
	}
	if paused && (sb.PauseRef == "" || !s.CanPause()) {
		return errors.New("paused sandbox cannot be restored: its pause image is unknown or this tier cannot load it")
	}
	release, err := s.admit(sb)
	if err != nil {
		return err
	}
	defer release()
	if !paused {
		// Left by a pause that was cut off. The disk is about to change, and only a
		// paused row may lead to an image; a database restored from a backup can
		// have one again.
		if err := s.removePauseImage(id); err != nil {
			return fmt.Errorf("remove an old pause image: %w", err)
		}
	}

	if netInfo == nil {
		if netInfo, err = s.setupNetwork(id); err != nil {
			return err
		}
	}
	spec := vmm.Spec{
		ID: id,
		Template: vmm.TemplateSpec{
			Name:       tpl.Name,
			RootfsPath: tpl.RootfsPath,
			KernelPath: tpl.KernelPath,
			MemMiB:     sb.MemMiB,
			VCPUs:      sb.VCPUs,
			WarmCmd:    tpl.WarmCmd,
		},
		Net:     netInfo,
		WorkDir: s.workdir(id),
	}
	begun := s.nowFn()
	driverCtx, stopDriver := s.cancelOnDrain(ctx)
	defer stopDriver()
	var m vmm.Machine
	restored := paused
	if paused {
		mem, snap, _ := strings.Cut(sb.PauseRef, "|")
		restored = !imageSpent(mem)
		m, err = s.driver.Restore(driverCtx, spec, mem, snap)
		if errors.Is(err, vmm.ErrImageLost) {
			s.log.Warn("could not load the pause image", "sandbox", id, "err", err.Error())
			restored = false
			m, err = s.driver.Create(driverCtx, spec)
		}
	} else {
		// A pause ref on a row that is not paused was already used, and the disk
		// has changed since. Loading it again would corrupt the filesystem.
		m, err = s.driver.Create(driverCtx, spec)
	}
	if err != nil {
		s.releaseNetwork(id)
		if errors.Is(err, vmm.ErrNoCapacity) {
			return fmt.Errorf("%w: %w", ErrNoCapacity, err)
		}
		return fmt.Errorf("start machine: %w", err)
	}

	// The row is written before anyone can use the machine. A running guest whose
	// row still offers its old pause image, or says destroyed, is the one state
	// that must not exist, so without this write the machine goes.
	now := s.nowFn()
	patch := store.SandboxPatch{
		State: ptr(store.StateRunning), PauseRef: ptr(""), Error: ptr(""),
		StartedAt: &now, PausedAt: &time.Time{}, DiskInitialised: ptr(true),
	}
	if sb.Desired != desiredRunning {
		patch.Desired = ptr(desiredRunning)
	}
	e := &liveMachine{
		m: m, orgID: sb.OrgID, projectID: sb.ProjectID, templateID: sb.TemplateID,
		createdAt: sb.CreatedAt, lastActivityMS: sb.LastActivityMS, memMiB: sb.MemMiB, startedAt: now,
	}
	if why == startWake {
		// Before anyone sees the machine: with the old clock it could be taken for
		// idle at once.
		active := wake.activeBeforeWake(sb.TTLIdleSecs, now)
		e.woken, e.lastActivityMS = true, max(sb.LastActivityMS, active.UnixMilli())
		s.activeAt(id, active)
	}
	if err := s.persist(ctx, id, patch); err != nil {
		s.abandon(id, e)
		return fmt.Errorf("record started machine: %w", err)
	}
	if !s.register(id, e) {
		s.abandon(id, e)
		return ErrDraining
	}
	if err := s.forgetWake(id); err != nil {
		// Harmless: it belongs to a run that is over.
		s.log.Warn("wake record left behind", "sandbox", id, "err", err.Error())
	}

	latMS := now.Sub(begun).Milliseconds()
	metrics.ObserveRestore(float64(latMS), restored)
	data := map[string]any{
		"restore_ms": latMS, "restored": restored, "cold_restart": !restored && sb.DiskInitialised,
	}
	if why == startWake {
		data["reason"] = "node_restarted"
	}
	if paused && !restored {
		data["memory_lost"] = true
		s.log.Warn("the pause image could not be used; the sandbox booted from its disk and its memory is lost", "sandbox", id)
	}
	s.emitFor(sb, "running", data)
	s.log.Info("sandbox running", "sandbox", id, "latency_ms", latMS, "restored", restored)
	return nil
}

// imageSpent reports whether a pause image is gone, asked before the driver is
// told to restore it. The hv driver deletes the image just before the guest
// resumes. If that restore then fails, the next one finds no image and boots the
// sandbox from its disk, without a way to tell its caller.
func imageSpent(memFile string) bool {
	if !filepath.IsAbs(memFile) {
		return false // not a file; only the driver knows what it names
	}
	_, err := os.Stat(memFile)
	return errors.Is(err, fs.ErrNotExist)
}

// register makes a machine available and starts watching it. It refuses once
// Shutdown has finished, because nobody would stop the machine any more.
func (s *Supervisor) register(id string, e *liveMachine) bool {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return false
	}
	s.live[id] = e
	s.mu.Unlock()
	go s.watch(id, e)
	return true
}

// abandon stops a machine that was started but cannot be kept. If it does not
// die it is remembered as doomed: its memory stays reserved, nothing else may
// start for this sandbox, and Tick keeps trying to kill it.
func (s *Supervisor) abandon(id string, e *liveMachine) {
	s.mu.Lock()
	s.doomed[id] = e
	s.mu.Unlock()
	if err := s.killDoomed(id); err != nil {
		s.log.Error("could not stop an abandoned machine; will retry", "sandbox", id, "err", err.Error())
		return
	}
	s.releaseNetwork(id)
}

func (s *Supervisor) killDoomed(id string) error {
	s.mu.RLock()
	e := s.doomed[id]
	s.mu.RUnlock()
	if e == nil {
		return nil
	}
	if err := e.m.Kill(); err != nil {
		return err
	}
	s.mu.Lock()
	if s.doomed[id] == e {
		delete(s.doomed, id)
	}
	s.mu.Unlock()
	return nil
}

// refuseOverEgress keeps a new start from adding traffic that nobody pays for.
// Sandboxes that already run are cut off by the network layer instead.
func (s *Supervisor) refuseOverEgress(ctx context.Context, sb *store.Sandbox) error {
	egress, err := s.store.OrgEgressState(ctx, sb.OrgID, s.nowFn())
	if err != nil {
		return fmt.Errorf("check egress quota: %w", err)
	}
	if egress.Exceeded() {
		return ErrEgressQuota
	}
	return nil
}

func (s *Supervisor) refuseSuspended(ctx context.Context, sb *store.Sandbox) error {
	// Unlike orgSuspended this refuses if the org cannot be read:
	// a suspension must not be outrun by a resume.
	org, err := s.store.GetOrg(ctx, sb.OrgID)
	if err != nil {
		return fmt.Errorf("check organisation: %w", err)
	}
	if org.SuspendedAt != nil {
		return ErrSuspended
	}
	return nil
}

func (s *Supervisor) workdir(id string) string {
	return s.dataDir + "/sandboxes/" + id
}

// pauseDir is where the driver may put the sandbox's pause image.
func (s *Supervisor) pauseDir(id string) string { return filepath.Join(s.workdir(id), "pause") }

// removePauseImage removes it for good, along with what a pause left unfinished.
func (s *Supervisor) removePauseImage(id string) error {
	dir := s.pauseDir(id)
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	return syncDir(filepath.Dir(dir))
}

// watch notices a machine that dies, for whatever reason.
func (s *Supervisor) watch(id string, e *liveMachine) {
	<-e.m.Done()
	s.machineExited(id, e)
}

func (s *Supervisor) machineExited(id string, e *liveMachine) {
	if !s.removeEntry(id, e) {
		return
	}
	s.mu.RLock()
	expected := e.stopping
	s.mu.RUnlock()
	if expected {
		return
	}
	// A sandbox that keeps dying right after its start is as broken as one that
	// does not start, and must not be restarted every tick for ever.
	if now := s.nowFn(); now.Sub(e.startedAt) < stableAfter {
		s.starts.fail(id, e.templateID, now)
	} else {
		s.starts.reset(id)
	}
	s.emit(Event{SandboxID: id, OrgID: e.orgID, ProjectID: e.projectID, Type: "machine_exited"})
}

// Adopt takes over machines that survived the previous agent, as returned by the
// driver at boot. Call it before StartWorkers and the first Tick, or a second
// machine would be started for each. One whose sandbox is gone is killed.
func (s *Supervisor) Adopt(ms []vmm.Machine) {
	for _, m := range ms {
		s.adopt(m)
	}
}

func (s *Supervisor) adopt(m vmm.Machine) {
	ctx, cancel := context.WithTimeout(context.Background(), startTimeout)
	defer cancel()
	id := m.ID()
	unlock, err := s.locks.lock(ctx, id)
	if err != nil {
		s.log.Error("could not adopt a machine", "sandbox", id, "err", err.Error())
		return
	}
	defer unlock()
	if s.entry(id) != nil {
		return
	}
	s.mu.Lock()
	if s.network != nil {
		s.netUp[id] = true // it runs in the namespace the last agent made
	}
	s.mu.Unlock()

	e := &liveMachine{m: m, startedAt: s.nowFn(), createdAt: s.nowFn()}
	sb, err := s.store.GetSandbox(ctx, id)
	if err == nil {
		e.orgID, e.projectID, e.templateID = sb.OrgID, sb.ProjectID, sb.TemplateID
		e.createdAt, e.lastActivityMS, e.memMiB = sb.CreatedAt, sb.LastActivityMS, sb.MemMiB
		// The guest is running, so any pause image is out of date.
		patch := store.SandboxPatch{
			State: ptr(store.StateRunning), PauseRef: ptr(""), Error: ptr(""), PausedAt: &time.Time{}, DiskInitialised: ptr(true),
		}
		if sb.StartedAt == nil {
			// The last agent died before it could record the first start. Pause and
			// wake records need the time to tell one run from another.
			patch.StartedAt = &e.startedAt
		}
		err = s.persist(ctx, id, patch)
	}
	if err == nil {
		err = errors.Join(s.clearPauseRecord(id), s.forgetWake(id))
	}
	if err != nil {
		// Gone, or not known to be safe: without the writes above, a later crash
		// could load an old image over the disk. The sandbox restarts from its disk.
		s.log.Warn("stopping a surviving machine that cannot be adopted", "sandbox", id, "err", err.Error())
		s.abandon(id, e)
		return
	}
	if !s.register(id, e) {
		s.abandon(id, e)
		return
	}
	if err := s.removePauseImage(id); err != nil {
		// Nothing would load it, but it holds the guest's memory and takes up space.
		s.log.Warn("unfinished pause image left behind", "sandbox", id, "err", err.Error())
	}
	s.emitFor(sb, "adopted", nil)
	s.log.Info("adopted running sandbox", "sandbox", id)
}

// Pause snapshots a live sandbox and frees its RAM (plan §3.6).
//
// ctx covers only the wait for the lock. The VMM is gone once the driver is
// done, so giving up between that and the store write would lose the guest.
//
// A paused sandbox stays paused, even one that the node was going to wake.
func (s *Supervisor) Pause(ctx context.Context, id string) error {
	return s.pause(ctx, id, pauseRequested, nil)
}

const pauseRequested = "requested"

// pause is Pause with a reason for the event and an optional condition, checked
// under the lock, without which nothing happens.
func (s *Supervisor) pause(ctx context.Context, id, reason string, still func(*store.Sandbox) bool) error {
	unlock, err := s.locks.lock(ctx, id)
	if err != nil {
		return err
	}
	defer unlock()
	defer s.beginOp()()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pauseTimeout)
	defer cancel()
	e := s.entry(id)
	if e == nil {
		if reason == pauseRequested {
			if paused, err := s.keepPaused(ctx, id); paused || err != nil {
				return err
			}
		}
		return vmm.ErrMachineGone
	}
	if !e.m.Caps().Pause {
		return vmm.ErrUnsupported
	}
	sb, err := s.store.GetSandbox(ctx, id)
	if err != nil {
		return err
	}
	if still != nil && !still(sb) {
		return nil
	}
	if _, err = s.pauseLocked(ctx, sb, reason); err != nil {
		s.pauses.fail(id, sb.TemplateID, s.nowFn())
		return err
	}
	s.pauses.reset(id)
	return nil
}

// pauseLocked returns the ref to restore from. The caller holds the lock; ctx
// bounds the driver, not the writes that follow it.
func (s *Supervisor) pauseLocked(ctx context.Context, sb *store.Sandbox, reason string) (string, error) {
	id := sb.ID
	e := s.entry(id)
	if e == nil {
		return "", vmm.ErrMachineGone
	}
	if isDestroyed(sb) {
		return "", ErrDestroyed
	}
	s.setStopping(e, true)
	s.finalReading(id)
	ref, err := e.m.Pause(ctx, s.pauseDir(id))
	if err != nil {
		s.setStopping(e, false)
		select {
		case <-e.m.Done(): // it did not survive the attempt
			s.machineExited(id, e)
		default:
		}
		return "", err
	}
	s.savePauseRecord(id, pauseRecord{Ref: ref, StartedAtMS: startedMS(sb)})
	err = s.persistPaused(ctx, id, ref)
	s.removeEntry(id, e)
	s.releaseNetwork(id)
	s.routeChanged(id)
	if err != nil {
		return "", fmt.Errorf("record pause: %w", err)
	}
	if err := s.clearPauseRecord(id); err != nil {
		s.log.Warn("pause record left behind", "sandbox", id, "err", err.Error())
	}
	s.emitFor(sb, "paused", map[string]any{"reason": reason})
	return ref, nil
}

// Destroy stops a sandbox and removes everything kept for it: machine, driver
// state, network, disk. Snapshots of a destroyed lineage are gone by definition
// (plan §5.5 GC semantics).
//
// The intent is recorded first, and the row says "destroying" until every step
// has worked, so a failure or a crash anywhere is picked up again by Tick. All
// steps can be repeated. Destroying a destroyed sandbox does nothing.
func (s *Supervisor) Destroy(ctx context.Context, id string) error {
	return s.destroyIf(ctx, id, nil)
}

// destroyIf is Destroy with an optional condition, checked under the lock,
// without which nothing happens.
func (s *Supervisor) destroyIf(ctx context.Context, id string, still func() bool) error {
	unlock, err := s.locks.lock(ctx, id)
	if err != nil {
		return err
	}
	defer unlock()
	defer s.beginOp()()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), destroyTimeout)
	defer cancel()
	if still != nil && !still() {
		return nil
	}
	if err := s.destroyLocked(ctx, id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return err
		}
		s.stops.fail(id, "", s.nowFn())
		s.log.Warn("destroy incomplete; will retry", "sandbox", id, "err", err.Error())
		return err
	}
	for _, b := range []*backoff{s.starts, s.pauses, s.stops} {
		b.reset(id)
	}
	s.forgetActivity(id)
	return nil
}

func (s *Supervisor) destroyLocked(ctx context.Context, id string) error {
	markErr := s.persist(ctx, id, store.SandboxPatch{Desired: ptr(store.DesiredDestroyed), State: ptr(store.StateDestroying)})
	switch {
	case errors.Is(markErr, ErrDestroyed):
		if !s.holdsAnything(id) {
			return s.forgetWake(id)
		}
	case markErr != nil && !errors.Is(markErr, store.ErrNotFound):
		return fmt.Errorf("record destroy: %w", markErr)
	}
	s.routeChanged(id)

	// Nothing the machine uses may be freed before it is confirmed dead.
	if e := s.entry(id); e != nil {
		s.setStopping(e, true)
		s.finalReading(id)
		if err := e.m.Kill(); err != nil {
			return fmt.Errorf("kill machine: %w", err)
		}
		s.removeEntry(id, e)
	}
	if err := s.killDoomed(id); err != nil {
		return fmt.Errorf("kill machine: %w", err)
	}
	if c, ok := s.driver.(vmm.Cleaner); ok {
		if err := c.Cleanup(ctx, id); err != nil {
			return fmt.Errorf("driver cleanup: %w", err)
		}
	}
	if err := s.teardownNetwork(id); err != nil {
		return fmt.Errorf("network teardown: %w", err)
	}
	if err := os.RemoveAll(s.workdir(id)); err != nil {
		return fmt.Errorf("remove workdir: %w", err)
	}
	if err := errors.Join(s.clearPauseRecord(id), s.forgetWake(id)); err != nil {
		return err
	}
	if errors.Is(markErr, store.ErrNotFound) {
		return markErr // cleaned up all the same, but there is no row to finish
	}
	if err := s.persist(ctx, id, store.SandboxPatch{
		Desired: ptr(store.DesiredDestroyed), State: ptr(store.StateDestroyed), PauseRef: ptr(""), DiskInitialised: ptr(false),
	}); err != nil {
		return fmt.Errorf("record destroyed: %w", err)
	}
	if sb, err := s.store.GetSandbox(ctx, id); err != nil {
		s.log.Warn("destroyed event lost", "sandbox", id, "err", err.Error())
	} else {
		s.emitFor(sb, "destroyed", nil)
	}
	return nil
}

func (s *Supervisor) holdsAnything(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.live[id] != nil || s.doomed[id] != nil || s.netUp[id]
}

// leftovers lists sandboxes with something to clean up that no row points to: a
// machine that would not die, or a network that would not go away.
func (s *Supervisor) leftovers() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var ids []string
	for id := range s.doomed {
		ids = append(ids, id)
	}
	for id := range s.netUp {
		if s.live[id] == nil && s.doomed[id] == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

// reap retries cleaning up leftovers. It does nothing for a healthy sandbox.
func (s *Supervisor) reap(ctx context.Context, id string) {
	if !slices.Contains(s.leftovers(), id) {
		return
	}
	unlock, err := s.locks.lock(ctx, id)
	if err != nil {
		return
	}
	defer unlock()
	defer s.beginOp()()
	if s.entry(id) != nil {
		return
	}
	err = s.killDoomed(id)
	if err == nil {
		err = s.teardownNetworkIfUp(id)
	}
	if err != nil {
		s.stops.fail(id, "", s.nowFn())
		s.log.Warn("cleanup after a stopped machine failed; will retry", "sandbox", id, "err", err.Error())
		return
	}
	s.stops.reset(id)
}

// Tick is the periodic convergence pass: desired vs actual, idle pauses, TTLs.
//
// Tick DISPATCHES; it does not converge. It decides from the rows and memory
// alone and hands each sandbox needing attention to a bounded worker pool, so
// that one slow snapshot cannot stall TTLs, destroys and idle pauses for the
// whole node. Reconciliation is level-triggered, so the queue is deliberately
// LOSSY: the next tick derives the same need again.
//
// With no workers started (tests, embedders) Tick converges inline.
func (s *Supervisor) Tick(ctx context.Context) {
	if s.isDraining() {
		return
	}
	s.flushActivityIfDue(ctx)
	sbs, err := s.store.SandboxesForReconcile(ctx)
	if err != nil {
		s.log.Error("reconcile list failed", "err", err)
		return
	}
	now := s.nowFn()
	var ids []string
	for _, id := range s.leftovers() {
		if s.stops.ready(id, now) {
			ids = append(ids, id)
		}
	}
	for _, sb := range sbs {
		if s.needsConverge(sb, now) {
			ids = append(ids, sb.ID)
		}
	}
	gaugeStartFailed.Set(float64(s.starts.countAtLeast(maxStartFailures)))

	async := s.workersRunning()
	queued, dropped := 0, 0
	for _, id := range ids {
		if !async {
			s.converge(ctx, id, now)
			continue
		}
		if s.enqueue(id) {
			queued++
		} else {
			dropped++
		}
	}
	s.loadWakeList(now)
	s.dispatchWakes(ctx, now)
	metrics.SetReconcileQueueDepth(len(s.work))
	if dropped > 0 {
		metrics.AddReconcileDropped(dropped)
		s.log.Warn("reconcile queue saturated; deferring to next tick",
			"queued", queued, "deferred", dropped)
	}
}

// needsConverge is a pure predicate over one row plus memory: no I/O, so the
// dispatch loop stays cheap. A healthy live sandbox must come out false, or every
// tick would read the full row of every sandbox on the node.
func (s *Supervisor) needsConverge(sb store.ReconcileRow, now time.Time) bool {
	_, live := s.Get(sb.ID)
	if sb.Desired == store.DesiredDestroyed {
		return s.stops.ready(sb.ID, now)
	}
	if sb.OrgSuspended {
		// TTLs stand still during a suspension: see store.SetOrgSuspended.
		return s.suspensionPending(sb, live, now) && s.stops.ready(sb.ID, now)
	}
	if pastDeadline(sb.TTLAbsoluteSecs, sb.CreatedAt, now) {
		return s.stops.ready(sb.ID, now)
	}
	if sb.Desired == string(store.StatePaused) {
		return live && s.CanPause() && s.pauses.ready(sb.ID, now)
	}
	if !live {
		if sb.State == store.StatePaused {
			return false
		}
		if s.starts.failures(sb.ID) >= maxStartFailures {
			return sb.State != store.StateError // given up, but not on record yet
		}
		return s.starts.ready(sb.ID, now)
	}
	return (s.CanPause() || s.idleDestroy) && s.pauses.ready(sb.ID, now) &&
		s.isIdle(sb.ID, sb.TTLIdleSecs, sb.LastActivityMS, sb.CreatedAt, now)
}

func pastDeadline(ttlSecs int, createdAt, now time.Time) bool {
	return ttlSecs > 0 && now.Sub(createdAt) > time.Duration(ttlSecs)*time.Second
}

// converge applies the desired state for ONE sandbox. It re-reads the row rather
// than trusting the dispatch snapshot, and whatever it calls checks again under
// the sandbox's lock.
func (s *Supervisor) converge(ctx context.Context, id string, now time.Time) {
	if s.isDraining() {
		return
	}
	s.reap(ctx, id)
	sb, err := s.store.GetSandbox(ctx, id)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Warn("reconcile read failed", "sandbox", id, "err", err.Error())
		} else {
			s.dropWake(ctx, id, "it no longer exists")
		}
		return
	}
	// Destroy logs its own failures, and Tick comes back to them.
	if isDestroyed(sb) {
		_ = s.Destroy(ctx, id)
		return
	}
	if since, suspended := s.orgSuspended(ctx, sb.OrgID); suspended {
		// From here on it is like any other paused sandbox of a suspended org.
		s.dropWake(ctx, id, "its organisation is suspended")
		s.enforceSuspension(ctx, sb, since)
		return
	}
	// Absolute TTL is enforced regardless of residency: a paused sandbox must
	// still be destroyed at its deadline, otherwise idle-paused sandboxes pin
	// their disk forever and TTL limits are evadable by pausing first.
	if pastDeadline(sb.TTLAbsoluteSecs, sb.CreatedAt, now) {
		s.emitFor(sb, "ttl_expired", nil)
		_ = s.Destroy(ctx, id)
		return
	}
	_, live := s.Get(id)
	switch {
	case live && sb.Desired == string(store.StatePaused):
		if err := s.pause(ctx, id, "desired", nil); err != nil {
			s.log.Warn("pause failed", "sandbox", id, "err", err.Error())
		}
	case live:
		s.enforceIdleTTL(ctx, sb, now)
	case s.isWaking(id):
		s.convergeWake(ctx, sb, now)
	case sb.State != store.StatePaused && sb.Desired != string(store.StatePaused):
		s.convergeStart(ctx, sb, now)
	}
}

// convergeStart starts a sandbox that should be running, and gives up after
// maxStartFailures in a row until EnsureRunning or a template change resets the
// count. Each attempt can cost a disk copy and a VMM, so retrying for ever is
// not free.
func (s *Supervisor) convergeStart(ctx context.Context, sb *store.Sandbox, now time.Time) {
	if s.starts.failures(sb.ID) < maxStartFailures {
		if !s.starts.ready(sb.ID, now) {
			return
		}
		tpl, err := s.template(ctx, sb.TemplateID)
		switch {
		case err == nil:
			err = s.start(ctx, sb.ID, tpl, nil, startAuto)
		case errors.Is(err, store.ErrNotFound):
			s.starts.fail(sb.ID, sb.TemplateID, now)
		default: // a store that cannot answer says nothing about the sandbox
			s.starts.postpone(sb.ID, now)
		}
		if err == nil {
			return
		}
		s.log.Warn("converge start failed", "sandbox", sb.ID, "failures", s.starts.failures(sb.ID), "err", err.Error())
		if s.starts.failures(sb.ID) < maxStartFailures {
			return
		}
	}
	// The cause stays in the log: driver errors name host paths, and tenants can
	// read both the row and the event.
	msg := fmt.Sprintf("sandbox could not be started after %d attempts", maxStartFailures)
	err := s.store.TransitionSandbox(ctx, sb.ID,
		[]store.SandboxState{store.StateCreating, store.StateRunning, store.StateArchived, store.StateError},
		store.SandboxPatch{State: ptr(store.StateError), Error: &msg})
	if err != nil {
		s.log.Warn("could not record a failed sandbox", "sandbox", sb.ID, "err", err.Error())
		return // the next tick comes back here
	}
	s.log.Error("giving up on starting a sandbox", "sandbox", sb.ID, "failures", maxStartFailures)
	s.emitFor(sb, "start_failed", map[string]any{"attempts": maxStartFailures})
}

func (s *Supervisor) enforceIdleTTL(ctx context.Context, sb *store.Sandbox, now time.Time) {
	idle := func(sb *store.Sandbox) bool {
		return s.isIdle(sb.ID, sb.TTLIdleSecs, sb.LastActivityMS, sb.CreatedAt, now)
	}
	if !idle(sb) {
		return
	}
	if !s.CanPause() {
		if s.idleDestroy {
			s.emitFor(sb, "idle_expired", nil)
			_ = s.Destroy(ctx, sb.ID) // logs its own failure and is retried
		}
		return
	}
	// Checked again under the lock: a request may have arrived meanwhile.
	if err := s.pause(ctx, sb.ID, "idle", idle); err != nil {
		s.log.Warn("idle pause failed", "sandbox", sb.ID, "err", err.Error())
	}
}

func eventRow(ev Event) *store.Event {
	data, _ := jsonMarshal(ev.Data)
	return &store.Event{
		ID: eventID(), TS: ev.TS, OrgID: ev.OrgID, ProjectID: ev.ProjectID,
		SandboxID: ev.SandboxID, Type: ev.Type, Data: data,
	}
}

func eventID() string {
	b := make([]byte, 9)
	rand.Read(b)
	return "ev_" + hex.EncodeToString(b)
}

func jsonMarshal(m map[string]any) ([]byte, error) {
	if m == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(m)
}
