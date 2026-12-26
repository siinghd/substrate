package reconcile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
	"github.com/substrate-sh/substrate/internal/vmm/firecracker"
)

// Snapshot finds the driver's export at run time; a changed signature would
// silently turn snapshots off.
var _ exporter = (*firecracker.Driver)(nil)

var errInjected = errors.New("injected")

// simDriver models the hv tier closely enough to notice lost data: every sandbox
// has a disk, a machine writes to it, and a pause image fits one disk state only.
type simDriver struct {
	noPause bool
	tier    string // "hv" if empty

	// Hooks run inside the driver step, before (or after) it takes effect.
	beforeCreate, beforeRestore, afterStart func(ctx context.Context, id string) error
	beforePause, afterPause                 func(ctx context.Context, id string) error
	killErr, cleanupErr, exportErr          error

	mu       sync.Mutex
	created  int
	restored int
	refs     int
	disks    map[string]int // disk version; changes whenever a machine runs
	images   map[string]int // pause ref -> disk version it belongs to
	machines []*simMachine
	corrupt  []string
	exports  []string
}

func newSim() *simDriver {
	return &simDriver{disks: map[string]int{}, images: map[string]int{}}
}

func (d *simDriver) Name() string { return "sim" }
func (d *simDriver) Caps() vmm.Caps {
	tier := d.tier
	if tier == "" {
		tier = "hv"
	}
	return vmm.Caps{Tier: tier, Pause: !d.noPause, Snapshot: !d.noPause}
}

func call(hook func(context.Context, string) error, ctx context.Context, id string) error {
	if hook == nil {
		return nil
	}
	return hook(ctx, id)
}

func (d *simDriver) boot(ctx context.Context, id string) (vmm.Machine, error) {
	d.mu.Lock()
	for _, m := range d.machines {
		if m.id == id && m.alive() {
			d.corrupt = append(d.corrupt, id+": two machines on one disk")
		}
	}
	d.disks[id]++
	m := &simMachine{fakeMachine: fakeMachine{id: id, done: make(chan struct{})}, d: d}
	d.machines = append(d.machines, m)
	d.mu.Unlock()
	if err := call(d.afterStart, ctx, id); err != nil {
		return nil, err
	}
	return m, nil
}

func (d *simDriver) Create(ctx context.Context, spec vmm.Spec) (vmm.Machine, error) {
	if err := call(d.beforeCreate, ctx, spec.ID); err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.created++
	d.mu.Unlock()
	return d.boot(ctx, spec.ID)
}

func (d *simDriver) Restore(ctx context.Context, spec vmm.Spec, mem, snap string) (vmm.Machine, error) {
	if err := call(d.beforeRestore, ctx, spec.ID); err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.restored++
	if v, ok := d.images[mem+"|"+snap]; !ok || v != d.disks[spec.ID] {
		d.corrupt = append(d.corrupt, fmt.Sprintf("%s: restored %q over a disk it does not fit", spec.ID, mem))
	}
	d.mu.Unlock()
	return d.boot(ctx, spec.ID)
}

func (d *simDriver) Cleanup(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.cleanupErr
}

func (d *simDriver) ExportSnapshot(ctx context.Context, id, ref, dest string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, m := range d.machines {
		if m.id == id && m.alive() {
			return errors.New("exported while running")
		}
	}
	if _, ok := d.images[ref]; !ok {
		return errors.New("no such image")
	}
	if d.exportErr != nil {
		return d.exportErr
	}
	d.exports = append(d.exports, dest)
	return os.MkdirAll(dest, 0o700)
}

func (d *simDriver) set(f func()) { d.mu.Lock(); defer d.mu.Unlock(); f() }

func (d *simDriver) counts() (created, restored int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.created, d.restored
}

func (d *simDriver) running() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, m := range d.machines {
		if m.alive() {
			n++
		}
	}
	return n
}

type simMachine struct {
	fakeMachine
	d      *simDriver
	once   sync.Once
	active atomic.Int64
}

func (m *simMachine) alive() bool {
	select {
	case <-m.done:
		return false
	default:
		return true
	}
}
func (m *simMachine) die()           { m.once.Do(func() { close(m.done) }) }
func (m *simMachine) Caps() vmm.Caps { return m.d.Caps() }
func (m *simMachine) Kill() error {
	m.d.mu.Lock()
	err := m.d.killErr
	m.d.mu.Unlock()
	if err != nil {
		return err
	}
	m.die()
	return nil
}
func (m *simMachine) LastActivity() time.Time { return time.UnixMilli(m.active.Load()) }
func (m *simMachine) Pause(ctx context.Context, dest string) (string, error) {
	if m.d.noPause {
		return "", vmm.ErrUnsupported
	}
	if err := call(m.d.beforePause, ctx, m.id); err != nil {
		return "", err
	}
	m.d.mu.Lock()
	m.d.refs++
	mem, snap := fmt.Sprintf("mem%d", m.d.refs), "snap"
	m.d.images[mem+"|"+snap] = m.d.disks[m.id]
	m.d.mu.Unlock()
	m.die()
	if err := call(m.d.afterPause, ctx, m.id); err != nil {
		return "", err
	}
	return mem + "|" + snap, nil
}

// faultStore fails or observes chosen store calls.
type faultStore struct {
	store.Store
	mu         sync.Mutex
	transition func(p store.SandboxPatch) error
	gets       atomic.Int64
}

func (f *faultStore) TransitionSandbox(ctx context.Context, id string, from []store.SandboxState, p store.SandboxPatch) error {
	f.mu.Lock()
	hook := f.transition
	f.mu.Unlock()
	if hook != nil {
		if err := hook(p); err != nil {
			return err
		}
	}
	return f.Store.TransitionSandbox(ctx, id, from, p)
}

func (f *faultStore) GetSandbox(ctx context.Context, id string) (*store.Sandbox, error) {
	f.gets.Add(1)
	return f.Store.GetSandbox(ctx, id)
}

func (f *faultStore) onTransition(hook func(p store.SandboxPatch) error) {
	f.mu.Lock()
	f.transition = hook
	f.mu.Unlock()
}

// failState refuses every write of one state.
func failState(st store.SandboxState) func(store.SandboxPatch) error {
	return func(p store.SandboxPatch) error {
		if p.State != nil && *p.State == st {
			return errInjected
		}
		return nil
	}
}

type fakeNet struct {
	mu          sync.Mutex
	up          map[string]bool
	setups      int
	reused      int
	teardownErr error
}

func (n *fakeNet) Setup(id string) (*vmm.NetInfo, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.up[id] {
		n.reused++
	}
	n.up[id] = true
	n.setups++
	return &vmm.NetInfo{NSName: id}, nil
}

func (n *fakeNet) Teardown(id string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.teardownErr != nil {
		return n.teardownErr
	}
	delete(n.up, id)
	return nil
}

func (n *fakeNet) count() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.up)
}

func (n *fakeNet) fail(err error) {
	n.mu.Lock()
	n.teardownErr = err
	n.mu.Unlock()
}

type world struct {
	t   *testing.T
	sup *Supervisor
	drv *simDriver
	st  *faultStore
	net *fakeNet
	tpl *store.Template
	dir string
	// clock is an offset from real time, safe to move while goroutines run.
	clock atomic.Int64
}

func newWorld(t *testing.T) *world {
	t.Helper()
	db, err := store.OpenSQLite(t.TempDir() + "/w.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	ctx := context.Background()
	now := time.Now()
	w := &world{
		t: t, drv: newSim(), st: &faultStore{Store: db}, net: &fakeNet{up: map[string]bool{}}, dir: t.TempDir(),
		tpl: &store.Template{ID: "tpl_1", ProjectID: "prj_1", Name: "t", MemMiB: 512, VCPUs: 1, CreatedAt: now},
	}
	must(t, db.CreateOrg(ctx, &store.Org{ID: "org_1", Name: "o", CreatedAt: now}))
	must(t, db.CreateProject(ctx, &store.Project{ID: "prj_1", OrgID: "org_1", Name: "p", CreatedAt: now}))
	must(t, db.PutTemplate(ctx, w.tpl))
	w.boot()
	return w
}

// boot replaces the supervisor with a new one on the same store and data
// directory, as a restart of noded does.
func (w *world) boot() {
	w.sup = NewSupervisor(w.st, w.drv, newTestLogger(), w.dir)
	w.sup.persistDelays = []time.Duration{time.Millisecond, time.Millisecond}
	w.sup.nowFn = func() time.Time { return time.Now().Add(time.Duration(w.clock.Load())) }
	w.sup.SetNetwork(w.net)
}

func (w *world) advance(d time.Duration) { w.clock.Add(int64(d)) }

func (w *world) seed(id string, edit ...func(*store.Sandbox)) *store.Sandbox {
	w.t.Helper()
	now := time.Now()
	sb := &store.Sandbox{
		ID: id, OrgID: "org_1", ProjectID: "prj_1", TemplateID: "tpl_1", State: store.StateCreating,
		Desired: "running", Tier: "hv", MemMiB: 512, VCPUs: 1, CreatedAt: now, UpdatedAt: now,
	}
	for _, f := range edit {
		f(sb)
	}
	must(w.t, w.st.CreateSandbox(context.Background(), sb))
	return sb
}

func (w *world) start(sb *store.Sandbox) {
	w.t.Helper()
	must(w.t, w.sup.EnsureRunning(context.Background(), sb, w.tpl, nil))
}

func (w *world) row(id string) *store.Sandbox {
	w.t.Helper()
	sb, err := w.st.Store.GetSandbox(context.Background(), id)
	must(w.t, err)
	return sb
}

func (w *world) tick() { w.sup.Tick(context.Background()) }

// crash kills the current machine of a sandbox from outside.
func (w *world) crash(id string) {
	w.t.Helper()
	m, ok := w.sup.Get(id)
	if !ok {
		w.t.Fatalf("%s is not live", id)
	}
	m.(*simMachine).die()
	w.eventually("the exit to be noticed", func() bool { _, live := w.sup.Get(id); return !live })
}

func (w *world) eventually(what string, ok func() bool) {
	w.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	w.t.Fatalf("timed out waiting for %s", what)
}

func (w *world) want(created, restored int) {
	w.t.Helper()
	if c, r := w.drv.counts(); c != created || r != restored {
		w.t.Errorf("created %d restored %d, want %d and %d", c, r, created, restored)
	}
	w.drv.mu.Lock()
	defer w.drv.mu.Unlock()
	if len(w.drv.corrupt) > 0 {
		w.t.Errorf("disk corruption: %v", w.drv.corrupt)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
