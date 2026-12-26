package main

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/reconcile"
	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

type fakeDriver struct {
	vmm.Driver
	pause bool
	ready error
}

func (d *fakeDriver) Name() string                { return "fake" }
func (d *fakeDriver) Caps() vmm.Caps              { return vmm.Caps{Tier: "hv", Pause: d.pause} }
func (d *fakeDriver) Ready(context.Context) error { return d.ready }

type recoveringDriver struct {
	fakeDriver
	known    map[string]bool
	machines []vmm.Machine
	err      error
}

func (d *recoveringDriver) Recover(_ context.Context, known map[string]bool) ([]vmm.Machine, error) {
	d.known = known
	return d.machines, d.err
}

type fakeMachine struct {
	vmm.Machine
	id     string
	killed bool
}

func (m *fakeMachine) ID() string  { return m.id }
func (m *fakeMachine) Kill() error { m.killed = true; return nil }

// F135: a node whose runtime is missing reported itself ready.
func TestNodeRefusesAnUnusableDriver(t *testing.T) {
	missing := errors.New("no runsc")
	if err := checkDriver(context.Background(), &fakeDriver{ready: missing}); !errors.Is(err, missing) {
		t.Fatalf("err = %v", err)
	}
	if err := checkDriver(context.Background(), &fakeDriver{}); err != nil {
		t.Fatal(err)
	}
}

func seedSandboxes(t *testing.T, st store.Store, states map[string]store.SandboxState) {
	t.Helper()
	ctx, now := context.Background(), time.Now()
	if err := st.CreateOrg(ctx, &store.Org{ID: "org_1", Name: "o", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateProject(ctx, &store.Project{ID: "prj_1", OrgID: "org_1", Name: "p", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	for id, state := range states {
		if err := st.CreateSandbox(ctx, &store.Sandbox{ID: id, OrgID: "org_1", ProjectID: "prj_1", State: state,
			Desired: "running", Tier: "hv", MemMiB: 512, VCPUs: 1, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
}

// What is missing from keep loses its disk, so paused and failed sandboxes have
// to be in it, while only running ones may have a machine to take over.
func TestRecoverKeepsEverySandboxInTheStore(t *testing.T) {
	st := testStore(t)
	seedSandboxes(t, st, map[string]store.SandboxState{
		"sb_running000001": store.StateRunning, "sb_creating00001": store.StateCreating,
		"sb_paused0000001": store.StatePaused, "sb_error00000001": store.StateError,
		"sb_destroyed0001": store.StateDestroyed,
	})
	d := &recoveringDriver{machines: []vmm.Machine{&fakeMachine{id: "sb_running000001"}}, err: errors.New("one VMM is stuck")}
	got, err := recoverMachines(context.Background(), st, d, testLog())
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]bool{"sb_running000001": true, "sb_creating00001": true}; !reflect.DeepEqual(d.known, want) {
		t.Errorf("known = %v", d.known)
	}
	if want := map[string]bool{"sb_running000001": true, "sb_creating00001": true, "sb_paused0000001": true, "sb_error00000001": true}; !reflect.DeepEqual(got.keep, want) {
		t.Errorf("keep = %v", got.keep)
	}
	if len(got.machines) != 1 {
		t.Error("an error about one machine discarded the others")
	}
}

func TestRecoverStopsWhenTheStoreCannotAnswer(t *testing.T) {
	st := testStore(t)
	st.Close()
	d := &recoveringDriver{}
	if _, err := recoverMachines(context.Background(), st, d, testLog()); err == nil {
		t.Fatal("went on without the list of sandboxes; the sweep would delete every disk")
	}
	if d.known != nil {
		t.Fatal("recovered against an unknown list")
	}
}

func TestDriverWithoutRecoveryKeepsNothing(t *testing.T) {
	st := testStore(t)
	seedSandboxes(t, st, map[string]store.SandboxState{"sb_running000001": store.StateRunning})
	got, err := recoverMachines(context.Background(), st, &fakeDriver{}, testLog())
	if err != nil || got.keep == nil || len(got.keep) != 0 {
		t.Fatalf("keep = %v, err %v", got.keep, err)
	}
}

type sweepingDriver struct{ fakeDriver }

func (*sweepingDriver) Sweep(context.Context, map[string]bool) error { return nil }

// A driver can keep files without being able to take over machines. An empty
// list would have it delete the files of every sandbox.
func TestSweepingDriverIsToldWhatToKeep(t *testing.T) {
	st := testStore(t)
	seedSandboxes(t, st, map[string]store.SandboxState{"sb_running000001": store.StateRunning, "sb_destroyed0001": store.StateDestroyed})
	got, err := recoverMachines(context.Background(), st, &sweepingDriver{}, testLog())
	if err != nil || !reflect.DeepEqual(got.keep, map[string]bool{"sb_running000001": true}) {
		t.Fatalf("keep = %v, err %v", got.keep, err)
	}
	st.Close()
	if _, err := recoverMachines(context.Background(), st, &sweepingDriver{}, testLog()); err == nil {
		t.Fatal("went on without the list of sandboxes")
	}
}

func TestSurvivorWithoutNetworkIsStopped(t *testing.T) {
	good, cut := &fakeMachine{id: "sb_good000000001"}, &fakeMachine{id: "sb_cut0000000001"}
	s := survivors{machines: []vmm.Machine{good, cut}}
	s.dropUnreachable(func(id string) (string, bool) { return "100.64.0.6", id == good.id }, testLog())
	if len(s.machines) != 1 || s.machines[0].ID() != good.id || good.killed || !cut.killed {
		t.Fatalf("left %v; killed: good %v, cut %v", s.machines, good.killed, cut.killed)
	}
}

// The API and the supervisor each enforce a memory limit. They have to agree,
// or a sandbox is accepted and then never starts.
func TestCapacityIsWhatTheNodeReports(t *testing.T) {
	for _, tc := range []struct {
		name        string
		pause       bool
		total       int
		ratio       float64
		schedulable int // 0 = just compare
	}{
		{"probed", false, 0, 1, 0},
		{"configured", false, 4096, 1, 4096},
		{"overcommit", true, 4096, 1.5, 6144},
		{"overcommit without pause", false, 4096, 1.5, 4096},
		{"undercommit", true, 4096, 0.5, 2048},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Node.MemTotalMiB, cfg.Limits.MemoryOvercommitRatio = tc.total, tc.ratio
			sup := reconcile.NewSupervisor(testStore(t), &fakeDriver{pause: tc.pause}, testLog(), t.TempDir())
			if err := setCapacity(cfg, sup, testLog()); err != nil {
				t.Fatal(err)
			}
			got := sup.SchedulableMiB()
			if tc.schedulable != 0 && got != tc.schedulable {
				t.Errorf("schedulable = %d, want %d", got, tc.schedulable)
			}
			// This is the formula the API uses.
			if api := int(float64(cfg.Node.MemTotalMiB) * cfg.Limits.MemoryOvercommitRatio); api != got || got <= 0 {
				t.Errorf("the API would accept %d MiB, the supervisor %d", api, got)
			}
			mem, err := reconcile.ReadMemory()
			if err != nil {
				t.Fatal(err)
			}
			if tc.total == 0 && got > mem.TotalMiB-512 {
				t.Errorf("%d of %d MiB promised; nothing left for the host", got, mem.TotalMiB)
			}
		})
	}
}
