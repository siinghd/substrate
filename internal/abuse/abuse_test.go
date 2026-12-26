package abuse

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

// clock starts mid-month at a fixed offset in an hour, so that windows cover
// both the hourly ledger and raw samples.
var start = time.Date(2030, 6, 15, 12, 20, 0, 0, time.UTC)

type env struct {
	t         *testing.T
	st        store.Store
	blocked   map[string]bool
	blockErr  error
	suspended []string
	packets   map[string]uint64
}

func newEnv(t *testing.T) *env {
	t.Helper()
	st, err := store.OpenSQLite(t.TempDir() + "/a.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &env{t: t, st: st}
}

func (e *env) must(err error) {
	e.t.Helper()
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) deps() Deps {
	return Deps{
		Store: e.st,
		SetBlocked: func(_ context.Context, ids map[string]bool) error {
			if e.blockErr == nil {
				e.blocked = maps.Clone(ids)
			}
			return e.blockErr
		},
		SuspendOrg: func(ctx context.Context, org, reason string) error {
			e.suspended = append(e.suspended, org)
			return e.st.SetOrgSuspended(ctx, org, true, reason)
		},
		PacketsSent: func(context.Context) (map[string]uint64, error) { return maps.Clone(e.packets), nil },
	}
}

func (e *env) controller(cfg Config) *Controller {
	e.t.Helper()
	c, err := New(cfg, e.deps())
	e.must(err)
	return c
}

func (e *env) tick(c *Controller, at time.Time) {
	e.t.Helper()
	e.must(c.Tick(context.Background(), at))
}

// org creates an organisation with one running 2-vCPU sandbox.
func (e *env) org(n int) (orgID, sandboxID string) {
	e.t.Helper()
	ctx := context.Background()
	orgID, sandboxID = fmt.Sprintf("org_%d", n), fmt.Sprintf("sb_%013d", n)
	project := fmt.Sprintf("prj_%d", n)
	created := start.Add(-24 * time.Hour)
	e.must(e.st.CreateOrg(ctx, &store.Org{ID: orgID, Name: orgID, CreatedAt: created}))
	e.must(e.st.CreateProject(ctx, &store.Project{ID: project, OrgID: orgID, Name: "p", CreatedAt: created}))
	e.must(e.st.CreateSandbox(ctx, &store.Sandbox{ID: sandboxID, OrgID: orgID, ProjectID: project,
		State: store.StateRunning, Desired: "running", Tier: "kernel", MemMiB: 512, VCPUs: 2,
		CreatedAt: created, UpdatedAt: created}))
	return orgID, sandboxID
}

// use records one sample a minute over [from, to).
func (e *env) use(sandboxID string, from, to time.Time, cores float64, mbit float64) {
	e.t.Helper()
	var samples []store.UsageSample
	for at := from; at.Before(to); at = at.Add(time.Minute) {
		samples = append(samples, store.UsageSample{SandboxID: sandboxID, TS: at, Running: true, IntervalS: 60,
			CPUUS: int64(cores * 60e6), TxBytes: int64(mbit * 60e6 / 8)})
	}
	e.must(e.st.InsertUsageSamples(context.Background(), samples))
}

func (e *env) events(typ string) []*store.Event {
	e.t.Helper()
	evs, err := e.st.ListEvents(context.Background(), store.EventFilter{Type: typ})
	e.must(err)
	return evs
}

func (e *env) expectEvents(typ string, n int) {
	e.t.Helper()
	if got := len(e.events(typ)); got != n {
		e.t.Fatalf("%d %s events, want %d", got, typ, n)
	}
}

func quotaOnly() Config {
	return Config{CPU: Rule{Mode: Off}, Egress: Rule{Mode: Off}, Packets: Rule{Mode: Off}}
}

func TestEgressQuotaLifecycle(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	org, sb := e.org(1)
	_, other := e.org(2)
	e.must(e.st.SetOrgEgressQuota(ctx, org, 1000))
	c := e.controller(quotaOnly())

	send := func(id string, at time.Time, bytes int64) {
		t.Helper()
		e.must(e.st.InsertUsageSample(ctx, store.UsageSample{SandboxID: id, TS: at, TxBytes: bytes}))
	}
	now := start
	send(other, now, 1<<40) // no quota: never affected
	send(sb, now, 700)
	e.tick(c, now)
	e.expectEvents(EventQuotaWarning, 0)

	send(sb, now.Add(time.Second), 150)
	e.tick(c, now)
	e.tick(c, now)
	e.expectEvents(EventQuotaWarning, 1)
	if len(e.blocked) != 0 {
		t.Fatalf("blocked at 85%%: %v", e.blocked)
	}

	send(sb, now.Add(2*time.Second), 150)
	e.tick(c, now)
	e.tick(c, now)
	e.expectEvents(EventQuotaExceeded, 1)
	e.expectEvents(EventQuotaWarning, 1)
	if len(e.blocked) != 1 || !e.blocked[sb] {
		t.Fatalf("blocked = %v, want only %s", e.blocked, sb)
	}
	if ev := e.events(EventQuotaExceeded)[0]; ev.OrgID != org {
		t.Errorf("the tenant cannot see its own quota event: %+v", ev)
	}

	// A sandbox created while over quota is caught by the next pass.
	e.must(e.st.CreateSandbox(ctx, &store.Sandbox{ID: "sb_new0000000001", OrgID: org, ProjectID: "prj_1",
		State: store.StateRunning, Desired: "running", CreatedAt: now, UpdatedAt: now}))
	e.tick(c, now)
	if !e.blocked["sb_new0000000001"] {
		t.Error("a new sandbox escaped the block")
	}

	// Raising the quota lifts it; so does a new month.
	e.must(e.st.SetOrgEgressQuota(ctx, org, 10000))
	e.tick(c, now)
	if len(e.blocked) != 0 {
		t.Errorf("still blocked after the quota was raised: %v", e.blocked)
	}
	e.must(e.st.SetOrgEgressQuota(ctx, org, 1000))
	e.tick(c, now)
	if len(e.blocked) == 0 {
		t.Fatal("not blocked again")
	}
	e.tick(c, now.AddDate(0, 1, 0))
	if len(e.blocked) != 0 {
		t.Errorf("still blocked in a new month: %v", e.blocked)
	}
	if len(e.suspended) != 0 {
		t.Errorf("a quota suspended %v", e.suspended)
	}
}

type failing struct {
	store.Store
	egress, usage, events error
}

func (f *failing) EgressStates(ctx context.Context, at time.Time) ([]store.EgressState, error) {
	if f.egress != nil {
		return nil, f.egress
	}
	return f.Store.EgressStates(ctx, at)
}

func (f *failing) UsageRollup(ctx context.Context, u store.UsageFilter) ([]store.UsageRow, error) {
	if f.usage != nil {
		return nil, f.usage
	}
	return f.Store.UsageRollup(ctx, u)
}

func (f *failing) ListEvents(ctx context.Context, u store.EventFilter) ([]*store.Event, error) {
	if f.events != nil {
		return nil, f.events
	}
	return f.Store.ListEvents(ctx, u)
}

func TestFailuresKeepBlocksAndRetry(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	org, sb := e.org(1)
	e.must(e.st.SetOrgEgressQuota(ctx, org, 1))
	e.must(e.st.InsertUsageSample(ctx, store.UsageSample{SandboxID: sb, TS: start, TxBytes: 5}))
	f := &failing{Store: e.st}
	d := e.deps()
	d.Store = f
	c, err := New(DefaultConfig(), d)
	e.must(err)

	e.blockErr = errors.New("nft failed")
	if err := c.Tick(ctx, start); err == nil {
		t.Fatal("a failed block was not reported")
	}
	e.blockErr = nil
	e.tick(c, start)
	if !e.blocked[sb] {
		t.Fatal("block not retried")
	}

	f.egress = errors.New("store is down")
	if err := c.Tick(ctx, start); err == nil {
		t.Fatal("store failure not reported")
	}
	if !e.blocked[sb] {
		t.Fatal("a store failure lifted the block")
	}

	// Detection is retried on the next tick, not after the usual interval.
	f.egress = nil
	e.use(sb, start, start.Add(time.Hour), 2, 0)
	now := start.Add(time.Hour)
	f.usage = errors.New("store is down")
	if err := c.Tick(ctx, now); err == nil {
		t.Fatal("usage failure not reported")
	}
	e.expectEvents(EventSignal, 0)
	f.usage = nil
	e.tick(c, now.Add(time.Minute))
	e.expectEvents(EventSignal, 1)
}

func TestCPURule(t *testing.T) {
	now := start.Add(2 * time.Hour)
	for _, tc := range []struct {
		name  string
		setup func(e *env, sb string)
		want  int
	}{
		{"miner", func(e *env, sb string) { e.use(sb, now.Add(-time.Hour), now, 1.9, 0) }, 1},
		{"half busy", func(e *env, sb string) { e.use(sb, now.Add(-time.Hour), now, 1, 0) }, 0},
		{"40 minute build", func(e *env, sb string) {
			e.use(sb, now.Add(-time.Hour), now.Add(-40*time.Minute), 0.1, 0)
			e.use(sb, now.Add(-40*time.Minute), now, 2, 0)
		}, 0},
		{"started 30 minutes ago", func(e *env, sb string) { e.use(sb, now.Add(-30*time.Minute), now, 2, 0) }, 0},
		{"in use by someone", func(e *env, sb string) {
			e.use(sb, now.Add(-time.Hour), now, 2, 0)
			e.must(e.st.TouchSandbox(context.Background(), sb, now.Add(-10*time.Minute).UnixMilli()))
		}, 0},
		{"already destroyed", func(e *env, sb string) {
			e.use(sb, now.Add(-time.Hour), now, 2, 0)
			e.must(e.st.UpdateSandbox(context.Background(), &store.Sandbox{ID: sb,
				Desired: store.DesiredDestroyed, State: store.StateDestroyed, CreatedAt: start}))
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			_, sb := e.org(1)
			tc.setup(e, sb)
			e.tick(e.controller(DefaultConfig()), now)
			e.expectEvents(EventSignal, tc.want)
		})
	}
}

func TestEgressRule(t *testing.T) {
	now := start.Add(2 * time.Hour)
	for _, tc := range []struct {
		name    string
		mbit    float64
		minutes int
		want    int
	}{{"flood", 95, 30, 1}, {"steady download site", 40, 30, 0}, {"burst", 95, 10, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			_, sb := e.org(1)
			e.use(sb, now.Add(-time.Duration(tc.minutes)*time.Minute), now, 0, tc.mbit)
			e.tick(e.controller(DefaultConfig()), now)
			e.expectEvents(EventSignal, tc.want)
		})
	}
}

func TestPacketRule(t *testing.T) {
	e := newEnv(t)
	_, flood := e.org(1)
	_, burst := e.org(2)
	_, quiet := e.org(3)
	cfg := quotaOnly()
	cfg.Packets = Rule{Threshold: 1000, Window: 5 * time.Minute} // mode defaults to alert
	c := e.controller(cfg)
	e.packets = map[string]uint64{flood: 1 << 40, burst: 0, quiet: 1 << 40}
	for minute := 0; minute <= 5; minute++ {
		e.tick(c, start.Add(time.Duration(minute)*time.Minute))
		if minute < 5 {
			e.expectEvents(EventSignal, 0) // totals and short runs are not rates
		}
		e.packets[flood] += 2000 * 60
		if minute != 2 {
			e.packets[burst] += 2000 * 60
		}
		e.packets[quiet] += 60
	}
	evs := e.events(EventSignal)
	if len(evs) != 1 || !strings.Contains(string(evs[0].Data), flood) {
		t.Fatalf("signals = %v", evs)
	}
}

func TestAlertIsDefaultAndHarmless(t *testing.T) {
	cfg := DefaultConfig()
	for name, r := range map[string]Rule{"cpu": cfg.CPU, "egress": cfg.Egress, "packets": cfg.Packets} {
		if r.Mode == Suspend {
			t.Errorf("%s suspends by default", name)
		}
	}
	e := newEnv(t)
	org, sb := e.org(1)
	now := start.Add(2 * time.Hour)
	e.use(sb, start, now.Add(time.Hour), 2, 95)
	c := e.controller(cfg)
	e.tick(c, now)
	e.expectEvents(EventSignal, 2) // cpu and egress
	e.tick(c, now.Add(10*time.Minute))
	e.expectEvents(EventSignal, 2)
	// A restarted node remembers.
	e.tick(e.controller(cfg), now.Add(20*time.Minute))
	e.expectEvents(EventSignal, 2)

	if len(e.suspended) != 0 || len(e.blocked) != 0 {
		t.Fatalf("alert mode acted: suspended %v, blocked %v", e.suspended, e.blocked)
	}
	for _, f := range []store.EventFilter{{OrgID: org}, {ProjectID: "prj_1"}, {SandboxID: sb}} {
		if evs, err := e.st.ListEvents(context.Background(), f); err != nil || len(evs) != 0 {
			t.Errorf("a tenant can list abuse signals with %+v: %d, %v", f, len(evs), err)
		}
	}
}

func suspendOnCPU() Config {
	cfg := DefaultConfig()
	cfg.CPU.Mode = Suspend
	cfg.Egress.Mode = Off
	return cfg
}

func TestSuspendModeRespectsLimitExemptionAndOperator(t *testing.T) {
	e := newEnv(t)
	now := start.Add(2 * time.Hour)
	for n := 1; n <= 5; n++ {
		_, sb := e.org(n)
		e.use(sb, start, now.Add(4*time.Hour), 2, 0)
	}
	cfg := suspendOnCPU()
	cfg.ExemptOrgs = []string{"org_1"}
	e.tick(e.controller(cfg), now)
	if want := []string{"org_2", "org_3", "org_4"}; !slices.Equal(e.suspended, want) {
		t.Fatalf("suspended %v, want %v", e.suspended, want)
	}
	e.expectEvents(EventWithheld, 1)

	// The limit survives a restart.
	c := e.controller(cfg)
	e.tick(c, now.Add(10*time.Minute))
	if len(e.suspended) != 3 {
		t.Fatalf("restart reset the limit: %v", e.suspended)
	}
	e.expectEvents(EventWithheld, 1)

	// An operator lets one back in; automation must not overrule that, not
	// even after a restart.
	e.must(e.st.SetOrgSuspended(context.Background(), "org_2", false, ""))
	e.tick(e.controller(cfg), now.Add(20*time.Minute))
	if len(e.suspended) != 3 {
		t.Fatalf("suspended again after an operator lifted it: %v", e.suspended)
	}

	// Once the hour has passed, the withheld one goes through.
	e.tick(c, now.Add(70*time.Minute))
	if want := []string{"org_2", "org_3", "org_4", "org_5"}; !slices.Equal(e.suspended, want) {
		t.Fatalf("suspended %v, want %v", e.suspended, want)
	}
}

func TestFailedSuspensionIsRetried(t *testing.T) {
	e := newEnv(t)
	_, sb := e.org(1)
	now := start.Add(2 * time.Hour)
	e.use(sb, start, now.Add(time.Hour), 2, 0)
	d := e.deps()
	fail, works := true, d.SuspendOrg
	d.SuspendOrg = func(ctx context.Context, org, reason string) error {
		if fail {
			return errors.New("no")
		}
		return works(ctx, org, reason)
	}
	c, err := New(suspendOnCPU(), d)
	e.must(err)
	if err := c.Tick(context.Background(), now); err == nil {
		t.Fatal("failed suspension not reported")
	}
	e.expectEvents(EventSuspended, 0)
	fail = false
	e.tick(c, now.Add(usageEvery))
	e.expectEvents(EventSuspended, 1)
}

// TestNothingIsSuspendedWithoutHistory: not knowing about an earlier decision
// must stop automation, not free it.
func TestNothingIsSuspendedWithoutHistory(t *testing.T) {
	e := newEnv(t)
	_, sb := e.org(1)
	now := start.Add(2 * time.Hour)
	e.use(sb, start, now.Add(time.Hour), 2, 0)
	d := e.deps()
	f := &failing{Store: e.st, events: errors.New("store is down")}
	d.Store = f
	c, err := New(suspendOnCPU(), d)
	e.must(err)
	if err := c.Tick(context.Background(), now); err == nil || len(e.suspended) != 0 {
		t.Fatalf("err %v, suspended %v", err, e.suspended)
	}
	f.events = nil
	e.tick(c, now.Add(time.Minute))
	if len(e.suspended) != 1 {
		t.Fatal("did not recover")
	}
}

func TestRestoreReadsEveryPage(t *testing.T) {
	e := newEnv(t)
	var evs []*store.Event
	for i := range 2500 {
		evs = append(evs, newEvent(start.Add(time.Duration(i/7)*time.Second), "", EventSignal,
			Signal{Rule: "cpu", SandboxID: fmt.Sprint(i)}))
	}
	e.must(e.st.AppendEvents(context.Background(), evs))
	c := e.controller(DefaultConfig())
	e.must(c.restore(context.Background(), start.Add(time.Hour)))
	if len(c.signalled) != 2500 {
		t.Fatalf("restored %d of 2500", len(c.signalled))
	}
}

func TestNewRejectsUnusableConfig(t *testing.T) {
	e := newEnv(t)
	for name, change := range map[string]func(*Config, *Deps){
		"unknown mode":            func(c *Config, _ *Deps) { c.CPU.Mode = "enforce" },
		"no threshold":            func(c *Config, _ *Deps) { c.Egress.Threshold = 0 },
		"no window":               func(c *Config, _ *Deps) { c.CPU.Window = 0 },
		"suspend without a way":   func(c *Config, d *Deps) { c.CPU.Mode = Suspend; d.SuspendOrg = nil },
		"packets without counter": func(c *Config, d *Deps) { c.Packets = Rule{Threshold: 1, Window: 1}; d.PacketsSent = nil },
		"no store":                func(_ *Config, d *Deps) { d.Store = nil },
	} {
		cfg, d := DefaultConfig(), e.deps()
		change(&cfg, &d)
		if _, err := New(cfg, d); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
