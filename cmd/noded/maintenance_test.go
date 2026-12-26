package main

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/billing"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/store"
)

func date(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }

func TestRetentionFollowsConfig(t *testing.T) {
	now := date(2026, 6, 30)
	p := retentionPolicy(config.LimitsConfig{RetentionDays: 10, RawUsageRetentionDays: 20}, now)
	if !p.Ops.Equal(date(2026, 6, 20)) || !p.RawUsage.Equal(date(2026, 6, 10)) {
		t.Errorf("policy %+v", p)
	}
	if !p.Usage.IsZero() {
		t.Error("0 days must keep billing data, not delete all of it")
	}
	if now.Sub(p.Idempotency) <= store.IdempotencyReplayWindow {
		t.Error("idempotency keys go while a retry may still replay them")
	}
	if execLogAge(10) != 240*time.Hour || execLogAge(0) < 10*365*24*time.Hour {
		t.Error("exec logs do not live as long as their records")
	}
}

func TestMonthsToFinalize(t *testing.T) {
	names := func(now time.Time) (out string) {
		for _, m := range monthsToFinalize(now) {
			out += m.Format("0601 ")
		}
		return
	}
	// The day after the month ends is left for late samples.
	if got := names(date(2026, 3, 1).Add(12 * time.Hour)); got != "2512 2601 " {
		t.Errorf("1 March: %s", got)
	}
	if got := names(date(2026, 3, 2)); got != "2512 2601 2602 " {
		t.Errorf("2 March: %s", got)
	}
	// AddDate(0,-1,0) from the 31st lands in the wrong month.
	if got := names(date(2026, 3, 31)); got != "2512 2601 2602 " {
		t.Errorf("31 March: %s", got)
	}
}

func TestInvoicesAreWrittenForMonthsMissed(t *testing.T) {
	ctx, st := context.Background(), testStore(t)
	if err := st.CreateOrg(ctx, &store.Org{ID: "org_1", CreatedAt: date(2025, 12, 5)}); err != nil {
		t.Fatal(err)
	}
	v := invoicer{st: st, plan: billing.PlanFromConfig(config.Defaults().Billing), log: testLog()}
	stored := func() int {
		t.Helper()
		invoices, err := st.ListInvoices(ctx, "org_1", 10)
		if err != nil {
			t.Fatal(err)
		}
		return len(invoices)
	}
	now := date(2026, 3, 2).Add(billing.FinalizeDelay)
	v.finalize(ctx, now)
	v.finalize(ctx, now.Add(time.Hour))
	if n := stored(); n != 3 {
		t.Fatalf("%d invoices, want 3", n)
	}
	if !v.done.Equal(date(2026, 2, 1)) {
		t.Fatalf("done = %s", v.done)
	}
	v.finalize(ctx, date(2026, 4, 3))
	if n := stored(); n != 4 {
		t.Fatalf("%d invoices after the next month, want 4", n)
	}
}

// TestNewPricesDoNotReachBack: the operator raises a price on 1 April, before
// March has been invoiced.
func TestNewPricesDoNotReachBack(t *testing.T) {
	ctx, st, created := context.Background(), testStore(t), date(2026, 2, 20)
	for _, err := range []error{
		st.CreateOrg(ctx, &store.Org{ID: "org_1", CreatedAt: created}),
		st.CreateProject(ctx, &store.Project{ID: "prj_1", OrgID: "org_1", CreatedAt: created}),
		st.CreateSandbox(ctx, &store.Sandbox{ID: "sb_running000001", OrgID: "org_1", ProjectID: "prj_1", State: store.StateRunning,
			Desired: "running", MemMiB: 512, VCPUs: 1, CreatedAt: created, UpdatedAt: created}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Defaults()
	cfg.Mode = "standalone"
	cfg.Billing.SandboxSecondNanoCents, cfg.Billing.GiBHourNanoCents = 0, 0
	n := &node{cfg: cfg, log: testLog(), st: st}
	boot := func(cents int64, at time.Time) {
		t.Helper()
		cfg.Billing.CPUSecondNanoCents = cents * 1_000_000_000
		if err := n.recordPrices(ctx, at); err != nil {
			t.Fatal(err)
		}
	}
	use := func(at time.Time) { // 100 CPU seconds
		t.Helper()
		if err := st.InsertUsageSamples(ctx, []store.UsageSample{{SandboxID: "sb_running000001", TS: at, CPUUS: 100_000_000}}); err != nil {
			t.Fatal(err)
		}
	}
	boot(1, date(2026, 3, 5))
	use(date(2026, 3, 1)) // before anything was recorded
	use(date(2026, 3, 20))
	boot(2, date(2026, 4, 1))
	use(date(2026, 4, 10))

	inv := invoicer{st: st, plan: billing.PlanFromConfig(cfg.Billing), log: testLog()}
	inv.finalize(ctx, date(2026, 5, 3))
	for month, want := range map[time.Time]int64{date(2026, 3, 1): 200, date(2026, 4, 1): 200} {
		stored, err := st.GetInvoice(ctx, "org_1", month)
		if err != nil {
			t.Fatal(err)
		}
		var body billing.Invoice
		if err := json.Unmarshal(stored.Body, &body); err != nil || body.TotalCents != want {
			t.Errorf("%s: %d cents, want %d (%v)", month.Format("2006-01"), body.TotalCents, want, err)
		}
	}
}

// Usage already pruned can never be invoiced. That must not hold back the
// months that still can.
func TestUnbillableMonthDoesNotBlockLaterOnes(t *testing.T) {
	ctx, st := context.Background(), testStore(t)
	if err := st.CreateOrg(ctx, &store.Org{ID: "org_1", CreatedAt: date(2025, 12, 5)}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Prune(ctx, store.PrunePolicy{Usage: date(2026, 1, 10)}, 0); err != nil {
		t.Fatal(err)
	}
	v := invoicer{st: st, plan: billing.PlanFromConfig(config.Defaults().Billing), log: testLog()}
	v.finalize(ctx, date(2026, 3, 3))
	invoices, err := st.ListInvoices(ctx, "org_1", 10)
	if err != nil || len(invoices) != 1 || !invoices[0].PeriodStart.Equal(date(2026, 2, 1)) {
		t.Fatalf("invoices %+v, err %v", invoices, err)
	}
	if !v.done.IsZero() {
		t.Fatalf("an incomplete month was marked done: %s", v.done)
	}
}
