package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

var jan1 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func openStore(t *testing.T) store.Store {
	t.Helper()
	s, err := store.OpenSQLite(filepath.Join(t.TempDir(), "b.db"))
	must(t, err)
	t.Cleanup(func() { s.Close() })
	return s
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// cpuPlan charges a whole number of cents per CPU second, so totals can be
// worked out by hand.
func cpuPlan(id string, cents int64) Plan {
	return Plan{ID: id, Name: id, Currency: "usd", Prices: []Price{{UnitCPUSecond, cents * 1_000_000_000}}}
}

func putPlan(t *testing.T, s store.Store, p Plan) {
	t.Helper()
	sp, err := p.ToStore()
	must(t, err)
	sp.CreatedAt = jan1
	must(t, s.PutPlanVersion(context.Background(), sp))
}

func cpu(sandbox, org, project string, at time.Time, seconds int64) store.UsageSample {
	return store.UsageSample{SandboxID: sandbox, TS: at, CPUUS: seconds * 1e6, Running: true, IntervalS: 15, OrgID: org, ProjectID: project}
}

func TestOrgsArePricedByTheirOwnPlans(t *testing.T) {
	s, ctx := openStore(t), context.Background()
	feb1, jan16 := jan1.AddDate(0, 1, 0), jan1.AddDate(0, 0, 15)
	for _, id := range []string{"org_config", "org_plan"} {
		must(t, s.CreateOrg(ctx, &store.Org{ID: id, CreatedAt: jan1}))
		must(t, s.InsertUsageSamples(ctx, []store.UsageSample{
			cpu("sb_"+id, id, "p_"+id, jan1.Add(time.Hour), 10),
			cpu("sb_"+id, id, "p_"+id, jan16, 1), // exactly at the change of plan
			cpu("sb_"+id, id, "p_"+id, jan16.Add(time.Hour), 99),
		}))
	}
	putPlan(t, s, cpuPlan("start", 1))
	late := cpuPlan("scale", 3)
	late.IncludedCents, late.MinimumCents = 5, 1
	putPlan(t, s, late)
	must(t, s.AssignPlan(ctx, store.PlanAssignment{OrgID: "org_plan", PlanID: "start", EffectiveFrom: jan1}))
	must(t, s.AssignPlan(ctx, store.PlanAssignment{OrgID: "org_plan", PlanID: "scale", EffectiveFrom: jan16}))

	build := func(req InvoiceRequest) Invoice {
		t.Helper()
		req.From, req.To, req.Fallback = jan1, feb1, cpuPlan("config", 2)
		inv, err := BuildInvoice(ctx, s, req)
		must(t, err)
		return inv
	}
	if inv := build(InvoiceRequest{OrgID: "org_config"}); inv.TotalCents != 220 || inv.PlanID != "config" {
		t.Fatalf("org without an assignment: %+v", inv)
	}
	// 10 s at 1 cent, 100 s at 3 cents, less one credit of 5.
	inv := build(InvoiceRequest{OrgID: "org_plan"})
	if inv.SubtotalCents != 310 || inv.CreditCents != 5 || inv.TotalCents != 305 || inv.PlanID != "scale" || len(inv.Lines) != 2 {
		t.Fatalf("plan changed mid-month: %+v", inv)
	}
	if inv := build(InvoiceRequest{OrgID: "org_plan", ProjectID: "p_org_plan"}); inv.TotalCents != 310 || inv.CreditCents != 0 {
		t.Fatalf("a project's invoice shows the org's credit: %+v", inv)
	}
}

func TestInvoiceCoversEveryProject(t *testing.T) {
	s, ctx := openStore(t), context.Background()
	var us []store.UsageSample
	for i := 0; i < usagePage+5; i++ {
		us = append(us, cpu(fmt.Sprint("sb_", i), "org", fmt.Sprintf("prj_%05d", i), jan1, 1))
	}
	must(t, s.InsertUsageSamples(ctx, us))
	inv, err := BuildInvoice(ctx, s, InvoiceRequest{OrgID: "org", Fallback: cpuPlan("c", 1), From: jan1, To: jan1.Add(time.Hour)})
	must(t, err)
	if inv.TotalCents != usagePage+5 {
		t.Fatalf("billed %d projects of %d", inv.TotalCents, usagePage+5)
	}
}

func TestInvoiceRefusesPrunedPeriods(t *testing.T) {
	s, ctx := openStore(t), context.Background()
	_, err := s.Prune(ctx, store.PrunePolicy{Usage: jan1.AddDate(0, 0, 3)}, 0)
	must(t, err)
	_, err = BuildInvoice(ctx, s, InvoiceRequest{OrgID: "org", Fallback: cpuPlan("c", 1), From: jan1, To: jan1.AddDate(0, 1, 0)})
	if !errors.Is(err, ErrPeriodNotRetained) {
		t.Fatalf("err = %v, want ErrPeriodNotRetained rather than a bill that is too low", err)
	}
}

func TestMixedCurrenciesAreRefused(t *testing.T) {
	eur := cpuPlan("e", 1)
	eur.Currency = "eur"
	_, err := RateSegments("org", []Segment{{Plan: cpuPlan("u", 1)}, {Plan: eur}}, jan1, jan1)
	if !errors.Is(err, ErrMixedCurrencies) {
		t.Fatalf("err = %v", err)
	}
}

func TestFinalizedInvoiceNeverChanges(t *testing.T) {
	s, ctx := openStore(t), context.Background()
	must(t, s.CreateOrg(ctx, &store.Org{ID: "org", CreatedAt: jan1}))
	must(t, s.CreateOrg(ctx, &store.Org{ID: "org_later", CreatedAt: jan1.AddDate(0, 3, 0)}))
	must(t, s.InsertUsageSamples(ctx, []store.UsageSample{cpu("sb", "org", "p", jan1, 7)}))
	feb1 := jan1.AddDate(0, 1, 0)

	if _, err := FinalizeMonth(ctx, s, cpuPlan("c", 1), jan1, feb1.Add(time.Hour)); !errors.Is(err, ErrMonthNotOver) {
		t.Fatalf("finalised too early: %v", err)
	}
	now := feb1.Add(FinalizeDelay)
	if n, err := FinalizeMonth(ctx, s, cpuPlan("c", 1), jan1, now); err != nil || n != 1 {
		t.Fatalf("wrote %d invoices (%v), want 1", n, err)
	}
	first, err := s.GetInvoice(ctx, "org", jan1)
	must(t, err)

	// New prices and late usage must not reach back into it.
	must(t, s.InsertUsageSamples(ctx, []store.UsageSample{cpu("sb", "org", "p", jan1.Add(time.Minute), 7)}))
	if n, err := FinalizeMonth(ctx, s, cpuPlan("c", 100), jan1, now.Add(time.Hour)); err != nil || n != 0 {
		t.Fatalf("second run wrote %d (%v)", n, err)
	}
	again, err := s.GetInvoice(ctx, "org", jan1)
	must(t, err)
	if string(first.Body) != string(again.Body) || first.ID != "inv_org_202601" {
		t.Fatalf("invoice changed:\n%s\n%s", first.Body, again.Body)
	}
}

func TestPlanValidation(t *testing.T) {
	for name, prices := range map[string][]Price{
		"unknown unit":   {{"gib_hours", 1}},
		"negative price": {{UnitCPUSecond, -1}},
		"priced twice":   {{UnitCPUSecond, 1}, {UnitCPUSecond, 2}},
	} {
		if _, err := (Plan{ID: "p", Currency: "usd", Prices: prices}).ToStore(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestNewPricesAreNotRetroactive: the operator changes the config file on 1
// February, before January's invoice is written.
func TestNewPricesAreNotRetroactive(t *testing.T) {
	s, ctx := openStore(t), context.Background()
	must(t, s.CreateOrg(ctx, &store.Org{ID: "org", CreatedAt: jan1}))
	feb1, jan16 := jan1.AddDate(0, 1, 0), jan1.AddDate(0, 0, 15).Add(20*time.Minute)
	restart := func(cents int64, now time.Time) {
		t.Helper()
		_, err := RecordDefaultPlan(ctx, s, cpuPlan("config", cents), now)
		must(t, err)
	}
	restart(1, jan1.Add(time.Hour))
	restart(3, jan16)
	restart(100, feb1)
	hour := jan16.Truncate(time.Hour)
	must(t, s.InsertUsageSamples(ctx, []store.UsageSample{
		cpu("sb", "org", "p", jan1, 10),                     // from before anything was recorded
		cpu("sb", "org", "p", hour.Add(50*time.Minute), 10), // the hour of a change keeps its price
		cpu("sb", "org", "p", hour.Add(time.Hour), 10),
	}))
	check := func(want int64) {
		t.Helper()
		inv, err := BuildInvoice(ctx, s, InvoiceRequest{OrgID: "org", Fallback: cpuPlan("config", 100), From: jan1, To: feb1})
		must(t, err)
		if inv.TotalCents != want || len(inv.Lines) != 2 {
			t.Fatalf("%d cents, want %d: %+v", inv.TotalCents, want, inv)
		}
	}
	check(10*1 + 10*1 + 10*3)
	// The same once only whole hours are left.
	_, err := s.Prune(ctx, store.PrunePolicy{RawUsage: feb1}, 0)
	must(t, err)
	check(50)

	// An assignment ends the default plan, whatever happens to it later.
	putPlan(t, s, cpuPlan("own", 7))
	must(t, s.AssignPlan(ctx, store.PlanAssignment{OrgID: "org", PlanID: "own", EffectiveFrom: jan1.AddDate(0, 0, 2)}))
	check(10*1 + 20*7)
}

func finalize(t *testing.T, s store.Store, month time.Time) Invoice {
	t.Helper()
	ctx := context.Background()
	next := month.AddDate(0, 1, 0)
	if n, err := FinalizeMonth(ctx, s, cpuPlan("config", 1), month, next.Add(FinalizeDelay)); err != nil || n != 1 {
		t.Fatalf("%s: wrote %d invoices (%v)", month.Format("2006-01"), n, err)
	}
	return storedInvoice(t, s, month)
}

func storedInvoice(t *testing.T, s store.Store, month time.Time) Invoice {
	t.Helper()
	stored, err := s.GetInvoice(context.Background(), "org", month)
	must(t, err)
	var inv Invoice
	must(t, json.Unmarshal(stored.Body, &inv))
	return inv
}

// TestLateUsageIsChargedOnTheNextInvoice: a node that was cut off over the end of
// the month delivers its usage after the invoice is final.
func TestLateUsageIsChargedOnTheNextInvoice(t *testing.T) {
	s, ctx := openStore(t), context.Background()
	must(t, s.CreateOrg(ctx, &store.Org{ID: "org", CreatedAt: jan1}))
	jan16, feb1, mar1, apr1 := jan1.AddDate(0, 0, 15), jan1.AddDate(0, 1, 0), jan1.AddDate(0, 2, 0), jan1.AddDate(0, 3, 0)
	add := func(at time.Time, seconds int64) {
		t.Helper()
		must(t, s.InsertUsageSamples(ctx, []store.UsageSample{cpu("sb", "org", "p", at, seconds)}))
	}
	putPlan(t, s, cpuPlan("a", 2))
	putPlan(t, s, cpuPlan("b", 5))
	putPlan(t, s, cpuPlan("c", 50))
	for plan, at := range map[string]time.Time{"a": jan1, "b": jan16, "c": feb1} {
		must(t, s.AssignPlan(ctx, store.PlanAssignment{OrgID: "org", PlanID: plan, EffectiveFrom: at}))
	}
	add(jan1, 100)
	if inv := finalize(t, s, jan1); inv.TotalCents != 200 || len(inv.Adjustments) != 0 {
		t.Fatalf("January: %+v", inv)
	}

	add(jan1.Add(time.Hour), 10) // 20 cents
	add(jan16.Add(time.Hour), 9) // 45 cents
	add(feb1.Add(time.Hour), 1)
	feb := finalize(t, s, feb1)
	if feb.SubtotalCents != 50 || feb.AdjustmentCents != 65 || feb.TotalCents != 115 || len(feb.Adjustments) != 1 {
		t.Fatalf("February: %+v", feb)
	}
	if a := feb.Adjustments[0]; !a.PeriodStart.Equal(jan1) || len(a.Lines) != 2 || a.Lines[0].Quantity != 10 || a.Lines[1].AmountCents != 45 {
		t.Fatalf("adjustment: %+v", a)
	}
	if inv := storedInvoice(t, s, jan1); inv.TotalCents != 200 {
		t.Fatalf("January's invoice changed: %+v", inv)
	}

	// More of it, two months late, after the raw samples have expired. Only
	// what is new is charged.
	add(jan16.Add(2*time.Hour), 1)
	_, err := s.Prune(ctx, store.PrunePolicy{RawUsage: mar1}, 0)
	must(t, err)
	if mar := finalize(t, s, mar1); mar.TotalCents != 5 || mar.AdjustmentCents != 5 {
		t.Fatalf("March: %+v", mar)
	}
	if apr := finalize(t, s, apr1); apr.TotalCents != 0 || len(apr.Adjustments) != 0 {
		t.Fatalf("April charged it again: %+v", apr)
	}
}

// TestLateUsageKeepsItsMonthsTerms: usage that the month's credit would have
// covered stays free, and the credit is not granted twice.
func TestLateUsageKeepsItsMonthsTerms(t *testing.T) {
	s, ctx := openStore(t), context.Background()
	must(t, s.CreateOrg(ctx, &store.Org{ID: "org", CreatedAt: jan1}))
	feb1, mar1 := jan1.AddDate(0, 1, 0), jan1.AddDate(0, 2, 0)
	plan := cpuPlan("p", 1)
	plan.IncludedCents = 100
	putPlan(t, s, plan)
	must(t, s.AssignPlan(ctx, store.PlanAssignment{OrgID: "org", PlanID: "p", EffectiveFrom: jan1}))
	add := func(at time.Time, seconds int64) {
		t.Helper()
		must(t, s.InsertUsageSamples(ctx, []store.UsageSample{cpu("sb", "org", "p", at, seconds)}))
	}
	add(jan1, 60)
	finalize(t, s, jan1)
	add(jan1.Add(time.Hour), 30) // 90 of 100
	add(feb1, 100)
	if feb := finalize(t, s, feb1); feb.TotalCents != 0 || len(feb.Adjustments) != 1 {
		t.Fatalf("February: %+v", feb)
	}
	add(jan1.Add(2*time.Hour), 30) // 120 of 100
	if mar := finalize(t, s, mar1); mar.TotalCents != 20 || mar.AdjustmentCents != 20 {
		t.Fatalf("March: %+v", mar)
	}
}

func TestLateUsageInAnotherCurrencyIsKeptApart(t *testing.T) {
	s, ctx := openStore(t), context.Background()
	must(t, s.CreateOrg(ctx, &store.Org{ID: "org", CreatedAt: jan1}))
	feb1 := jan1.AddDate(0, 1, 0)
	eur := cpuPlan("eur", 1)
	eur.Currency = "eur"
	putPlan(t, s, eur)
	must(t, s.InsertUsageSamples(ctx, []store.UsageSample{cpu("sb", "org", "p", jan1, 1)}))
	finalize(t, s, jan1) // in dollars
	must(t, s.AssignPlan(ctx, store.PlanAssignment{OrgID: "org", PlanID: "eur", EffectiveFrom: feb1}))
	must(t, s.InsertUsageSamples(ctx, []store.UsageSample{cpu("sb", "org", "p", jan1.Add(time.Hour), 8), cpu("sb", "org", "p", feb1, 3)}))
	feb := finalize(t, s, feb1)
	if feb.Currency != "EUR" || feb.TotalCents != 3 || len(feb.Adjustments) != 1 {
		t.Fatalf("February: %+v", feb)
	}
	if a := feb.Adjustments[0]; !a.Separate || a.Currency != "USD" || a.AmountCents != 8 {
		t.Fatalf("adjustment: %+v", a)
	}
	if mar := finalize(t, s, feb1.AddDate(0, 1, 0)); len(mar.Adjustments) != 0 {
		t.Fatalf("March repeats it: %+v", mar)
	}
}

// TestLostLateUsageIsReported: it must not hold back the invoice, nor go unsaid.
func TestLostLateUsageIsReported(t *testing.T) {
	s, ctx := openStore(t), context.Background()
	must(t, s.CreateOrg(ctx, &store.Org{ID: "org", CreatedAt: jan1}))
	finalize(t, s, jan1)
	feb1 := jan1.AddDate(0, 1, 0)
	_, err := s.Prune(ctx, store.PrunePolicy{Usage: feb1}, 0)
	must(t, err)
	n, err := FinalizeMonth(ctx, s, cpuPlan("config", 1), feb1, feb1.AddDate(0, 2, 0))
	if n != 1 || !errors.Is(err, ErrPeriodNotRetained) {
		t.Fatalf("wrote %d, err %v; want the invoice and an error", n, err)
	}
	if n, err := FinalizeMonth(ctx, s, cpuPlan("config", 1), feb1, feb1.AddDate(0, 2, 0)); n != 0 || err != nil {
		t.Fatalf("second run: %d, %v", n, err)
	}
}

// TestWaitingOrgsAreInvoicedLater: only the orgs whose usage is still under way
// wait, and what arrives meanwhile is on their invoice.
func TestWaitingOrgsAreInvoicedLater(t *testing.T) {
	s, ctx := openStore(t), context.Background()
	for _, id := range []string{"org", "org_2"} {
		must(t, s.CreateOrg(ctx, &store.Org{ID: id, CreatedAt: jan1}))
	}
	now := jan1.AddDate(0, 1, 0).Add(FinalizeDelay)
	run := func(waiting map[string]bool, want int) {
		t.Helper()
		if n, err := FinalizeMonthExcept(ctx, s, cpuPlan("c", 1), jan1, now, waiting); err != nil || n != want {
			t.Fatalf("wrote %d invoices (%v), want %d", n, err, want)
		}
	}
	run(map[string]bool{"org": true}, 1)
	if _, err := s.GetInvoice(ctx, "org", jan1); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the org that waits: %v", err)
	}
	_, err := s.GetInvoice(ctx, "org_2", jan1)
	must(t, err)
	must(t, s.InsertUsageSamples(ctx, []store.UsageSample{cpu("sb", "org", "p", jan1, 7)}))
	run(nil, 1)
	if inv := storedInvoice(t, s, jan1); inv.TotalCents != 7 {
		t.Fatalf("invoice after the wait: %+v", inv)
	}
}
