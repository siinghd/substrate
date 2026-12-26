package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAPIKeyFields(t *testing.T) { eachDialect(t, testAPIKeyFields) }

func testAPIKeyFields(t *testing.T, s Store) {
	ctx := context.Background()
	now := time.Now()
	soon := now.Add(time.Hour)
	must(t, s.CreateAPIKey(ctx, &APIKey{ID: "k1", OrgID: "org_1", Kind: "org", KeyHash: "h1", Label: "ci", ExpiresAt: &soon, CreatedAt: now}))
	if err := s.CreateAPIKey(ctx, &APIKey{ID: "k2", OrgID: "org_1", Kind: "org", KeyHash: "h1", CreatedAt: now}); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate hash: %v", err)
	}
	k, err := s.GetAPIKeyByHash(ctx, "h1")
	must(t, err)
	if k.Label != "ci" || !k.Active(now) || k.Active(soon) || k.LastUsedAt != nil {
		t.Fatalf("key: %+v", k)
	}

	used := now.Add(time.Minute)
	must(t, s.TouchAPIKeys(ctx, map[string]time.Time{"k1": used, "unknown": used}))
	must(t, s.TouchAPIKeys(ctx, map[string]time.Time{"k1": now})) // a late, older report
	if k, _ = s.GetAPIKey(ctx, "k1"); k.LastUsedAt == nil || k.LastUsedAt.UnixMilli() != used.UnixMilli() {
		t.Fatalf("last_used_at: %+v", k.LastUsedAt)
	}

	if err := s.RevokeAPIKey(ctx, "k_typo"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoking an unknown id: %v, want ErrNotFound", err)
	}
	if err := s.RevokeOrgAPIKey(ctx, "org_2", "k1", "org_2 admin"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoking another org's key: %v, want ErrNotFound", err)
	}
	if k, _ = s.GetAPIKey(ctx, "k1"); !k.Active(now) {
		t.Fatal("a refused revocation took effect")
	}
	must(t, s.RevokeOrgAPIKey(ctx, "org_1", "k1", "alice"))
	first, _ := s.GetAPIKey(ctx, "k1")
	must(t, s.RevokeOrgAPIKey(ctx, "", "k1", "bob"))
	again, _ := s.GetAPIKey(ctx, "k1")
	if first.Active(now) || again.RevokedBy != "alice" || !again.RevokedAt.Equal(*first.RevokedAt) {
		t.Fatalf("first %+v, again %+v", first, again)
	}
}

// TestAuditSharesTheChangesTransaction: neither may exist without the other.
func TestAuditSharesTheChangesTransaction(t *testing.T) {
	eachDialect(t, testAuditSharesTheChangesTransaction)
}

func testAuditSharesTheChangesTransaction(t *testing.T, s Store) {
	ctx := context.Background()
	entry := &AuditEntry{ID: "aud_1", TS: jan1, Actor: "admin:deadbeef", Action: "org.create", TargetType: "org",
		TargetID: "org_1", OrgID: "org_1", RequestID: "r1", RemoteIP: "10.0.0.1", Detail: []byte(`{"name":"a"}`)}
	boom := errors.New("boom")
	err := s.Tx(ctx, func(tx Store) error {
		must(t, tx.CreateOrg(ctx, &Org{ID: "org_1", CreatedAt: jan1}))
		must(t, tx.AppendAudit(ctx, entry))
		return boom
	})
	if err != boom {
		t.Fatal(err)
	}
	if _, err := s.GetOrg(ctx, "org_1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rolled-back org exists: %v", err)
	}
	must(t, s.Tx(ctx, func(tx Store) error {
		if err := tx.CreateOrg(ctx, &Org{ID: "org_1", CreatedAt: jan1}); err != nil {
			return err
		}
		return tx.AppendAudit(ctx, entry)
	}))
	log, err := s.ListAudit(ctx, AuditFilter{})
	must(t, err)
	if len(log) != 1 || log[0].Actor != entry.Actor || log[0].RemoteIP != "10.0.0.1" || string(log[0].Detail) != `{"name":"a"}` {
		t.Fatalf("audit log: %+v", log)
	}
}

func TestImages(t *testing.T) { eachDialect(t, testImages) }

func testImages(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.PutImage(ctx, &Image{ID: "img_1", Name: "ubuntu", RootfsPath: "/images/u.ext4", KernelPath: "/images/vmlinux", CreatedAt: jan1}))
	if err := s.PutImage(ctx, &Image{ID: "img_2", Name: "ubuntu", RootfsPath: "/elsewhere", CreatedAt: jan1}); !errors.Is(err, ErrConflict) {
		t.Fatalf("a taken name was repointed: %v", err)
	}
	img, err := s.GetImageByName(ctx, "ubuntu")
	if err != nil || img.ID != "img_1" || img.KernelPath != "/images/vmlinux" {
		t.Fatalf("by name: %+v %v", img, err)
	}
	must(t, s.PutTemplate(ctx, &Template{ID: "tpl_1", ProjectID: "p", Name: "t", Image: "ubuntu", CreatedAt: jan1}))
	if tpl, err := s.GetTemplate(ctx, "tpl_1"); err != nil || tpl.Image != "ubuntu" {
		t.Fatalf("template image: %+v %v", tpl, err)
	}
	if err := s.DeleteImage(ctx, "img_1"); !errors.Is(err, ErrConflict) {
		t.Fatalf("deleted an image in use: %v", err)
	}
	must(t, s.DeleteTemplate(ctx, "tpl_1"))
	must(t, s.DeleteImage(ctx, "img_1"))
	if err := s.DeleteImage(ctx, "img_1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown image: %v", err)
	}
	if all, err := s.ListImages(ctx); err != nil || len(all) != 0 {
		t.Fatalf("list: %v %v", all, err)
	}
}

func TestBootstrap(t *testing.T) { eachDialect(t, testBootstrap) }

func testBootstrap(t *testing.T, s Store) {
	ctx := context.Background()
	org := &Org{ID: "org_local", Name: "local", CreatedAt: jan1}
	prj := &Project{ID: "prj_default", OrgID: org.ID, Name: "default", MaxSandboxes: 5, CreatedAt: jan1}
	key := &APIKey{ID: "k_bootstrap", OrgID: org.ID, ProjectID: prj.ID, Kind: "project", KeyHash: "h", CreatedAt: jan1}

	// The state left by a crash between the old separate inserts.
	must(t, s.CreateOrg(ctx, org))

	var wg sync.WaitGroup
	var mu sync.Mutex
	created := 0
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := s.Bootstrap(ctx, org, prj, key)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
			}
			if ok {
				created++
			}
		}()
	}
	wg.Wait()
	if created != 1 {
		t.Fatalf("%d callers bootstrapped, want 1", created)
	}
	if k, err := s.GetAPIKeyByHash(ctx, "h"); err != nil || k.ProjectID != prj.ID {
		t.Fatalf("no usable key after bootstrap: %+v %v", k, err)
	}
	// A revoked bootstrap key must not come back on the next start.
	must(t, s.RevokeAPIKey(ctx, key.ID))
	if ok, err := s.Bootstrap(ctx, org, prj, &APIKey{ID: "k2", OrgID: org.ID, KeyHash: "h2", CreatedAt: jan1}); ok || err != nil {
		t.Fatalf("bootstrapped an installation that has keys: %v %v", ok, err)
	}
}

func TestPlansAndInvoices(t *testing.T) { eachDialect(t, testPlansAndInvoices) }

func testPlansAndInvoices(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.CreateOrg(ctx, &Org{ID: "org_1", CreatedAt: jan1}))
	put := func(id, cur string, minimum int64) *Plan {
		p := &Plan{ID: id, Name: id, Currency: cur, Prices: []byte(`[{"unit":"cpu_second","nano_cents":5}]`), MinimumCents: minimum, CreatedAt: jan1}
		must(t, s.PutPlanVersion(ctx, p))
		return p
	}
	if v1, v2 := put("std", "usd", 1), put("std", "usd", 2); v1.Version != 1 || v2.Version != 2 {
		t.Fatalf("versions %d, %d", v1.Version, v2.Version)
	}
	put("euro", "eur", 0)
	if p, err := s.GetPlan(ctx, "std", 1); err != nil || p.MinimumCents != 1 || p.Currency != "USD" {
		t.Fatalf("version 1 changed: %+v %v", p, err)
	}
	if p, err := s.GetPlan(ctx, "std", 0); err != nil || p.Version != 2 {
		t.Fatalf("latest: %+v %v", p, err)
	}

	mar1, mar10 := jan1.AddDate(0, 2, 0), jan1.AddDate(0, 2, 9)
	assign := func(plan string, version int, at time.Time) error {
		return s.AssignPlan(ctx, PlanAssignment{OrgID: "org_1", PlanID: plan, PlanVersion: version, EffectiveFrom: at})
	}
	must(t, assign("std", 1, jan1))
	must(t, assign("std", 2, mar10))
	if err := assign("euro", 0, jan1.AddDate(0, 0, 5)); !errors.Is(err, ErrCurrencyChange) {
		t.Fatalf("currency change inside a month: %v", err)
	}
	if err := assign("euro", 0, mar1); !errors.Is(err, ErrCurrencyChange) {
		t.Fatalf("currency change undone inside the same month: %v", err)
	}
	must(t, assign("euro", 0, jan1.AddDate(0, 3, 0)))
	if err := assign("nope", 0, mar1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown plan: %v", err)
	}

	got, err := s.PlansForPeriod(ctx, "org_1", mar1, jan1.AddDate(0, 3, 0))
	must(t, err)
	if len(got) != 2 || got[0].PlanVersion != 1 || got[1].PlanVersion != 2 || got[1].Plan.MinimumCents != 2 || !got[1].EffectiveFrom.Equal(mar10) {
		t.Fatalf("March: %+v", got)
	}
	if got, err = s.PlansForPeriod(ctx, "org_1", jan1.AddDate(-1, 0, 0), jan1); err != nil || len(got) != 0 {
		t.Fatalf("before the first assignment: %+v %v", got, err)
	}

	inv := &Invoice{ID: "inv_1", OrgID: "org_1", PeriodStart: jan1, PeriodEnd: jan1.AddDate(0, 1, 0),
		Status: InvoiceFinalized, Body: []byte(`{"total_cents":5}`), CreatedAt: jan1}
	_, err = s.PutInvoice(ctx, inv)
	must(t, err)
	inv.ID, inv.Body = "inv_2", []byte(`{"total_cents":9}`)
	stored, err := s.PutInvoice(ctx, inv)
	if err != nil || stored.ID != "inv_1" || string(stored.Body) != `{"total_cents":5}` {
		t.Fatalf("a finalised invoice was replaced: %+v %v", stored, err)
	}
	if err := assign("std", 2, jan1.AddDate(0, 0, 3)); !errors.Is(err, ErrPeriodInvoiced) {
		t.Fatalf("plan change inside an invoiced period: %v", err)
	}
	must(t, s.SetInvoiceStatus(ctx, "inv_1", InvoiceFinalized, InvoiceCharged, "ch_1"))
	if err := s.SetInvoiceStatus(ctx, "inv_1", InvoiceFinalized, InvoiceCharged, "ch_2"); !errors.Is(err, ErrConflict) {
		t.Fatalf("charged twice: %v", err)
	}
	if l, err := s.ListInvoices(ctx, "org_1", 0); err != nil || len(l) != 1 || l[0].ProviderRef != "ch_1" {
		t.Fatalf("invoices: %+v %v", l, err)
	}
}

// TestTextThatPostgresRejects: one NUL or invalid byte failed the whole batch,
// taking unrelated events with it, and only on the cell.
func TestTextThatPostgresRejects(t *testing.T) { eachDialect(t, testTextThatPostgresRejects) }

func testTextThatPostgresRejects(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.AppendEvents(ctx, []*Event{
		{ID: "ev_1", TS: jan1, Type: "good"},
		{ID: "ev_2", TS: jan1.Add(time.Second), Type: "nul\x00byte"},
		{ID: "ev_3", TS: jan1.Add(2 * time.Second), Type: "bad\xffutf8"},
	}))
	evs, err := s.ListEvents(ctx, EventFilter{})
	must(t, err)
	if len(evs) != 3 || evs[1].Type != "nul\uFFFDbyte" || evs[0].Type != "bad\uFFFDutf8" {
		t.Fatalf("events: %+v", evs)
	}
}

// TestEventBatchIsAtomicAndRetryable mirrors the usage flush.
func TestEventBatchIsAtomicAndRetryable(t *testing.T) {
	eachDialect(t, testEventBatchIsAtomicAndRetryable)
}

func testEventBatchIsAtomicAndRetryable(t *testing.T, s Store) {
	ctx := context.Background()
	var evs []*Event
	for i := 0; i < 250; i++ {
		evs = append(evs, &Event{ID: "ev_" + time.Duration(i).String(), TS: jan1, Type: "x"})
	}
	for i := 0; i < 2; i++ {
		must(t, s.AppendEvents(ctx, evs))
	}
	got, err := s.ListEvents(ctx, EventFilter{Limit: 1000})
	if err != nil || len(got) != 250 {
		t.Fatalf("%d events after a retry, want 250 (%v)", len(got), err)
	}
}

// TestMetricSumKeepsItsFraction: REAL is four bytes on Postgres.
func TestMetricSumKeepsItsFraction(t *testing.T) { eachDialect(t, testMetricSumKeepsItsFraction) }

func testMetricSumKeepsItsFraction(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.InsertMetricSnapshots(ctx, []MetricSnapshot{{Name: "m", Sum: 123456789.125, TS: jan1}}))
	got, err := s.ListMetricSnapshots(ctx, "m", 1)
	if err != nil || len(got) != 1 || got[0].Sum != 123456789.125 {
		t.Fatalf("sum = %+v (%v)", got, err)
	}
}

func defaultPlan(currency string, nano int) *Plan {
	return &Plan{ID: "standard", Name: "standard", Currency: currency, Prices: fmt.Appendf(nil, `[{"unit":"cpu_second","nano_cents":%d}]`, nano)}
}

func TestDefaultPlanHistory(t *testing.T) { eachDialect(t, testDefaultPlanHistory) }

func testDefaultPlanHistory(t *testing.T, s Store) {
	ctx := context.Background()
	record := func(p *Plan, now time.Time) PlanAssignment {
		t.Helper()
		a, err := s.RecordDefaultPlan(ctx, p, now)
		must(t, err)
		return *a
	}
	history := func(want ...time.Time) []PlanAssignment {
		t.Helper()
		all, err := s.DefaultPlans(ctx)
		must(t, err)
		if len(all) != len(want) {
			t.Fatalf("history: %+v, want %d entries", all, len(want))
		}
		for i := range want {
			if !all[i].EffectiveFrom.Equal(want[i]) || all[i].PlanVersion != i+1 {
				t.Fatalf("entry %d: %+v, want it from %s", i, all[i], want[i])
			}
		}
		return all
	}
	jan10, jan20, feb1 := jan1.AddDate(0, 0, 9), jan1.AddDate(0, 0, 19), jan1.AddDate(0, 1, 0)
	record(defaultPlan("usd", 1), jan1)
	record(defaultPlan("USD", 1), jan1.Add(time.Hour)) // a restart
	history(time.Time{})
	if a := record(defaultPlan("usd", 2), jan10); !a.EffectiveFrom.Equal(jan10) {
		t.Fatalf("a new price applies from %s", a.EffectiveFrom)
	}
	history(time.Time{}, jan10)

	// Two currencies cannot share a month.
	if a := record(defaultPlan("eur", 2), jan20); !a.EffectiveFrom.Equal(feb1) {
		t.Fatalf("a new currency applies from %s", a.EffectiveFrom)
	}
	record(defaultPlan("eur", 2), jan20.Add(time.Hour))
	all := history(time.Time{}, jan10, feb1)
	if string(all[1].Plan.Prices) != string(defaultPlan("usd", 2).Prices) || all[2].Plan.Currency != "EUR" {
		t.Fatalf("history: %+v", all)
	}
	record(defaultPlan("usd", 2), jan20.Add(2*time.Hour)) // taken back in time
	history(time.Time{}, jan10)
	if a := record(defaultPlan("eur", 2), feb1); !a.EffectiveFrom.Equal(feb1) {
		t.Fatalf("at the start of a month a currency applies from %s", a.EffectiveFrom)
	}
}

// A machine that starts before its clock is set must not rewrite the history.
func TestDefaultPlanWithAClockThatIsBehind(t *testing.T) {
	eachDialect(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		feb10, early := jan1.AddDate(0, 1, 9), jan1.AddDate(-6, 0, 0)
		for i := range 2 {
			_, err := s.RecordDefaultPlan(ctx, defaultPlan("usd", i+1), feb10.Add(time.Duration(i)*time.Hour))
			must(t, err)
		}
		must(t, s.InsertUsageSamples(ctx, []UsageSample{{SandboxID: "sb", OrgID: "org_1", TS: feb10.Add(3 * time.Hour), CPUUS: 1}}))
		if _, err := s.RecordDefaultPlan(ctx, defaultPlan("usd", 2), early); err != nil {
			t.Errorf("a start without a change of prices: %v", err)
		}
		for _, cur := range []string{"usd", "eur"} {
			if _, err := s.RecordDefaultPlan(ctx, defaultPlan(cur, 3), early); err == nil || !strings.Contains(err.Error(), "clock") {
				t.Errorf("%s recorded years before the prices in force: %v", cur, err)
			}
		}
		if all, err := s.DefaultPlans(ctx); err != nil || len(all) != 2 {
			t.Errorf("history: %+v %v", all, err)
		}
	})
}

// Nor may a clock that was ahead once keep later prices from being recorded.
func TestDefaultPlanAfterAClockThatWasAhead(t *testing.T) {
	ahead, apr1 := jan1.AddDate(4, 0, 0), jan1.AddDate(0, 3, 0)
	for name, first := range map[string]time.Time{"at the first start": ahead, "at a change of prices": jan1} {
		t.Run(name, func(t *testing.T) {
			eachDialect(t, func(t *testing.T, s Store) {
				ctx := context.Background()
				_, err := s.RecordDefaultPlan(ctx, defaultPlan("usd", 1), first)
				must(t, err)
				if first != ahead {
					_, err := s.RecordDefaultPlan(ctx, defaultPlan("usd", 2), ahead)
					must(t, err)
				}
				for _, at := range []time.Time{apr1, apr1.Add(time.Hour)} { // and a restart
					a, err := s.RecordDefaultPlan(ctx, defaultPlan("usd", 2), at)
					must(t, err)
					if !a.EffectiveFrom.Equal(apr1) {
						t.Fatalf("the new prices apply from %s, want %s", a.EffectiveFrom, apr1)
					}
				}
				all, err := s.DefaultPlans(ctx)
				must(t, err)
				if len(all) != 2 || all[0].EffectiveFrom.UnixMilli() > 0 || string(all[0].Plan.Prices) != string(defaultPlan("usd", 1).Prices) {
					t.Errorf("earlier usage lost its price: %+v", all)
				}
			})
		})
	}
}

// A plan that was assigned to fit a coming default currency is in the way of
// taking that currency back.
func TestTakingBackACurrencyRespectsAssignments(t *testing.T) {
	eachDialect(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		record := func(cur string, nano, day int) error {
			_, err := s.RecordDefaultPlan(ctx, defaultPlan(cur, nano), jan1.AddDate(0, 0, day-1))
			return err
		}
		must(t, record("usd", 1, 1))
		must(t, record("eur", 1, 15))
		must(t, s.CreateOrg(ctx, &Org{ID: "org_1", CreatedAt: jan1}))
		must(t, s.PutPlanVersion(ctx, &Plan{ID: "pro", Currency: "eur", Prices: []byte(`[]`), CreatedAt: jan1}))
		feb1 := jan1.AddDate(0, 1, 0)
		assign := func(at time.Time) error {
			return s.AssignPlan(ctx, PlanAssignment{OrgID: "org_1", PlanID: "pro", EffectiveFrom: at})
		}
		must(t, assign(feb1.AddDate(0, 0, 9)))
		for _, nano := range []int{1, 2} { // the old prices, and new ones in the old currency
			if err := record("usd", nano, 21); !errors.Is(err, ErrCurrencyChange) || !strings.Contains(err.Error(), "org_1") {
				t.Errorf("February of org_1 would be in two currencies: %v", err)
			}
		}
		if all, err := s.DefaultPlans(ctx); err != nil || len(all) != 2 {
			t.Fatalf("history after a refusal: %+v %v", all, err)
		}
		must(t, assign(feb1)) // the way out that the error names
		must(t, record("usd", 1, 22))
	})
}

// A plan assigned for later was checked against the default currency of its day.
// Changing that currency must not leave a month in two currencies.
func TestDefaultCurrencyRespectsLaterAssignments(t *testing.T) {
	eachDialect(t, func(t *testing.T, s Store) {
		ctx := context.Background()
		_, err := s.RecordDefaultPlan(ctx, defaultPlan("usd", 1), jan1)
		must(t, err)
		must(t, s.PutPlanVersion(ctx, &Plan{ID: "pro", Currency: "usd", Prices: []byte(`[]`), CreatedAt: jan1}))
		jan15, feb1 := jan1.AddDate(0, 0, 14), jan1.AddDate(0, 1, 0)
		for org, at := range map[string]time.Time{"org_soon": jan1.AddDate(0, 0, 19), "org_first": feb1.AddDate(0, 1, 0), "org_mid": feb1.AddDate(0, 0, 9)} {
			must(t, s.CreateOrg(ctx, &Org{ID: org, CreatedAt: jan1}))
			must(t, s.AssignPlan(ctx, PlanAssignment{OrgID: org, PlanID: "pro", EffectiveFrom: at}))
		}
		_, err = s.RecordDefaultPlan(ctx, defaultPlan("eur", 1), jan15)
		if !errors.Is(err, ErrCurrencyChange) || !strings.Contains(err.Error(), "org_mid") ||
			strings.Contains(err.Error(), "org_soon") || strings.Contains(err.Error(), "org_first") {
			t.Fatalf("February of org_mid would be in two currencies: %v", err)
		}
		if all, err := s.DefaultPlans(ctx); err != nil || len(all) != 1 {
			t.Fatalf("history after a refusal: %+v %v", all, err)
		}
		// Once that plan has started there is nothing in the way.
		_, err = s.RecordDefaultPlan(ctx, defaultPlan("eur", 1), feb1.AddDate(0, 0, 10))
		must(t, err)
	})
}

func TestConcurrentDefaultPlanRecording(t *testing.T) {
	eachDialect(t, func(t *testing.T, s Store) {
		var wg sync.WaitGroup
		errs := make([]error, 2)
		for i := range errs {
			wg.Go(func() { _, errs[i] = s.RecordDefaultPlan(context.Background(), defaultPlan("usd", 1), time.Now()) })
		}
		wg.Wait()
		must(t, errors.Join(errs...))
		if all, err := s.DefaultPlans(context.Background()); err != nil || len(all) != 1 {
			t.Fatalf("history: %+v %v", all, err)
		}
	})
}

// TestReplacingTheFirstPlanChecksTheCurrency: the assignment being replaced hid
// that the month had begun on the default plan, in another currency.
func TestReplacingTheFirstPlanChecksTheCurrency(t *testing.T) {
	eachDialect(t, testReplacingTheFirstPlanChecksTheCurrency)
}

func testReplacingTheFirstPlanChecksTheCurrency(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.CreateOrg(ctx, &Org{ID: "org_1", CreatedAt: jan1}))
	_, err := s.RecordDefaultPlan(ctx, defaultPlan("usd", 1), jan1)
	must(t, err)
	for _, cur := range []string{"usd", "eur"} {
		must(t, s.PutPlanVersion(ctx, &Plan{ID: cur, Currency: cur, Prices: []byte(`[]`), CreatedAt: jan1}))
	}
	assign := func(plan string, at time.Time) error {
		return s.AssignPlan(ctx, PlanAssignment{OrgID: "org_1", PlanID: plan, EffectiveFrom: at})
	}
	jan10 := jan1.AddDate(0, 0, 9)
	if err := assign("eur", jan10); !errors.Is(err, ErrCurrencyChange) {
		t.Fatalf("leaving the default plan mid-month for another currency: %v", err)
	}
	must(t, assign("usd", jan10))
	if err := assign("eur", jan10); !errors.Is(err, ErrCurrencyChange) {
		t.Fatalf("replacing the first assignment: %v", err)
	}
	must(t, assign("usd", jan10)) // still correctable
	must(t, assign("eur", jan1.AddDate(0, 1, 0)))
}
