package store

import (
	"context"
	"errors"
	"fmt"
	"math"
	"testing"
	"time"
)

var jan1 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func sample(sandbox string, at time.Time, memKB int64) UsageSample {
	return UsageSample{SandboxID: sandbox, TS: at, CPUUS: 1_000_000, MemPeakKB: memKB, RxBytes: 10, TxBytes: 100,
		Running: true, ProjectID: "prj_u", OrgID: "org_u", ExternalUserID: "u", IntervalS: 15}
}

func rollupOne(t *testing.T, s Store, from, to time.Time) UsageRow {
	t.Helper()
	rows, err := s.UsageRollup(context.Background(), UsageFilter{ProjectID: "prj_u", GroupBy: "project_id", From: from, To: to})
	must(t, err)
	if len(rows) == 0 {
		return UsageRow{}
	}
	if len(rows) > 1 {
		t.Fatalf("rows: %+v", rows)
	}
	return rows[0]
}

// TestMemoryIsIntegratedPerSample: one large sandbox for a moment must not set
// the memory rate for everything else the project ran.
func TestMemoryIsIntegratedPerSample(t *testing.T) { eachDialect(t, testMemoryIsIntegratedPerSample) }

func testMemoryIsIntegratedPerSample(t *testing.T, s Store) {
	const gib = 1 << 20 // in KiB
	var us []UsageSample
	us = append(us, sample("sb_big", jan1, 16*gib))
	for i := 0; i < 240; i++ { // an hour of 128 MiB
		us = append(us, sample("sb_small", jan1.Add(time.Duration(i)*15*time.Second), gib/8))
	}
	idle := sample("sb_idle", jan1, 64*gib)
	idle.Running = false
	us = append(us, idle)
	must(t, s.InsertUsageSamples(context.Background(), us))

	want := int64(16*gib*15 + gib/8*3600)
	// Both sources must agree: the hourly ledger and the raw samples.
	if got := rollupOne(t, s, jan1, jan1.Add(time.Hour)).MemKBSeconds; got != want {
		t.Fatalf("ledger: mem_kb_seconds = %d, want %d", got, want)
	}
	if got := rollupOne(t, s, jan1, jan1.Add(time.Hour-time.Millisecond)).MemKBSeconds; got != want {
		t.Fatalf("raw: mem_kb_seconds = %d, want %d", got, want)
	}
}

// TestAdjacentPeriodsBillEachSampleOnce splits a run of samples at every kind
// of boundary, before and after the raw samples have been pruned.
func TestAdjacentPeriodsBillEachSampleOnce(t *testing.T) {
	eachDialect(t, testAdjacentPeriodsBillEachSampleOnce)
}

func testAdjacentPeriodsBillEachSampleOnce(t *testing.T, s Store) {
	ctx := context.Background()
	end := jan1.Add(5 * time.Hour)
	var us []UsageSample
	for at := jan1; at.Before(end); at = at.Add(15 * time.Second) {
		us = append(us, sample("sb_1", at, 1024))
	}
	must(t, s.InsertUsageSamples(ctx, us))
	total := float64(len(us) * 15)

	splits := []time.Time{
		jan1,                                     // empty first period
		jan1.Add(2 * time.Hour),                  // on an hour, on a sample
		jan1.Add(2*time.Hour + 15*time.Second),   // on a sample
		jan1.Add(2*time.Hour + 20*time.Second),   // between samples
		jan1.Add(2*time.Hour + time.Millisecond), // just after a sample
		jan1.Add(40 * time.Minute),               // same hour as the start
	}
	n := int64(len(us))
	check := func(stage string) {
		t.Helper()
		// Every billed quantity, not just time, must survive the hourly ledger.
		all := rollupOne(t, s, jan1, end)
		if all.CPUSeconds != float64(n) || all.MemKBSeconds != n*15*1024 || all.MemPeakKB != 1024 ||
			all.RxBytes != n*10 || all.TxBytes != n*100 || all.RunningSeconds != total {
			t.Errorf("%s: whole period = %+v, want the sum of %d samples", stage, all, n)
		}
		for _, split := range splits {
			a, b := rollupOne(t, s, jan1, split), rollupOne(t, s, split, end)
			if got := a.RunningSeconds + b.RunningSeconds; got != total {
				t.Errorf("%s, split at %s: %v + %v = %v s billed, want %v", stage, split.Format("15:04:05.000"),
					a.RunningSeconds, b.RunningSeconds, got, total)
			}
		}
	}
	check("with raw samples")
	mid := jan1.Add(2*time.Hour + 20*time.Second)
	if got := rollupOne(t, s, mid, mid.Add(time.Minute)).RunningSeconds; got != 60 {
		t.Fatalf("a window inside one hour = %v s, want 60", got)
	}

	_, err := s.Prune(ctx, PrunePolicy{RawUsage: end}, 0)
	must(t, err)
	check("after raw samples expired")
}

// failNthInsert makes the nth write to usage_samples in a batch fail.
func failNthInsert(t *testing.T, s Store, sandbox string) (repair func()) {
	t.Helper()
	db := s.(*sqlStore)
	ctx := context.Background()
	run := func(q string) {
		t.Helper()
		if _, err := db.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if db.dialect == "postgres" {
		run(`ALTER TABLE usage_samples ADD CONSTRAINT injected CHECK (sandbox_id <> '` + sandbox + `')`)
		return func() { run(`ALTER TABLE usage_samples DROP CONSTRAINT injected`) }
	}
	run(`CREATE TRIGGER injected BEFORE INSERT ON usage_samples WHEN NEW.sandbox_id = '` + sandbox + `'
	     BEGIN SELECT RAISE(ABORT, 'injected failure'); END`)
	return func() { run(`DROP TRIGGER injected`) }
}

// TestFailedFlushCanBeRetried: a batch used to commit in chunks, so when a
// later chunk failed the retry stored, and billed, the earlier ones again.
func TestFailedFlushCanBeRetried(t *testing.T) { eachDialect(t, testFailedFlushCanBeRetried) }

func testFailedFlushCanBeRetried(t *testing.T, s Store) {
	ctx := context.Background()
	var us []UsageSample
	for i := 0; i < 300; i++ {
		us = append(us, sample(fmt.Sprintf("sb_%03d", i), jan1, 1024))
	}
	repair := failNthInsert(t, s, "sb_250") // in the third chunk of 100
	if err := s.InsertUsageSamples(ctx, us); err == nil {
		t.Fatal("the injected failure did not happen")
	}
	if got := rollupOne(t, s, jan1, jan1.Add(time.Hour)); got.RunningSeconds != 0 {
		t.Fatalf("a failed flush left %v s behind", got.RunningSeconds)
	}
	repair()
	for i := 0; i < 2; i++ { // the second call is a commit whose reply was lost
		must(t, s.InsertUsageSamples(ctx, us))
	}
	got := rollupOne(t, s, jan1, jan1.Add(time.Hour))
	if got.RunningSeconds != 4500 || got.TxBytes != 30000 {
		t.Fatalf("billed %v s and %d bytes, want 4500 and 30000", got.RunningSeconds, got.TxBytes)
	}
	states, err := s.EgressStates(ctx, jan1)
	must(t, err)
	if len(states) != 0 {
		t.Fatalf("egress for an org that does not exist: %+v", states)
	}
}

// TestUnattributedSamplesAreAttributed: the sampler sends an empty project when
// its own lookup fails. Stored like that, the usage is never billed.
func TestUnattributedSamplesAreAttributed(t *testing.T) {
	eachDialect(t, testUnattributedSamplesAreAttributed)
}

func testUnattributedSamplesAreAttributed(t *testing.T, s Store) {
	ctx := context.Background()
	seedTenant(t, s, "org_u", "prj_u", 5)
	sb := newSandbox("org_u", "prj_u", "sb_1")
	sb.ExternalUserID = "u7"
	must(t, s.CreateSandbox(ctx, sb))
	must(t, s.InsertUsageSamples(ctx, []UsageSample{
		{SandboxID: "sb_1", TS: jan1, Running: true, IntervalS: 15},
		{SandboxID: "sb_other", TS: jan1, Running: true, IntervalS: 15, ProjectID: "prj_u"}, // org missing only
	}))
	rows, err := s.UsageRollup(ctx, UsageFilter{OrgID: "org_u", GroupBy: "external_user_id"})
	must(t, err)
	if len(rows) != 2 || rows[1].Group != "u7" || rows[0].RunningSeconds+rows[1].RunningSeconds != 30 {
		t.Fatalf("rollup: %+v", rows)
	}
	// The bill must survive the project's deletion.
	must(t, s.DeleteProject(ctx, "prj_u"))
	rows, err = s.UsageRollup(ctx, UsageFilter{OrgID: "org_u", GroupBy: "project_id"})
	must(t, err)
	if len(rows) != 1 || rows[0].RunningSeconds != 30 {
		t.Fatalf("deleting a project erased its usage: %+v", rows)
	}
}

// TestLateInvoiceEqualsPromptInvoice: raw samples expire within days and used
// to take the invoice with them.
func TestLateInvoiceEqualsPromptInvoice(t *testing.T) {
	eachDialect(t, testLateInvoiceEqualsPromptInvoice)
}

func testLateInvoiceEqualsPromptInvoice(t *testing.T, s Store) {
	ctx := context.Background()
	var us []UsageSample
	for d := 0; d < 31; d++ {
		us = append(us, sample("sb_1", jan1.AddDate(0, 0, d), 1024))
	}
	must(t, s.InsertUsageSamples(ctx, us))
	feb1 := jan1.AddDate(0, 1, 0)
	prompt := rollupOne(t, s, jan1, feb1)

	now := feb1.AddDate(0, 0, 40)
	_, err := s.Prune(ctx, PrunePolicy{Ops: now.AddDate(0, 0, -30), RawUsage: now.AddDate(0, 0, -7), Usage: now.AddDate(0, 0, -400)}, 0)
	must(t, err)
	if late := rollupOne(t, s, jan1, feb1); late != prompt || late.RunningSeconds != 31*15 {
		t.Fatalf("late invoice %+v, prompt invoice %+v", late, prompt)
	}
	since, err := s.UsageRetainedSince(ctx)
	must(t, err)
	if since.After(jan1) {
		t.Fatalf("retained since %s, but January is complete", since)
	}

	_, err = s.Prune(ctx, PrunePolicy{Usage: jan1.AddDate(0, 0, 10)}, 0)
	must(t, err)
	if since, err = s.UsageRetainedSince(ctx); err != nil || !since.Equal(jan1.AddDate(0, 0, 10)) {
		t.Fatalf("retained since %s (%v); a January invoice would be silently low", since, err)
	}
}

func TestEgressQuota(t *testing.T) { eachDialect(t, testEgressQuota) }

func testEgressQuota(t *testing.T, s Store) {
	ctx := context.Background()
	seedTenant(t, s, "org_u", "prj_u", 5)
	now := time.Now().UTC()
	n := 0
	send := func(at time.Time, bytes int64) {
		t.Helper()
		n++
		u := sample("sb_1", at.Add(time.Duration(n)*time.Millisecond), 0)
		u.TxBytes = bytes
		must(t, s.InsertUsageSamples(ctx, []UsageSample{u}))
	}
	state := func(at time.Time) *EgressState {
		t.Helper()
		e, err := s.OrgEgressState(ctx, "org_u", at)
		must(t, err)
		return e
	}
	send(now, 1000)
	if e := state(now); e.TxBytes != 1000 || e.QuotaBytes != UnlimitedEgress || e.Exceeded() || e.Warning() {
		t.Fatalf("no quota configured: %+v", e)
	}

	must(t, s.PutPlanVersion(ctx, &Plan{ID: "p", Currency: "usd", Prices: []byte(`[]`), EgressQuotaBytes: 1100, CreatedAt: now}))
	must(t, s.AssignPlan(ctx, PlanAssignment{OrgID: "org_u", PlanID: "p", EffectiveFrom: now.Add(-time.Minute)}))
	if e := state(now); e.QuotaBytes != 1100 || !e.Warning() || e.Exceeded() {
		t.Fatalf("plan quota: %+v", e)
	}
	send(now, 100)
	if e := state(now); !e.Exceeded() {
		t.Fatalf("at the quota: %+v", e)
	}

	first, err := s.MarkEgressNotified(ctx, "org_u", now, EgressExceeded)
	must(t, err)
	again, err := s.MarkEgressNotified(ctx, "org_u", now, EgressExceeded)
	must(t, err)
	if !first || again {
		t.Fatalf("notified first=%v again=%v, want exactly once", first, again)
	}

	must(t, s.SetOrgEgressQuota(ctx, "org_u", 5000))
	if e := state(now); e.QuotaBytes != 5000 || e.Exceeded() {
		t.Fatalf("override: %+v", e)
	}
	if rearmed, err := s.MarkEgressNotified(ctx, "org_u", now, EgressExceeded); err != nil || !rearmed {
		t.Fatalf("raising the quota did not re-arm the event: %v %v", rearmed, err)
	}
	must(t, s.SetOrgEgressQuota(ctx, "org_u", UnlimitedEgress))
	if e := state(now); e.Exceeded() || e.QuotaBytes != UnlimitedEgress {
		t.Fatalf("unlimited override: %+v", e)
	}
	next := time.Date(now.Year(), now.Month()+1, 1, 0, 0, 0, 0, time.UTC)
	if e := state(next); e.TxBytes != 0 {
		t.Fatalf("a new month starts at %d bytes", e.TxBytes)
	}
	all, err := s.EgressStates(ctx, now)
	must(t, err)
	if len(all) != 1 || all[0].TxBytes != 1100 {
		t.Fatalf("states: %+v", all)
	}
	if err := s.SetOrgEgressQuota(ctx, "org_none", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown org: %v", err)
	}
}

// TestHostileSamplesCannotEraseUsage: a node reports its own numbers. Large ones
// used to wrap the totals to a negative number of the sender's choice, which
// took the rest of the organisation's usage off its bill and its egress quota.
func TestHostileSamplesCannotEraseUsage(t *testing.T) {
	eachDialect(t, testHostileSamplesCannotEraseUsage)
}

func testHostileSamplesCannotEraseUsage(t *testing.T, s Store) {
	ctx := context.Background()
	seedTenant(t, s, "org_u", "prj_u", 5)
	must(t, s.SetOrgEgressQuota(ctx, "org_u", 1000))
	honest := sample("sb_honest", jan1, 1024)
	honest.TxBytes = 5000
	must(t, s.InsertUsageSamples(ctx, []UsageSample{honest}))
	before := rollupOne(t, s, jan1, jan1.Add(time.Hour))

	hostile := func(i int) UsageSample {
		return UsageSample{SandboxID: "sb_own", TS: jan1.Add(time.Duration(i) * time.Second), CPUUS: math.MaxInt64 - 7,
			MemPeakKB: math.MaxInt64, RxBytes: math.MaxInt64, TxBytes: math.MaxInt64, Running: true, IntervalS: math.MaxInt64 - int64(i)}
	}
	for i := range 3 { // within one batch, and onto a stored total
		a, b := hostile(2*i), hostile(2*i+1)
		a.OrgID, a.ProjectID, b.OrgID, b.ProjectID = "org_u", "prj_u", "org_u", "prj_u"
		must(t, s.InsertUsageSamples(ctx, []UsageSample{a, b}))
	}
	negative := UsageSample{SandboxID: "sb_minus", TS: jan1, CPUUS: math.MinInt64, MemPeakKB: math.MinInt64,
		RxBytes: math.MinInt64, TxBytes: math.MinInt64, Running: true, IntervalS: 15, OrgID: "org_u", ProjectID: "prj_u"}
	must(t, s.InsertUsageSamples(ctx, []UsageSample{negative}))

	for source, to := range map[string]time.Time{"ledger": jan1.Add(time.Hour), "raw samples": jan1.Add(time.Hour - time.Millisecond)} {
		got := rollupOne(t, s, jan1, to)
		if got.CPUSeconds < before.CPUSeconds || got.MemKBSeconds < before.MemKBSeconds || got.RxBytes < before.RxBytes ||
			got.TxBytes < before.TxBytes || got.RunningSeconds < before.RunningSeconds {
			t.Errorf("%s: usage fell from %+v to %+v", source, before, got)
		}
	}
	// Raising the stored total to its limit must not wrap it either.
	db := s.(*sqlStore)
	_, err := db.exec(ctx, `UPDATE egress_usage SET tx_bytes = ?`, maxEgressTotal-1)
	must(t, err)
	last := hostile(100)
	last.OrgID, last.ProjectID = "org_u", "prj_u"
	must(t, s.InsertUsageSamples(ctx, []UsageSample{last}))
	if e, err := s.OrgEgressState(ctx, "org_u", jan1); err != nil || !e.Exceeded() || e.TxBytes != maxEgressTotal {
		t.Errorf("egress quota was reset: %+v (%v)", e, err)
	}
}
