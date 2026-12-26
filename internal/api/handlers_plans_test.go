package api

import (
	"encoding/json"
	"fmt"
	"net/url"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/billing"
	"github.com/substrate-sh/substrate/internal/store"
)

func monthStart(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// addUsage records an hour of running time for org at ts.
func addUsage(t *testing.T, e *attackEnv, org, project string, ts time.Time) {
	t.Helper()
	if err := e.st.InsertUsageSample(t.Context(), store.UsageSample{SandboxID: "sb_" + org + project, OrgID: org, ProjectID: project,
		TS: ts, Running: true, IntervalS: 3600}); err != nil {
		t.Fatal(err)
	}
}

func periodQuery(from, to time.Time) string {
	return "?" + url.Values{"from": {from.Format(time.RFC3339)}, "to": {to.Format(time.RFC3339)}}.Encode()
}

func totalCents(t *testing.T, inv map[string]any) float64 {
	t.Helper()
	n, ok := inv["total_cents"].(float64)
	if !ok {
		t.Fatalf("no total in %v", inv)
	}
	return n
}

func TestOrgsArePricedByTheirOwnPlan(t *testing.T) {
	e, admin := adminEnv(t)
	orgKey, otherKey := tenantKeys(t, e)
	e.cfg.Billing.SandboxSecondNanoCents = 1e7 // 36 cents an hour

	from := monthStart(time.Now().UTC().AddDate(0, -1, 0))
	to := from.AddDate(0, 1, 0)
	mid := from.AddDate(0, 0, 14)
	for _, org := range []string{"1", "2"} {
		addUsage(t, e, "org_"+org, "prj_"+org, from.AddDate(0, 0, 2))
		addUsage(t, e, "org_"+org, "prj_"+org, mid.AddDate(0, 0, 2))
	}
	period := periodQuery(from, to)
	if got := totalCents(t, e.must(200, "GET", "/v1/usage/invoice"+period, "", orgKey, "")); got != 72 {
		t.Fatalf("config plan: got %v cents, want 72", got)
	}

	// 72 cents an hour, 10 cents of credit, from the middle of the month.
	v1 := e.must(201, "POST", "/v1/admin/plans", `{"id":"pro","currency":"usd","included_cents":10,"prices":[{"unit":"sandbox_second","nano_cents":20000000}]}`, admin, "")
	if v1["version"] != 1.0 {
		t.Fatalf("got %v", v1)
	}
	e.must(200, "PUT", "/v1/admin/orgs/org_1/plan", `{"plan_id":"pro","effective_from":"`+mid.Format(time.RFC3339)+`"}`, admin, "")
	inv := e.must(200, "GET", "/v1/usage/invoice"+period, "", orgKey, "")
	if got := totalCents(t, inv); got != 36+72-10 {
		t.Errorf("changed mid-month: got %v cents, want 98: %v", got, inv)
	}
	if got := totalCents(t, e.must(200, "GET", "/v1/usage/invoice"+period, "", otherKey, "")); got != 72 {
		t.Errorf("the other org's price changed to %v", got)
	}
	if got := totalCents(t, e.must(200, "GET", "/v1/admin/orgs/org_1/invoice"+period, "", admin, "")); got != 98 {
		t.Errorf("the operator sees %v cents, the tenant 98", got)
	}
	// A project key sees its usage priced, never the organisation's credit.
	if inv := e.must(200, "GET", "/v1/usage/invoice"+period, "", e.apiKey, ""); totalCents(t, inv) != 108 || inv["credit_cents"] != 0.0 {
		t.Errorf("project invoice: %v", inv)
	}

	// A new version does not touch orgs that were assigned the old one.
	e.must(201, "POST", "/v1/admin/plans", `{"id":"pro","currency":"usd","prices":[{"unit":"sandbox_second","nano_cents":1}]}`, admin, "")
	if plan := e.must(200, "GET", "/v1/plan", "", orgKey, ""); plan["id"] != "pro" || plan["version"] != 1.0 || plan["included_cents"] != 10.0 {
		t.Errorf("tenant plan: %v", plan)
	}
	if plan := e.must(200, "GET", "/v1/plan", "", e.apiKey, ""); plan["included_cents"] != nil {
		t.Errorf("a project key sees the organisation's credit: %v", plan)
	}
	if plan := e.must(200, "GET", "/v1/admin/orgs/org_2/plan", "", admin, ""); plan["id"] != e.cfg.Billing.PlanID {
		t.Errorf("unassigned org: %v", plan)
	}
}

// TestFinalisedInvoiceNeverChanges: neither a later plan nor deleted usage may
// alter a bill that was sent.
func TestFinalisedInvoiceNeverChanges(t *testing.T) {
	e, admin := adminEnv(t)
	orgKey, _ := tenantKeys(t, e)
	e.cfg.Billing.SandboxSecondNanoCents = 1e7
	from := monthStart(time.Now().UTC().AddDate(0, -2, 0))
	to := from.AddDate(0, 1, 0)
	addUsage(t, e, "org_1", "prj_1", from.AddDate(0, 0, 3))
	if err := e.st.CreateOrg(t.Context(), &store.Org{ID: "org_old", Name: "old", CreatedAt: from}); err != nil {
		t.Fatal(err)
	}
	// org_1 was created today, so FinalizeMonth would skip it.
	inv, err := billing.BuildInvoice(t.Context(), e.st, billing.InvoiceRequest{OrgID: "org_1", Fallback: e.srv.planFromConfig(), From: from, To: to})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(inv)
	if _, err := e.st.PutInvoice(t.Context(), &store.Invoice{ID: "inv_1", OrgID: "org_1", PeriodStart: from, PeriodEnd: to,
		Status: store.InvoiceFinalized, Body: raw, CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	path := "/v1/usage/invoice" + periodQuery(from, to)
	before := e.callDoc("GET", path, "", orgKey, "").Body.String()

	e.cfg.Billing.SandboxSecondNanoCents = 9e7
	if _, err := e.st.Prune(t.Context(), store.PrunePolicy{RawUsage: time.Now(), Usage: time.Now()}, 0); err != nil {
		t.Fatal(err)
	}
	after := e.callDoc("GET", path, "", orgKey, "")
	if after.Code != 200 || after.Body.String() != before {
		t.Errorf("the invoice changed: %d\n%s\n%s", after.Code, before, after.Body)
	}
	if out := e.must(200, "GET", "/v1/admin/orgs/org_1/invoices", "", admin, ""); len(out["invoices"].([]any)) != 1 {
		t.Errorf("got %v", out)
	}
	e.must(201, "POST", "/v1/admin/plans", `{"id":"p","currency":"usd"}`, admin, "")
	out := e.must(409, "PUT", "/v1/admin/orgs/org_1/plan", `{"plan_id":"p","effective_from":"`+from.Format(time.RFC3339)+`"}`, admin, "")
	if out["code"] != "period_invoiced" {
		t.Errorf("got %v", out)
	}
}

// TestInvoiceRefusesPeriodsPastRetention: F9. The answer used to be a bill that
// was too low, with nothing to say so.
func TestInvoiceRefusesPeriodsPastRetention(t *testing.T) {
	e, admin := adminEnv(t)
	now := time.Now().UTC()
	addUsage(t, e, "org_1", "prj_1", now.AddDate(0, 0, -100))
	cutoff := now.AddDate(0, 0, -50)
	if _, err := e.st.Prune(t.Context(), store.PrunePolicy{RawUsage: cutoff, Usage: cutoff}, 0); err != nil {
		t.Fatal(err)
	}
	old := periodQuery(now.AddDate(0, 0, -120), now)
	for path, key := range map[string]string{"/v1/usage/invoice": e.apiKey, "/v1/admin/orgs/org_1/invoice": admin} {
		if out := e.must(400, "GET", path+old, "", key, ""); out["code"] != "period_not_retained" {
			t.Errorf("%s: %v", path, out)
		}
		e.must(200, "GET", path+periodQuery(now.AddDate(0, 0, -40), now), "", key, "")
	}
	usage := func(days int) string { return fmt.Sprint("/v1/usage?from=", now.AddDate(0, 0, -days).UnixMilli()) }
	if out := e.must(400, "GET", usage(80), "", e.apiKey, ""); out["code"] != "period_not_retained" {
		t.Errorf("/v1/usage: %v", out)
	}
	e.must(200, "GET", usage(40), "", e.apiKey, "")
}

func TestPlanValidation(t *testing.T) {
	e, admin := adminEnv(t)
	for _, body := range []string{
		`{"currency":"usd"}`,
		`{"id":"p"}`,
		`{"id":"p","currency":"dollars"}`,
		`{"id":"p","currency":"usd","included_cents":-1}`,
		`{"id":"p","currency":"usd","egress_quota_bytes":-2}`,
		`{"id":"p","currency":"usd","prices":[{"unit":"gpu_hour","nano_cents":1}]}`,
		`{"id":"p","currency":"usd","prices":[{"unit":"cpu_second","nano_cents":-1}]}`,
	} {
		e.must(400, "POST", "/v1/admin/plans", body, admin, "")
	}
	e.must(201, "POST", "/v1/admin/plans", `{"id":"eur","currency":"eur"}`, admin, "")
	e.must(404, "PUT", "/v1/admin/orgs/org_none/plan", `{"plan_id":"eur"}`, admin, "")
	e.must(400, "PUT", "/v1/admin/orgs/org_1/plan", `{"plan_id":"none"}`, admin, "")
	e.must(400, "PUT", "/v1/admin/orgs/org_1/plan", `{"plan_id":"eur","plan_version":9}`, admin, "")

	// The config plan is in USD: leaving it mid-month would make that month
	// impossible to add up.
	next := monthStart(time.Now().UTC()).AddDate(0, 1, 0)
	mid := next.AddDate(0, 0, 9).Format(time.RFC3339)
	if out := e.must(409, "PUT", "/v1/admin/orgs/org_1/plan", `{"plan_id":"eur","effective_from":"`+mid+`"}`, admin, ""); out["code"] != "currency_change" {
		t.Errorf("got %v", out)
	}
	e.must(200, "PUT", "/v1/admin/orgs/org_1/plan", `{"plan_id":"eur","effective_from":"`+next.Format(time.RFC3339)+`"}`, admin, "")
}

// TestInvoicesUseTheConfiguredPricesOfTheTime: the config file only holds
// today's prices, which used to apply to all usage not invoiced yet.
func TestInvoicesUseTheConfiguredPricesOfTheTime(t *testing.T) {
	e, admin := adminEnv(t)
	orgKey, _ := tenantKeys(t, e)
	from := monthStart(time.Now().UTC().AddDate(0, -1, 0))
	mid, to := from.AddDate(0, 0, 14), from.AddDate(0, 1, 0)
	record := func(currency string, nanoCents int64, at time.Time) {
		t.Helper()
		e.cfg.Billing.Currency, e.cfg.Billing.SandboxSecondNanoCents = currency, nanoCents
		// As noded does at startup.
		if _, err := billing.RecordDefaultPlan(t.Context(), e.st, billing.PlanFromConfig(e.cfg.Billing), at); err != nil {
			t.Fatal(err)
		}
	}
	record("usd", 1e7, from) // 36 cents an hour
	addUsage(t, e, "org_1", "prj_1", from.AddDate(0, 0, 2))
	record("usd", 2e7, mid)
	addUsage(t, e, "org_1", "prj_1", mid.AddDate(0, 0, 2))
	if got := totalCents(t, e.must(200, "GET", "/v1/usage/invoice"+periodQuery(from, to), "", orgKey, "")); got != 36+72 {
		t.Errorf("got %v cents, want 108", got)
	}

	// A new currency waits for the next month. Until then the org is on dollars,
	// whatever the file says, and may go to another plan in dollars.
	record("eur", 3e7, mid.AddDate(0, 0, 3))
	e.must(201, "POST", "/v1/admin/plans", `{"id":"eur","currency":"eur"}`, admin, "")
	e.must(201, "POST", "/v1/admin/plans", `{"id":"usd","currency":"usd"}`, admin, "")
	at := mid.AddDate(0, 0, 5).Format(time.RFC3339)
	e.must(409, "PUT", "/v1/admin/orgs/org_1/plan", `{"plan_id":"eur","effective_from":"`+at+`"}`, admin, "")
	e.must(200, "PUT", "/v1/admin/orgs/org_1/plan", `{"plan_id":"usd","effective_from":"`+at+`"}`, admin, "")
}

// TestFirstPlanIsCheckedAgainstTheDefaultPlan: a first plan that is replaced at
// the same instant hid that the month had begun on the default plan.
func TestFirstPlanIsCheckedAgainstTheDefaultPlan(t *testing.T) {
	for _, recorded := range []bool{true, false} { // a node of a fleet records nothing
		t.Run(fmt.Sprint("recorded=", recorded), func(t *testing.T) {
			e, admin := adminEnv(t)
			e.cfg.Billing.Currency = "USD"
			if recorded {
				if _, err := billing.RecordDefaultPlan(t.Context(), e.st, billing.PlanFromConfig(e.cfg.Billing), time.Now()); err != nil {
					t.Fatal(err)
				}
			}
			e.must(201, "POST", "/v1/admin/plans", `{"id":"eur","currency":"eur"}`, admin, "")
			e.must(201, "POST", "/v1/admin/plans", `{"id":"usd","currency":"usd"}`, admin, "")
			first := monthStart(time.Now().UTC())
			assign := func(status int, plan string, at time.Time) {
				t.Helper()
				out := e.must(status, "PUT", "/v1/admin/orgs/org_1/plan", fmt.Sprintf(`{"plan_id":%q,"effective_from":%q}`, plan, at.Format(time.RFC3339)), admin, "")
				if status == 409 && out["code"] != "currency_change" {
					t.Errorf("got %v", out)
				}
			}
			tenth := first.AddDate(0, 0, 9)
			assign(409, "eur", tenth)
			assign(200, "usd", tenth)
			assign(409, "eur", tenth)
			assign(200, "usd", tenth)
			assign(200, "eur", first.AddDate(0, 1, 0))
		})
	}
}

// TestPlanShownIsTheOneInForce: the config file may name a currency that waits
// for the next month.
func TestPlanShownIsTheOneInForce(t *testing.T) {
	e, _ := adminEnv(t)
	now := time.Now().UTC()
	for _, d := range []struct {
		currency string
		at       time.Time
	}{{"usd", now.AddDate(0, -2, 0)}, {"eur", monthStart(now).AddDate(0, 1, 5)}} {
		e.cfg.Billing.Currency = d.currency
		if _, err := billing.RecordDefaultPlan(t.Context(), e.st, billing.PlanFromConfig(e.cfg.Billing), d.at); err != nil {
			t.Fatal(err)
		}
	}
	if out := e.must(200, "GET", "/v1/plan", "", e.apiKey, ""); out["currency"] != "USD" {
		t.Errorf("shows %v", out)
	}
}
