package api

import (
	"testing"

	"github.com/substrate-sh/substrate/internal/store"
)

func TestEgressQuotaRoutes(t *testing.T) {
	e, admin := adminEnv(t)
	orgKey, otherKey := tenantKeys(t, e)
	if err := e.st.InsertUsageSample(t.Context(), store.UsageSample{SandboxID: "sb_1", OrgID: "org_1", ProjectID: "prj_1",
		TS: timeNow(), Running: true, TxBytes: 85}); err != nil {
		t.Fatal(err)
	}
	if out := e.must(200, "GET", "/v1/usage/egress", "", orgKey, ""); out["quota_bytes"] != -1.0 || out["status"] != "ok" || out["tx_bytes"] != 85.0 {
		t.Errorf("without a quota: %v", out)
	}
	for _, tc := range [][2]string{{"100", "warning"}, {"80", "exceeded"}, {"1000", "ok"}, {"-1", "ok"}} {
		quota, want := tc[0], tc[1]
		body := `{"egress_quota_bytes":` + quota + `}`
		if out := e.must(200, "PUT", "/v1/admin/orgs/org_1/quota", body, admin, ""); out["status"] != want {
			t.Errorf("quota %s: %v", quota, out)
		}
		if out := e.must(200, "GET", "/v1/usage/egress", "", orgKey, ""); out["status"] != want {
			t.Errorf("quota %s, tenant view: %v", quota, out)
		}
	}
	if out := e.must(200, "GET", "/v1/usage/egress", "", otherKey, ""); out["tx_bytes"] != 0.0 {
		t.Errorf("another org's traffic: %v", out)
	}
	if out := e.must(200, "GET", "/v1/usage/egress", "", e.apiKey, ""); out["tx_bytes"] != nil || out["status"] != "ok" {
		t.Errorf("a project key sees the organisation's total: %v", out)
	}
	// 0 means "the plan's quota", so a missing or misspelled field is refused.
	for _, body := range []string{`{}`, `{"egress_quota_bytes":-2}`, `{"quota":5}`, `{"egress_quota_bytes":"5"}`} {
		e.must(400, "PUT", "/v1/admin/orgs/org_1/quota", body, admin, "")
	}
	e.must(404, "PUT", "/v1/admin/orgs/org_none/quota", `{"egress_quota_bytes":5}`, admin, "")
}
