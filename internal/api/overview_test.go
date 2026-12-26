package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

func overviewEnv(t *testing.T) (e *attackEnv, admin, orgKey string) {
	e, admin = adminEnv(t)
	orgKey, _ = tenantKeys(t, e)
	at := time.Now().Add(-time.Hour)
	for i, sb := range []store.Sandbox{
		{OrgID: "org_1", ProjectID: "prj_1", State: store.StateRunning, MemMiB: 512},
		{OrgID: "org_2", ProjectID: "prj_2", State: store.StateRunning, MemMiB: 2048, NodeID: "nd_1"},
		{OrgID: "org_2", ProjectID: "prj_2", State: store.StatePaused, MemMiB: 4096, PausedAt: &at},
		{OrgID: "org_2", ProjectID: "prj_2", State: store.StateDestroyed, MemMiB: 128},
	} {
		sb.ID, sb.TemplateID, sb.Tier, sb.VCPUs = fmt.Sprintf("sb_ov%d", i), "tpl", "process", 1
		sb.CreatedAt, sb.Env = at, map[string]string{"TOKEN": "tenant-secret"}
		if err := e.st.CreateSandbox(t.Context(), &sb); err != nil {
			t.Fatal(err)
		}
	}
	return e, admin, orgKey
}

func TestAdminListsSandboxesOfAllOrgsWithoutTheirSecrets(t *testing.T) {
	e, admin, _ := overviewEnv(t)
	for query, want := range map[string]string{
		"":                       "sb_ov2 sb_ov1 sb_ov0",
		"include_destroyed=true": "sb_ov3 sb_ov2 sb_ov1 sb_ov0",
		"state=destroyed":        "sb_ov3",
		"state=paused":           "sb_ov2",
		"org_id=org_1":           "sb_ov0",
		"project_id=prj_2":       "sb_ov2 sb_ov1",
		"org_id=org_nobody":      "",
	} {
		// In pages of one, so that every filter is also carried across pages.
		var got []string
		for cursor := ""; ; {
			out := e.must(200, "GET", "/v1/admin/sandboxes?limit=1&"+query+"&cursor="+cursor, "", admin, "")
			for _, row := range out["sandboxes"].([]any) {
				got = append(got, row.(map[string]any)["id"].(string))
			}
			next, more := out["next_cursor"].(string)
			if !more {
				break
			}
			cursor = next
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%q: got %v, want %s", query, got, want)
		}
	}
	rec := e.callDoc("GET", "/v1/admin/sandboxes?include_destroyed=true", "", admin, "")
	if body := rec.Body.String(); strings.Contains(body, "tenant-secret") || strings.Contains(body, `"env"`) {
		t.Errorf("shows the environment: %s", body)
	}
	if !strings.Contains(rec.Body.String(), `"node_id":"nd_1"`) {
		t.Errorf("no machine: %s", rec.Body)
	}
	e.must(400, "GET", "/v1/admin/sandboxes?state=asleep", "", admin, "")
	e.must(400, "GET", "/v1/admin/sandboxes?limit=0", "", admin, "")
}

func TestAdminOverview(t *testing.T) {
	e, admin, _ := overviewEnv(t)
	out := e.must(200, "GET", "/v1/admin/overview", "", admin, "")
	if got := fmt.Sprint(out["sandboxes"]); got != "map[destroyed:1 paused:1 running:2]" {
		t.Errorf("counts %s", got)
	}
	// Largest first. Paused sandboxes have given their memory back.
	if got := fmt.Sprint(out["largest_orgs"]); got != "[map[mem_mib:2048 name:two org_id:org_2 sandboxes:1] map[mem_mib:512 name:"+
		fmt.Sprint(out["largest_orgs"].([]any)[1].(map[string]any)["name"])+" org_id:org_1 sandboxes:1]]" {
		t.Errorf("largest organisations %s", got)
	}
	if out["node"] == nil {
		t.Error("a node must describe itself")
	}
	cell := NewServer(e.cfg, e.srv.log, e.st, nil)
	e.srv = cell
	if out := e.must(200, "GET", "/v1/admin/overview", "", admin, ""); out["node"] != nil {
		t.Errorf("a cell is no node: %v", out["node"])
	}
}

func TestAdminReadsTheEgressQuota(t *testing.T) {
	e, admin := adminEnv(t)
	set := e.must(200, "PUT", "/v1/admin/orgs/org_1/quota", `{"egress_quota_bytes":5000}`, admin, "")
	if got := e.must(200, "GET", "/v1/admin/orgs/org_1/quota", "", admin, ""); fmt.Sprint(got) != fmt.Sprint(set) {
		t.Errorf("reads %v after setting %v", got, set)
	}
	e.must(404, "GET", "/v1/admin/orgs/org_nobody/quota", "", admin, "")
}

func TestConsoleRoutesAreHiddenFromTenants(t *testing.T) {
	e, _, orgKey := overviewEnv(t)
	for _, path := range []string{"/v1/admin/overview", "/v1/admin/sandboxes", "/v1/admin/orgs/org_1/quota"} {
		if rec := e.callDoc("GET", path, "", orgKey, ""); rec.Code != http.StatusNotFound {
			t.Errorf("%s with a tenant's key: %d", path, rec.Code)
		}
	}
}
