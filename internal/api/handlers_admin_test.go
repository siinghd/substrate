package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/store"
)

// callDoc sends one request. idem "" sends no Idempotency-Key.
func (e *attackEnv) callDoc(method, path, body, token, idem string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	if idem != "" {
		req.Header.Set("Idempotency-Key", idem)
	}
	rec := httptest.NewRecorder()
	e.srv.Routes().ServeHTTP(rec, req)
	checkDocumented(e.t, method, path, rec)
	return rec
}

// must is callDoc for a request that has to give this status; it decodes the body.
func (e *attackEnv) must(status int, method, path, body, token, idem string) map[string]any {
	e.t.Helper()
	rec := e.callDoc(method, path, body, token, idem)
	if rec.Code != status {
		e.t.Fatalf("%s %s: got %d, want %d: %s", method, path, rec.Code, status, rec.Body)
	}
	var out map[string]any
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			e.t.Fatalf("%s %s: %v: %s", method, path, err, rec.Body)
		}
	}
	return out
}

// tenantKeys gives org_1 an organisation key, and a second org with its own.
func tenantKeys(t *testing.T, e *attackEnv) (orgKey, otherOrgKey string) {
	t.Helper()
	orgKey, otherOrgKey = "sk_"+strings.Repeat("1", 40), "sk_"+strings.Repeat("2", 40)
	now := timeNow()
	for _, err := range []error{
		e.st.CreateOrg(t.Context(), &store.Org{ID: "org_2", Name: "two", CreatedAt: now}),
		e.st.CreateProject(t.Context(), &store.Project{ID: "prj_2", OrgID: "org_2", Name: "p2", MaxSandboxes: 5, CreatedAt: now}),
		e.st.CreateAPIKey(t.Context(), &store.APIKey{ID: "key_org1", OrgID: "org_1", Kind: "org", KeyHash: auth.HashKey(orgKey), CreatedAt: now}),
		e.st.CreateAPIKey(t.Context(), &store.APIKey{ID: "key_org2", OrgID: "org_2", Kind: "org", KeyHash: auth.HashKey(otherOrgKey), CreatedAt: now}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return orgKey, otherOrgKey
}

func auditRows(t *testing.T, st store.Store) []*store.AuditEntry {
	t.Helper()
	rows, err := st.ListAudit(t.Context(), store.AuditFilter{Page: store.Page{Limit: 1000}})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// TestEveryAdminChangeWritesOneAuditRow walks every mutating route.
func TestEveryAdminChangeWritesOneAuditRow(t *testing.T) {
	e, admin := adminEnv(t)
	orgKey, _ := tenantKeys(t, e)
	image := imageDir(t, e)
	actor := "admin:" + auth.HashKey(admin)[:8]

	var secrets []string
	steps := []struct {
		action, method, path, body, token string
		status                            int
	}{
		{"org.create", "POST", "/v1/admin/orgs", `{"name":"acme"}`, admin, 201},
		{"project.create", "POST", "/v1/admin/projects", `{"org_id":"org_1","name":"web"}`, admin, 201},
		{"key.create", "POST", "/v1/admin/keys", `{"org_id":"org_1","label":"ci"}`, admin, 201},
		{"key.revoke", "DELETE", "/v1/admin/keys/k1", "", admin, 204},
		{"org.suspend", "POST", "/v1/admin/orgs/org_2/suspend", `{"suspended":true,"reason":"mining"}`, admin, 200},
		{"org.unsuspend", "POST", "/v1/admin/orgs/org_2/suspend", `{"suspended":false}`, admin, 200},
		{"org.set_egress_quota", "PUT", "/v1/admin/orgs/org_1/quota", `{"egress_quota_bytes":5}`, admin, 200},
		{"plan.create_version", "POST", "/v1/admin/plans", `{"id":"pro","currency":"usd"}`, admin, 201},
		{"org.assign_plan", "PUT", "/v1/admin/orgs/org_1/plan", `{"plan_id":"pro"}`, admin, 200},
		{"image.create", "POST", "/v1/admin/images", `{"name":"base","rootfs_path":"` + image + `"}`, admin, 201},
		{"image.delete", "DELETE", "/v1/admin/images/{image}", "", admin, 204},
		{"key.create", "POST", "/v1/keys", `{"project_id":"prj_1"}`, orgKey, 201},
		{"key.revoke", "DELETE", "/v1/keys/{key}", "", orgKey, 204},
	}
	ids := map[string]string{}
	for i, st := range steps {
		path := st.path
		for name, id := range ids {
			path = strings.ReplaceAll(path, "{"+name+"}", id)
		}
		before := len(auditRows(t, e.st))
		out := e.must(st.status, st.method, path, st.body, st.token, fmt.Sprintf("audit-%d", i))
		if secret, ok := out["key"].(string); ok {
			secrets = append(secrets, secret)
			ids["key"] = out["id"].(string)
		}
		if st.action == "image.create" {
			ids["image"] = out["id"].(string)
		}

		rows := auditRows(t, e.st)
		if len(rows) != before+1 {
			t.Fatalf("%s: wrote %d audit rows, want 1", st.action, len(rows)-before)
		}
		seen := map[string]bool{}
		var row *store.AuditEntry
		for _, r := range rows {
			if r.Action == st.action && !seen[r.Action] {
				row, seen[r.Action] = r, true
			}
		}
		if row == nil {
			t.Fatalf("no %s row", st.action)
		}
		want := actor
		if st.token == orgKey {
			want = "key:key_org1"
		}
		if row.Actor != want || row.TargetType == "" || row.TargetID == "" || row.RequestID == "" || row.RemoteIP != "192.0.2.1" {
			t.Errorf("%s: incomplete row %+v", st.action, row)
		}
	}
	all, err := json.Marshal(auditRows(t, e.st))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range append(secrets, admin, orgKey) {
		if strings.Contains(string(all), secret) {
			t.Fatal("the audit log contains key material")
		}
	}
}

// failingAudit is a store whose audit table cannot be written.
type failingAudit struct{ store.Store }

func (f failingAudit) Tx(ctx context.Context, fn func(store.Store) error) error {
	return f.Store.Tx(ctx, func(tx store.Store) error { return fn(failingAudit{tx}) })
}
func (failingAudit) AppendAudit(context.Context, *store.AuditEntry) error {
	return errors.New("audit table is broken")
}

// TestNoChangeWithoutItsAuditRow: the two are one transaction.
func TestNoChangeWithoutItsAuditRow(t *testing.T) {
	e, admin := adminEnv(t)
	image := imageDir(t, e)
	real := e.st
	e.srv.store = failingAudit{real}
	for _, st := range []struct{ method, path, body string }{
		{"POST", "/v1/admin/orgs", `{"name":"ghost"}`},
		{"POST", "/v1/admin/projects", `{"org_id":"org_1","name":"ghost"}`},
		{"POST", "/v1/admin/keys", `{"org_id":"org_1"}`},
		{"DELETE", "/v1/admin/keys/k1", ""},
		{"POST", "/v1/admin/orgs/org_1/suspend", `{"suspended":true}`},
		{"PUT", "/v1/admin/orgs/org_1/quota", `{"egress_quota_bytes":5}`},
		{"POST", "/v1/admin/plans", `{"id":"ghost","currency":"usd"}`},
		{"POST", "/v1/admin/images", `{"name":"ghost","rootfs_path":"` + image + `"}`},
	} {
		if rec := e.callDoc(st.method, st.path, st.body, admin, "idem-"+st.path); rec.Code != 500 {
			t.Errorf("%s %s: got %d, want 500: %s", st.method, st.path, rec.Code, rec.Body)
		}
	}
	ctx := t.Context()
	orgs, _ := real.ListOrgs(ctx)
	projects, _ := real.ListProjects(ctx, "org_1")
	keys, _ := real.ListAPIKeys(ctx, "org_1")
	plans, _ := real.ListPlans(ctx)
	images, _ := real.ListImages(ctx)
	if len(orgs) != 1 || len(projects) != 1 || len(keys) != 1 || len(plans) != 0 || len(images) != 0 {
		t.Errorf("unaudited rows exist: %d orgs, %d projects, %d keys, %d plans, %d images",
			len(orgs), len(projects), len(keys), len(plans), len(images))
	}
	if keys[0].RevokedAt != nil || orgs[0].SuspendedAt != nil || orgs[0].EgressQuotaBytes != 0 {
		t.Error("an unaudited update was kept")
	}

	// The failed attempt must not hold the Idempotency-Key either.
	e.srv.store = real
	e.must(201, "POST", "/v1/admin/keys", `{"org_id":"org_1"}`, admin, "idem-/v1/admin/keys")
}

func TestRevokingAnUnknownKeyIs404(t *testing.T) {
	e, admin := adminEnv(t)
	e.must(404, "DELETE", "/v1/admin/keys/key_mistyped", "", admin, "r1")
	if n := len(auditRows(t, e.st)); n != 0 {
		t.Errorf("a refused revocation wrote %d audit rows", n)
	}
}

func TestRetriedAdminCreateReturnsTheSameOrg(t *testing.T) {
	e, admin := adminEnv(t)
	first := e.must(201, "POST", "/v1/admin/orgs", `{"name":"acme"}`, admin, "same")
	second := e.must(201, "POST", "/v1/admin/orgs", `{"name":"acme"}`, admin, "same")
	if first["id"] != second["id"] {
		t.Fatalf("a retry made a second org: %v and %v", first["id"], second["id"])
	}
}

// TestRetriedKeyCreation: a retry must not create a second key, and the secret
// must not be kept anywhere so that it could be replayed.
func TestRetriedKeyCreation(t *testing.T) {
	e, admin := adminEnv(t)
	const body = `{"org_id":"org_1","label":"ci"}`
	first := e.must(201, "POST", "/v1/admin/keys", body, admin, "mint")
	again := e.must(409, "POST", "/v1/admin/keys", body, admin, "mint")
	if again["code"] != "key_already_created" || !strings.Contains(again["message"].(string), first["id"].(string)) {
		t.Errorf("the retry does not name the key it already made: %v", again)
	}
	if keys, _ := e.st.ListAPIKeys(t.Context(), "org_1"); len(keys) != 2 { // k1 and the new one
		t.Errorf("org has %d keys, want 2", len(keys))
	}
	rec, err := e.st.GetIdempotency(t.Context(), "mint:admin::mint", "/v1/admin/keys")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rec.Body, first["key"].(string)) {
		t.Error("the plaintext key was stored for replay")
	}
	reused := e.must(422, "POST", "/v1/admin/keys", `{"org_id":"org_1","label":"other"}`, admin, "mint")
	if reused["code"] != "idempotency_key_reused" {
		t.Errorf("got %v", reused)
	}
}

type brokenIdempotency struct{ store.Store }

func (brokenIdempotency) BeginIdempotency(context.Context, string, string, string) (*store.IdempotencyClaim, error) {
	return nil, errors.New("down")
}

func TestKeyCreationFailsClosedWithoutIdempotency(t *testing.T) {
	e, admin := adminEnv(t)
	e.srv.store = brokenIdempotency{e.st}
	e.must(503, "POST", "/v1/admin/keys", `{"org_id":"org_1"}`, admin, "x")
	if keys, _ := e.st.ListAPIKeys(t.Context(), "org_1"); len(keys) != 1 {
		t.Errorf("a key was created without a claim")
	}
}

func TestKeyLabelAndExpiry(t *testing.T) {
	e, admin := adminEnv(t)
	later := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	out := e.must(201, "POST", "/v1/admin/keys", `{"org_id":"org_1","label":"ci","expires_at":"`+later.Format(time.RFC3339)+`"}`, admin, "")
	k, err := e.st.GetAPIKey(t.Context(), out["id"].(string))
	if err != nil {
		t.Fatal(err)
	}
	if k.Label != "ci" || k.ExpiresAt == nil || !k.ExpiresAt.Equal(later) {
		t.Errorf("stored %+v", k)
	}
	e.must(400, "POST", "/v1/admin/keys", `{"org_id":"org_1","expires_at":"2020-01-01T00:00:00Z"}`, admin, "")
	// Ignoring the misspelling would create a key that never expires.
	e.must(400, "POST", "/v1/admin/keys", `{"org_id":"org_1","expire_at":"2030-01-01T00:00:00Z"}`, admin, "")
	e.must(400, "POST", "/v1/admin/keys", `{"org_id":"org_1","label":"a\u0000b"}`, admin, "")
}

func TestTenantManagesItsOwnKeys(t *testing.T) {
	e, _ := adminEnv(t)
	orgKey, otherOrg := tenantKeys(t, e)

	minted := e.must(201, "POST", "/v1/keys", `{"project_id":"prj_1","label":"worker"}`, orgKey, "k-1")
	secret, id := minted["key"].(string), minted["id"].(string)
	if !strings.HasPrefix(secret, "pk_") || minted["org_id"] != "org_1" {
		t.Fatalf("got %v", minted)
	}
	e.must(200, "GET", "/v1/sandboxes", "", secret, "")

	list := e.callDoc("GET", "/v1/keys", "", orgKey, "")
	if !strings.Contains(list.Body.String(), id) || strings.Contains(list.Body.String(), secret) || strings.Contains(list.Body.String(), "key_org2") {
		t.Errorf("wrong listing: %s", list.Body)
	}

	// Another tenant can neither see nor revoke it, nor create one here.
	e.must(404, "DELETE", "/v1/keys/"+id, "", otherOrg, "x-1")
	e.must(400, "POST", "/v1/keys", `{"project_id":"prj_1"}`, otherOrg, "x-2")
	// An organisation key cannot reproduce or remove its own kind.
	e.must(400, "POST", "/v1/keys", `{}`, orgKey, "x-3")
	e.must(403, "DELETE", "/v1/keys/key_org1", "", orgKey, "x-4")
	// A project key manages nothing.
	e.must(403, "POST", "/v1/keys", `{"project_id":"prj_1"}`, secret, "x-5")
	e.must(403, "GET", "/v1/keys", "", secret, "")
	e.must(403, "DELETE", "/v1/keys/"+id, "", secret, "x-6")
	// Without a key a retry would create a second credential.
	e.must(400, "POST", "/v1/keys", `{"project_id":"prj_1"}`, orgKey, "")

	e.must(204, "DELETE", "/v1/keys/"+id, "", orgKey, "k-2")
	e.must(401, "GET", "/v1/sandboxes", "", secret, "")
	k, err := e.st.GetAPIKey(t.Context(), id)
	if err != nil || k.RevokedBy != "key:key_org1" {
		t.Errorf("revoked_by = %q, %v", k.RevokedBy, err)
	}
}

// TestTenantsCannotTellThatAdminRoutesExist also covers the order of checks: a
// missing Idempotency-Key must not give the route away.
func TestTenantsCannotTellThatAdminRoutesExist(t *testing.T) {
	e, _ := adminEnv(t)
	orgKey, _ := tenantKeys(t, e)
	n := 0
	for _, rt := range registeredRoutes(t, ".") {
		if !strings.HasPrefix(rt.path, "/v1/admin/") {
			continue
		}
		n++
		path := strings.ReplaceAll(rt.path, "{id}", "org_1")
		for _, key := range []string{orgKey, e.apiKey} {
			if rec := e.callDoc(rt.method, path, `{}`, key, ""); rec.Code != 404 {
				t.Errorf("%s %s: a tenant got %d", rt.method, path, rec.Code)
			}
		}
	}
	if n < 15 {
		t.Fatalf("checked only %d admin routes", n)
	}
}

// TestAdminListsPage walks lists whose rows share one timestamp while more rows
// are being added.
func TestAdminListsPage(t *testing.T) {
	e, admin := adminEnv(t)
	at := time.Now().Add(-time.Hour)
	want := map[string]map[string]bool{"orgs": {"org_1": true}, "projects": {"prj_1": true}, "keys": {"k1": true}, "entries": {}}
	for i := range 23 {
		id := fmt.Sprintf("x%02d", i)
		for _, err := range []error{
			e.st.CreateOrg(t.Context(), &store.Org{ID: id, Name: id, CreatedAt: at}),
			e.st.CreateProject(t.Context(), &store.Project{ID: id, OrgID: "org_1", Name: id, CreatedAt: at}),
			e.st.CreateAPIKey(t.Context(), &store.APIKey{ID: id, OrgID: "org_1", Kind: "org", KeyHash: id, CreatedAt: at}),
			e.st.AppendAudit(t.Context(), &store.AuditEntry{ID: id, TS: at, Actor: "a", Action: "b", OrgID: "org_1"}),
		} {
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, ids := range want {
			ids[id] = true
		}
	}
	for field, path := range map[string]string{
		"orgs": "/v1/admin/orgs?", "projects": "/v1/admin/projects?org_id=org_1&",
		"keys": "/v1/admin/keys?org_id=org_1&", "entries": "/v1/admin/audit?org_id=org_1&",
	} {
		seen := map[string]bool{}
		cursor := ""
		for page := 0; ; page++ {
			out := e.must(200, "GET", path+"limit=4&cursor="+cursor, "", admin, "")
			for _, row := range out[field].([]any) {
				id := row.(map[string]any)["id"].(string)
				if seen[id] {
					t.Errorf("%s: %s returned twice", field, id)
				}
				seen[id] = true
			}
			if err := e.st.CreateOrg(t.Context(), &store.Org{ID: fmt.Sprintf("new_%s_%d", field, page), Name: "n", CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
			next, more := out["next_cursor"].(string)
			if !more {
				break
			}
			cursor = next
		}
		for id := range want[field] {
			if !seen[id] {
				t.Errorf("%s: %s was never returned", field, id)
			}
		}
	}
	// 24 projects in pages of 24: the last page is full and still offers none.
	if out := e.must(200, "GET", "/v1/admin/projects?org_id=org_1&limit=24", "", admin, ""); out["next_cursor"] != nil {
		t.Error("the last page offers a cursor")
	}
	for _, q := range []string{"limit=501", "limit=0", "limit=-1", "limit=x", "cursor=x", "cursor=%25"} {
		e.must(400, "GET", "/v1/admin/orgs?"+q, "", admin, "")
	}
	if out := e.must(200, "GET", "/v1/admin/keys?org_id=org_none", "", admin, ""); out["keys"] == nil {
		t.Error("an empty list must be [], not null")
	}
}

func TestSuspendNeedsAnExplicitValue(t *testing.T) {
	e, admin := adminEnv(t)
	e.must(200, "POST", "/v1/admin/orgs/org_1/suspend", `{"suspended":true,"reason":"abuse"}`, admin, "")
	e.must(400, "POST", "/v1/admin/orgs/org_1/suspend", `{}`, admin, "")
	e.must(404, "POST", "/v1/admin/orgs/org_none/suspend", `{"suspended":true}`, admin, "")
	if org, _ := e.st.GetOrg(t.Context(), "org_1"); org.SuspendedAt == nil {
		t.Error("an empty body lifted the suspension")
	}
}

func TestCallerIP(t *testing.T) {
	e, _ := adminEnv(t)
	e.cfg.API.TrustedProxies = []string{"10.0.0.0/8"}
	for _, tc := range []struct{ peer, xff, want string }{
		{"203.0.113.9:1", "", "203.0.113.9"},
		{"203.0.113.9:1", "1.2.3.4", "203.0.113.9"}, // not our proxy: ignored
		{"10.0.0.1:1", "198.51.100.7", "198.51.100.7"},
		{"10.0.0.1:1", "6.6.6.6, 198.51.100.7, 10.0.0.2", "198.51.100.7"}, // the first hop is forged
		{"10.0.0.1:1", "garbage", "10.0.0.1"},
		{"10.0.0.1:1", "", "10.0.0.1"},
		{"[::ffff:10.0.0.1]:1", "198.51.100.7", "198.51.100.7"},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = tc.peer
		if tc.xff != "" {
			r.Header.Set("X-Forwarded-For", tc.xff)
		}
		if got := e.srv.callerIP(r); got != tc.want {
			t.Errorf("peer %s, header %q: got %s, want %s", tc.peer, tc.xff, got, tc.want)
		}
	}
}
