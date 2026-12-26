package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

// routeScopes is written out here, apart from the implementation, so that a new
// route or a changed scope has to be decided twice.
var routeScopes = map[string]string{
	"POST /v1/sandboxes":                     apiKeyOnly,
	"GET /v1/sandboxes":                      apiKeyOnly,
	"GET /v1/sandboxes/{id}":                 anyToken,
	"DELETE /v1/sandboxes/{id}":              "destroy",
	"POST /v1/sandboxes/{id}/exec":           "exec",
	"POST /v1/sandboxes/{id}/pause":          "lifecycle",
	"POST /v1/sandboxes/{id}/resume":         "lifecycle",
	"POST /v1/sandboxes/{id}/snapshots":      "lifecycle",
	"GET /v1/execs/{id}":                     "exec",
	"GET /v1/execs/{id}/stream":              "exec",
	"POST /v1/execs/{id}/stdin":              "exec",
	"DELETE /v1/execs/{id}":                  "exec",
	"GET /v1/sandboxes/{id}/fs/{path...}":    "fs",
	"PUT /v1/sandboxes/{id}/fs/{path...}":    "fs",
	"DELETE /v1/sandboxes/{id}/fs/{path...}": "fs",
	"POST /v1/sandboxes/{id}/ports":          "ports",
	"DELETE /v1/sandboxes/{id}/ports/{port}": "ports",
	"POST /v1/sandboxes/{id}/tokens":         anyToken,
	"DELETE /v1/sandboxes/{id}/tokens":       apiKeyOnly,
	"GET /v1/templates":                      apiKeyOnly,
	"POST /v1/templates":                     apiKeyOnly,
	"DELETE /v1/templates/{id}":              apiKeyOnly,
	"GET /v1/events":                         apiKeyOnly,
	"GET /v1/usage":                          apiKeyOnly,
	"GET /v1/usage/invoice":                  apiKeyOnly,
}

func TestEveryRouteRequiresItsScope(t *testing.T) {
	e := newAttackEnv(t)
	const admin = "ak_routes_admin_key"
	e.cfg.API.AdminKey = admin
	sb := e.sandbox("")
	if err := e.st.CreateExec(t.Context(), &store.Exec{ID: "ex_routes", SandboxID: sb, State: "exited", CreatedAt: timeNow()}); err != nil {
		t.Fatal(err)
	}
	mint := func(scopes ...string) string {
		tok, err := auth.MintSandboxToken(e.cfg.API.JWTSecret, "substrate", sb, scopes, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	all := []string{"exec", "fs", "ports", "destroy", "lifecycle"}

	seen := map[string]bool{}
	for _, rt := range e.srv.tenantRoutes() {
		seen[rt.pattern] = true
		want, listed := routeScopes[rt.pattern]
		if !listed || want != rt.scope {
			t.Errorf("%s has scope %q; this test lists %q", rt.pattern, rt.scope, want)
			continue
		}
		method, path, _ := strings.Cut(rt.pattern, " ")
		id := sb
		if strings.HasPrefix(path, "/v1/execs/") {
			id = "ex_routes"
		}
		path = strings.NewReplacer("{id}", id, "{path...}", "etc", "{port}", "80").Replace(path)

		if rec := e.call(method, path, "", "", nil); rec.Code != 401 {
			t.Errorf("%s without a credential: %d", rt.pattern, rec.Code)
		}
		if rec := e.call(method, path, "", admin, nil); rec.Code != 403 {
			t.Errorf("%s with the admin key: %d", rt.pattern, rec.Code)
		}
		if want == anyToken {
			continue
		}
		// Every scope but the one it needs.
		others := slices.DeleteFunc(slices.Clone(all), func(s string) bool { return s == want })
		if rec := e.call(method, path, "", mint(others...), nil); rec.Code != 403 {
			t.Errorf("%s with scopes %v: %d %s", rt.pattern, others, rec.Code, rec.Body)
		}
	}
	for pattern := range maps.Keys(routeScopes) {
		if !seen[pattern] {
			t.Errorf("%s is listed but not registered", pattern)
		}
	}
}

func TestMetricsAreNotPublic(t *testing.T) {
	e := newAttackEnv(t)
	if rec := e.call("GET", "/metrics", "", e.apiKey, nil); rec.Code != 404 {
		t.Fatalf("GET /metrics on the public mux: %d", rec.Code)
	}
	rec := httptest.NewRecorder()
	e.srv.MetricsHandler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "substrate_") {
		t.Fatalf("metrics handler: %d", rec.Code)
	}
}

func TestUnknownPrincipalKindHasNoAccess(t *testing.T) {
	sb := &store.Sandbox{ID: "sb_1", OrgID: "", ProjectID: ""}
	for _, p := range []*auth.Principal{
		{Kind: auth.KindAdmin}, {Kind: "future"}, {}, {Kind: auth.KindOrg}, {Kind: auth.KindProject}, {Kind: auth.KindSandbox},
	} {
		if authorizeSandboxRecord(p, sb) == nil {
			t.Errorf("%+v may access a sandbox", p)
		}
	}
}

// TestSandboxViewHidesEnvFromTokensWithoutExec: env usually holds secrets.
func TestSandboxViewHidesEnvFromTokensWithoutExec(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox(`,"env":{"SECRET":"hunter2"}`)
	for scope, visible := range map[string]bool{"fs": false, "exec": true} {
		tok, _ := auth.MintSandboxToken(e.cfg.API.JWTSecret, "substrate", sb, []string{scope}, time.Hour)
		rec := e.call("GET", "/v1/sandboxes/"+sb, "", tok, nil)
		if got := strings.Contains(rec.Body.String(), "hunter2"); rec.Code != 200 || got != visible {
			t.Errorf("scope %s: %d, env visible = %v", scope, rec.Code, got)
		}
	}
}

// ---- tokens ----

func TestTokenCannotOutliveItsParent(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	parentEnd := time.Now().Add(5 * time.Minute)
	tok, _ := auth.MintSandboxTokenUntil(e.cfg.API.JWTSecret, "substrate", sb, []string{"exec"}, parentEnd)
	path := "/v1/sandboxes/" + sb + "/tokens"
	rec := e.call("POST", path, `{"scopes":["exec"],"ttl_secs":604800}`, tok, nil)
	wantStatus(t, rec, 201, "")
	child, err := auth.ParseSandboxToken(e.cfg.API.JWTSecret, extractJSON(rec.Body.String(), "token"))
	if err != nil || child.ExpiresAt != parentEnd.Unix() {
		t.Fatalf("child expires at %d (%v), parent at %d", child.ExpiresAt, err, parentEnd.Unix())
	}

	wantStatus(t, e.call("POST", path, `{"scopes":["fs"]}`, tok, nil), 403, "forbidden")
	for _, body := range []string{`{"scopes":["destroy"]}`, `{"scopes":["*"]}`, `{"scopes":["EXEC"]}`, `{"scopes":["later"]}`, `{"ttl_secs":-1}`} {
		wantStatus(t, e.call("POST", path, body, e.apiKey, nil), 400, "bad_request")
	}
	// An absurd ttl is the maximum, not a wrapped duration.
	rec = e.call("POST", path, `{"ttl_secs":9223372036854775807}`, e.apiKey, nil)
	wantStatus(t, rec, 201, "")
	long, _ := auth.ParseSandboxToken(e.cfg.API.JWTSecret, extractJSON(rec.Body.String(), "token"))
	if d := time.Until(time.Unix(long.ExpiresAt, 0)); d < maxTokenTTL-time.Minute || d > maxTokenTTL {
		t.Fatalf("ttl %s", d)
	}
}

// ---- suspension ----

func TestSuspendedOrgCanOnlyRead(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	tok := mintTokenForTest(e.cfg.API.JWTSecret, sb)
	if err := e.st.SetOrgSuspended(t.Context(), "org_1", true, "mining"); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{
		{"POST", "/v1/sandboxes/" + sb + "/exec"}, {"POST", "/v1/sandboxes/" + sb + "/resume"},
		{"POST", "/v1/sandboxes/" + sb + "/tokens"}, {"POST", "/v1/templates"},
		{"PUT", "/v1/sandboxes/" + sb + "/fs/a"}, {"GET", "/v1/sandboxes/" + sb + "/fs/a"},
	} {
		rec := e.call(c[0], c[1], execBody("true"), e.apiKey, nil)
		wantStatus(t, rec, 403, "org_suspended")
		if !strings.Contains(rec.Body.String(), "mining") {
			t.Errorf("%s does not say why: %s", c[1], rec.Body)
		}
	}
	wantStatus(t, e.call("POST", "/v1/sandboxes/"+sb+"/exec", execBody("true"), tok, nil), 403, "org_suspended")
	for _, path := range []string{"/v1/sandboxes", "/v1/sandboxes/" + sb, "/v1/events", "/v1/usage", "/v1/usage/invoice"} {
		wantStatus(t, e.call("GET", path, "", e.apiKey, nil), 200, "")
	}
}

// ---- a failing store ----

// brokenStore fails chosen reads, as a full or locked database does.
type brokenStore struct {
	store.Store
	keys, orgs, claims bool
}

var errBroken = errors.New("database is locked")

func (b *brokenStore) GetAPIKeyByHash(ctx context.Context, h string) (*store.APIKey, error) {
	if b.keys {
		return nil, errBroken
	}
	return b.Store.GetAPIKeyByHash(ctx, h)
}

func (b *brokenStore) GetOrg(ctx context.Context, id string) (*store.Org, error) {
	if b.orgs {
		return nil, errBroken
	}
	return b.Store.GetOrg(ctx, id)
}

func (b *brokenStore) BeginIdempotency(ctx context.Context, key, path, hash string) (*store.IdempotencyClaim, error) {
	if b.claims {
		return nil, errBroken
	}
	return b.Store.BeginIdempotency(ctx, key, path, hash)
}

func TestStoreFailuresFailClosed(t *testing.T) {
	e := newAttackEnv(t)
	tpl := e.template("t")
	broken := &brokenStore{Store: e.st}
	e.srv.store = broken
	create := func() *httptest.ResponseRecorder {
		return e.call("POST", "/v1/sandboxes", `{"template_id":"`+tpl+`"}`, e.apiKey, nil)
	}
	for name, set := range map[string]*bool{"key": &broken.keys, "suspension": &broken.orgs, "idempotency": &broken.claims} {
		*set = true
		rec := create()
		*set = false
		// Not 401 either: a client would discard a good key.
		if rec.Code != 503 || rec.Header().Get("Retry-After") == "" {
			t.Errorf("%s lookup failing: %d %s", name, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), "locked") {
			t.Errorf("internal error shown to the tenant: %s", rec.Body)
		}
	}
	if rows, _ := e.st.ListSandboxes(t.Context(), store.SandboxFilter{}); len(rows) != 0 {
		t.Fatalf("%d sandboxes were created", len(rows))
	}
}

func TestExpiredKeyIsRefused(t *testing.T) {
	e := newAttackEnv(t)
	past := timeNow().Add(-time.Second)
	if err := e.st.CreateAPIKey(t.Context(), &store.APIKey{ID: "k_old", OrgID: "org_1", Kind: "org",
		KeyHash: authHashKey("sk_expired"), CreatedAt: timeNow(), ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, e.call("GET", "/v1/sandboxes", "", "sk_expired", nil), 401, "unauthorized")
}

func TestKeyUseIsRecorded(t *testing.T) {
	e := newAttackEnv(t)
	wantStatus(t, e.call("GET", "/v1/sandboxes", "", e.apiKey, nil), 200, "")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	if err := e.srv.Wait(ctx); err != nil {
		t.Fatal(err)
	}
	k, err := e.st.GetAPIKey(ctx, "k1")
	if err != nil || k.LastUsedAt == nil {
		t.Fatalf("last use not recorded: %+v %v", k, err)
	}
}

// ---- rate limits ----

// The limiters in these tests hardly refill, so the results do not depend on how
// fast the machine is.
const noRefill = 0.0001

func TestRateLimitIsPerPrincipal(t *testing.T) {
	e := newTwoOrgEnv(t)
	e.srv.addrLimit = metrics.NewRateLimiter(noRefill, 3)
	e.srv.keyLimit = metrics.NewRateLimiter(noRefill, 10)
	list := func(key string) int { return e.call("GET", "/v1/sandboxes", "", key, nil).Code }
	// More requests than the address may fail with: they succeed, so they do
	// not count against it.
	for i := range 10 {
		if code := list(e.apiKey); code != 200 {
			t.Fatalf("request %d: %d", i+1, code)
		}
	}
	if code := list(e.apiKey); code != 429 {
		t.Fatalf("over the limit: %d", code)
	}
	// Another tenant behind the same address is not affected.
	if code := list(e.org2Key); code != 200 {
		t.Fatalf("other tenant: %d", code)
	}
}

func TestFailedAuthenticationIsLimitedByAddress(t *testing.T) {
	e := newAttackEnv(t)
	e.srv.addrLimit = metrics.NewRateLimiter(noRefill, 5)
	// A new guess and a new forged address each time must not help.
	guess := func(i int) *httptest.ResponseRecorder {
		return e.call("GET", "/v1/sandboxes", "", fmt.Sprint("sk_guess_", i), hdr{"X-Forwarded-For": fmt.Sprint("10.0.0.", i)})
	}
	for i := range 5 {
		wantStatus(t, guess(i), 401, "unauthorized")
	}
	rec := guess(6)
	wantStatus(t, rec, 429, "rate_limited")
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("429 headers: %v", rec.Header())
	}
}

// ---- requests from the cell ----

const cellSecret = "0123456789abcdef0123456789abcdef"

func (e *attackEnv) cellCall(method, path, body string, c auth.CellClaims) *httptest.ResponseRecorder {
	e.t.Helper()
	a, err := auth.MintCellAssertion(cellSecret, "node_test", c, 30*time.Second)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.call(method, path, body, "", hdr{"Authorization": "", auth.CellAssertionHeader: a})
}

func TestCellAssertionCarriesTheTenant(t *testing.T) {
	e := newAttackEnv(t)
	tenant := auth.CellClaims{OrgID: "org_cell", ProjectID: "prj_cell", MaxSandboxes: 1, Scopes: []string{"*"}}

	// Not enrolled: nobody may assert anything.
	if rec := e.cellCall("GET", "/v1/sandboxes", "", tenant); rec.Code != 401 {
		t.Fatalf("assertion accepted before enrolment: %d", rec.Code)
	}
	e.srv.SetCellAssertionSecret(cellSecret)

	rec := e.cellCall("POST", "/v1/templates", `{"name":"t"}`, tenant)
	wantStatus(t, rec, 201, "")
	body := `{"template_id":"` + extractJSON(rec.Body.String(), "id") + `"}`
	rec = e.cellCall("POST", "/v1/sandboxes", body, tenant)
	if rec.Code != 201 && rec.Code != 202 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	id := extractJSON(rec.Body.String(), "id")
	sb, err := e.st.GetSandbox(t.Context(), id)
	if err != nil || sb.OrgID != "org_cell" || sb.ProjectID != "prj_cell" {
		t.Fatalf("sandbox belongs to %+v, %v", sb, err)
	}
	wantStatus(t, e.cellCall("POST", "/v1/sandboxes", body, tenant), 402, "quota_exceeded")
	// The quota travels with the request, so raising it needs nothing here.
	tenant.MaxSandboxes = 2
	if rec := e.cellCall("POST", "/v1/sandboxes", body, tenant); rec.Code != 201 && rec.Code != 202 {
		t.Fatalf("raised quota not honoured: %d %s", rec.Code, rec.Body)
	}

	// Tenants stay apart, in both directions.
	wantStatus(t, e.call("GET", "/v1/sandboxes/"+id, "", e.apiKey, nil), 404, "not_found")
	other := auth.CellClaims{OrgID: "org_other", ProjectID: "prj_other", Scopes: []string{"*"}}
	wantStatus(t, e.cellCall("GET", "/v1/sandboxes/"+id, "", other), 404, "not_found")
	stolen := auth.CellClaims{OrgID: "org_other", ProjectID: "prj_cell", Scopes: []string{"*"}}
	wantStatus(t, e.cellCall("GET", "/v1/sandboxes", "", stolen), 401, "unauthorized")

	// Pinned to one sandbox with one scope, as an end user's token is.
	pinned := auth.CellClaims{OrgID: "org_cell", ProjectID: "prj_cell", SandboxID: id, Scopes: []string{"fs"}}
	wantStatus(t, e.cellCall("GET", "/v1/sandboxes/"+id, "", pinned), 200, "")
	wantStatus(t, e.cellCall("POST", "/v1/sandboxes/"+id+"/exec", execBody("true"), pinned), 403, "forbidden")
	wantStatus(t, e.cellCall("GET", "/v1/sandboxes", "", pinned), 403, "forbidden")

	// Suspension applies to them like to anyone.
	if err := e.st.SetOrgSuspended(t.Context(), "org_cell", true, "unpaid"); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, e.cellCall("POST", "/v1/sandboxes", body, tenant), 403, "org_suspended")
}

func TestCellAssertionIsNotForgeable(t *testing.T) {
	e := newAttackEnv(t)
	e.srv.SetCellAssertionSecret(cellSecret)
	claims := auth.CellClaims{OrgID: "org_1", ProjectID: "prj_1", Scopes: []string{"*"}}
	mint := func(secret, node string) string {
		a, err := auth.MintCellAssertion(secret, node, claims, 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	send := func(assertions ...string) int {
		// A valid API key beside it must not rescue a bad assertion.
		req := httptest.NewRequest("GET", "/v1/sandboxes", nil)
		req.Header.Set("Authorization", "Bearer "+e.apiKey)
		req.Header[http.CanonicalHeaderKey(auth.CellAssertionHeader)] = assertions
		rec := httptest.NewRecorder()
		e.srv.Routes().ServeHTTP(rec, req)
		return rec.Code
	}
	good := mint(cellSecret, "node_test")
	for name, tc := range map[string]struct {
		want       int
		assertions []string
	}{
		"for another node": {401, []string{mint(cellSecret, "node_other")}},
		"wrong secret":     {401, []string{mint(strings.Repeat("z", 32), "node_test")}},
		"empty":            {401, []string{""}},
		"two at once":      {401, []string{mint(cellSecret, "node_test"), mint(cellSecret, "node_test")}},
	} {
		if got := send(tc.assertions...); got != tc.want {
			t.Errorf("%s: %d", name, got)
		}
	}
	if got := send(good); got != 200 {
		t.Fatalf("valid assertion: %d", got)
	}
	if got := send(good); got != 401 {
		t.Fatalf("replayed assertion: %d", got)
	}
}
