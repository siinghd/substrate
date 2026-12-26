package api

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/reconcile"
	"github.com/substrate-sh/substrate/internal/store"
)

func (e *attackEnv) mint(sandboxID, with string) string {
	e.t.Helper()
	rec := e.call("POST", "/v1/sandboxes/"+sandboxID+"/tokens", `{"scopes":["exec"]}`, with, nil)
	wantStatus(e.t, rec, 201, "")
	return extractJSON(rec.Body.String(), "token")
}

// F6: a leaked token used to stay valid until it expired.
func TestRevokedTokensStopWorking(t *testing.T) {
	e := newAttackEnv(t)
	sb, other := e.sandbox(""), e.sandbox("")
	path, tokens := "/v1/sandboxes/"+sb, "/v1/sandboxes/"+sb+"/tokens"
	parent := e.mint(sb, e.apiKey)
	child := e.mint(sb, parent)
	neighbour := e.mint(other, e.apiKey)

	wantStatus(t, e.call("DELETE", tokens, "", parent, nil), 403, "forbidden")
	wantStatus(t, e.call("GET", path, "", child, nil), 200, "")
	wantStatus(t, e.callDoc("DELETE", tokens, "", e.apiKey, "revoke-1"), 204, "")

	for name, tok := range map[string]string{"parent": parent, "child": child, "token without an epoch": mintTokenForTest(e.cfg.API.JWTSecret, sb)} {
		wantStatus(t, e.call("GET", path, "", tok, nil), 401, "unauthorized")
		if rec := e.call("POST", path+"/exec", execBody("true"), tok, nil); rec.Code != 401 {
			t.Errorf("%s still runs commands: %d", name, rec.Code)
		}
	}
	wantStatus(t, e.call("GET", "/v1/sandboxes/"+other, "", neighbour, nil), 200, "")
	fresh := e.mint(sb, e.apiKey)
	wantStatus(t, e.call("GET", path, "", fresh, nil), 200, "")
	wantStatus(t, e.call("GET", path, "", e.mint(sb, fresh), nil), 200, "")

	evs, err := e.st.ListEvents(t.Context(), store.EventFilter{OrgID: "org_1", ProjectID: "prj_1", Type: "tokens_revoked"})
	if err != nil || len(evs) != 1 {
		t.Errorf("events %+v, %v", evs, err)
	}
}

// A request that was authenticated just before the revocation must not turn its
// old token into one that survives it.
func TestRevocationIsNotOutrunByMinting(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	old := e.mint(sb, e.apiKey)
	e.srv.store = &revokeAfterRead{Store: e.st, id: sb, reads: 1}
	rec := e.call("POST", "/v1/sandboxes/"+sb+"/tokens", `{"scopes":["exec"]}`, old, nil)
	e.srv.store = e.st
	wantStatus(t, rec, 201, "")
	wantStatus(t, e.call("GET", "/v1/sandboxes/"+sb, "", extractJSON(rec.Body.String(), "token"), nil), 401, "unauthorized")
}

// The cell checks the signature, but only the node knows the epoch.
func TestRevocationReachesTokensThroughACell(t *testing.T) {
	e := newAttackEnv(t)
	e.srv.SetCellAssertionSecret(cellSecret)
	sb := e.sandbox("")
	claims := auth.CellClaims{OrgID: "org_1", ProjectID: "prj_1", SandboxID: sb, Scopes: []string{"exec"}}
	get := func() (int, string) {
		rec := e.cellCall("GET", "/v1/sandboxes/"+sb, "", claims)
		return rec.Code, rec.Body.String()
	}
	if code, body := get(); code != 200 {
		t.Fatalf("before: %d %s", code, body)
	}
	if err := e.st.RevokeSandboxTokens(t.Context(), sb); err != nil {
		t.Fatal(err)
	}
	if code, body := get(); code != 401 {
		t.Fatalf("after the revocation: %d %s", code, body)
	}
	claims.TokenEpoch = 1
	if code, body := get(); code != 200 {
		t.Fatalf("a new token: %d %s", code, body)
	}
}

func TestRevocationEndsOpenStreams(t *testing.T) {
	old := streamPingEvery
	streamPingEvery = 30 * time.Millisecond
	t.Cleanup(func() { streamPingEvery = old }) // registered first, so it runs after the server stopped
	e := newAttackEnv(t)
	sb := e.sandbox("")
	tok := e.mint(sb, e.apiKey)
	id := e.exec(sb, "sleep 60")
	var once sync.Once
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		e.stream(e.serve()+"/v1/execs/"+id+"/stream", hdr{"Authorization": "Bearer " + tok}, func(sseEvent) bool {
			once.Do(func() {
				if err := e.st.RevokeSandboxTokens(t.Context(), sb); err != nil {
					t.Error(err)
				}
			})
			return false
		})
	}()
	select {
	case <-ended:
	case <-time.After(20 * time.Second):
		t.Fatal("the stream outlived its token")
	}
}

// ---- route changes and suspension ----

type routeCalls struct {
	mu   sync.Mutex
	seen []string
}

func (c *routeCalls) add(id string, port int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = append(c.seen, fmt.Sprintf("%s:%d", id, port))
}

func (c *routeCalls) take() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	got := c.seen
	c.seen = nil
	slices.Sort(got)
	return got
}

func TestRouteChangeHook(t *testing.T) {
	e, admin := adminEnv(t)
	var calls routeCalls
	e.srv.SetRouteChangeHook(calls.add)
	a, b := e.sandbox(""), e.sandbox("")
	want := func(what string, ids ...string) {
		t.Helper()
		slices.Sort(ids)
		if got := calls.take(); !slices.Equal(got, ids) {
			t.Errorf("%s: %v, want %v", what, got, ids)
		}
	}
	want("create")
	ports := "/v1/sandboxes/" + a + "/ports"
	wantStatus(t, e.call("POST", ports, `{"port":8080}`, e.apiKey, nil), 201, "")
	want("expose", a+":8080")
	wantStatus(t, e.call("DELETE", ports+"/8080", "", e.apiKey, nil), 200, "")
	want("close", a+":8080")

	suspend := "/v1/admin/orgs/org_1/suspend"
	wantStatus(t, e.call("POST", suspend, `{"suspended":true,"reason":"x"}`, admin, nil), 200, "")
	want("suspend", a+":0", b+":0")
	wantStatus(t, e.call("POST", suspend, `{"suspended":false}`, admin, nil), 200, "")
	want("lift")
	wantStatus(t, e.call("DELETE", "/v1/sandboxes/"+a, "", e.apiKey, nil), 202, "")
	want("destroy", a+":0")
}

// A suspension made by mistake must not cost the tenant its data.
func TestSuspensionKeepsFiles(t *testing.T) {
	e, admin := adminEnv(t)
	sb := e.sandbox("")
	file := "/v1/sandboxes/" + sb + "/fs/kept.txt"
	if rec := e.call("PUT", file, "precious", e.apiKey, nil); rec.Code >= 300 {
		t.Fatalf("write: %d %s", rec.Code, rec.Body)
	}
	state := func() string {
		return extractJSON(e.call("GET", "/v1/sandboxes/"+sb, "", e.apiKey, nil).Body.String(), "state")
	}
	suspend := "/v1/admin/orgs/org_1/suspend"
	wantStatus(t, e.call("POST", suspend, `{"suspended":true,"reason":"x"}`, admin, nil), 200, "")
	e.sup.Tick(t.Context())
	if _, live := e.sup.Get(sb); live || state() != "archived" {
		t.Fatalf("live %v, state %s", live, state())
	}
	wantStatus(t, e.call("GET", file, "", e.apiKey, nil), 403, "org_suspended")

	wantStatus(t, e.call("POST", suspend, `{"suspended":false}`, admin, nil), 200, "")
	e.sup.Tick(t.Context())
	rec := e.call("GET", file, "", e.apiKey, nil)
	wantStatus(t, rec, 200, "")
	if rec.Body.String() != "precious" {
		t.Errorf("file holds %q", rec.Body)
	}
}

// ---- lifetime, activity, refusals ----

// F71: this tier cannot pause, so the idle TTL does nothing here.
func TestDefaultLifetimeWithoutPause(t *testing.T) {
	e := newAttackEnv(t)
	e.cfg.Limits.MaxTTLAbsoluteSecs = 7200
	ttl := func(extra string) int {
		return decode[struct {
			TTL int `json:"ttl_absolute_secs"`
		}](t, e.call("GET", "/v1/sandboxes/"+e.sandbox(extra), "", e.apiKey, nil)).TTL
	}
	if got := ttl(""); got != 7200 {
		t.Errorf("default %d, want 7200", got)
	}
	if got := ttl(`,"ttl_absolute_secs":60`); got != 60 {
		t.Errorf("chosen %d, want 60", got)
	}
}

type recordedActivity struct {
	mu  sync.Mutex
	ids []string
}

func (a *recordedActivity) Touch(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ids = append(a.ids, id)
}

func TestLookingIsNotUsing(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	var act recordedActivity
	e.srv.activity = &act
	wantStatus(t, e.call("GET", "/v1/sandboxes/"+sb, "", e.apiKey, nil), 200, "")
	if len(act.ids) != 0 {
		t.Error("a dashboard that polls would keep every sandbox awake")
	}
	e.waitExec(e.exec(sb, "true"))
	if len(act.ids) == 0 {
		t.Error("running a command does not count as use")
	}
}

// F26: a build that prints nothing for an hour is not idle.
func TestRunningCommandKeepsItsSandbox(t *testing.T) {
	e := newAttackEnv(t)
	e.sup.SetIdleDestroy(true) // what a pause would be on the hv tier
	sb := e.sandbox(`,"ttl_idle_secs":1`)
	id := e.exec(sb, "sleep 60")
	time.Sleep(1500 * time.Millisecond)
	e.sup.Tick(t.Context())
	if _, live := e.sup.Get(sb); !live {
		t.Fatal("the sandbox went away under a running command")
	}
	e.call("DELETE", "/v1/execs/"+id, "", e.apiKey, nil)
	e.waitExec(id)
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		e.sup.Tick(t.Context())
		if _, live := e.sup.Get(sb); !live {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the sandbox is still held after its command ended")
		}
	}
}

func TestMachineErrors(t *testing.T) {
	e := newAttackEnv(t)
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{reconcile.ErrEgressQuota, 402, "egress_quota_exceeded"},
		{reconcile.ErrNoCapacity, 503, "node_full"},
		{reconcile.ErrDraining, 503, "draining"},
		{reconcile.ErrSuspended, 403, "org_suspended"},
		{reconcile.ErrDestroyed, 409, "sandbox_destroyed"},
		{fmt.Errorf("open /var/lib/secret: denied"), 409, "resume_failed"},
	} {
		got := e.srv.machineErr("sb_1", "resume_failed", "the sandbox could not be resumed", fmt.Errorf("at /var/lib/x: %w", c.err))
		if got.Status != c.status || got.Code != c.code || strings.Contains(got.Message+got.Fix, "/var/lib") {
			t.Errorf("%v: %+v", c.err, got)
		}
	}
}

// G2: a paused sandbox is the other way to add traffic.
func TestResumeOverEgressQuota(t *testing.T) {
	e := newAttackEnv(t)
	now := timeNow()
	for _, err := range []error{
		e.st.CreateSandbox(t.Context(), &store.Sandbox{ID: "sb_paused", OrgID: "org_1", ProjectID: "prj_1", TemplateID: e.template("t"),
			State: store.StatePaused, Desired: "running", MemMiB: 64, VCPUs: 1, CreatedAt: now, UpdatedAt: now}),
		e.st.SetOrgEgressQuota(t.Context(), "org_1", 1000),
		e.st.InsertUsageSample(t.Context(), store.UsageSample{SandboxID: "sb_x", TS: now, ProjectID: "prj_1", OrgID: "org_1", TxBytes: 1001, Running: true}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	wantStatus(t, e.callDoc("POST", "/v1/sandboxes/sb_paused/resume", "", e.apiKey, "resume-1"), 402, "egress_quota_exceeded")
	wantStatus(t, e.callDoc("POST", "/v1/sandboxes/sb_paused/exec", execBody("true"), e.apiKey, "exec-1"), 402, "egress_quota_exceeded")
}

// The last minute of key use would be lost at every restart.
func TestKeyUseIsWrittenAtShutdown(t *testing.T) {
	e := newAttackEnv(t)
	wantStatus(t, e.call("GET", "/v1/sandboxes", "", e.apiKey, nil), 200, "")
	if err := e.srv.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	before, err := e.st.GetAPIKeyByHash(t.Context(), authHashKey(e.apiKey))
	if err != nil || before.LastUsedAt == nil {
		t.Fatalf("%+v, %v", before, err)
	}
	time.Sleep(5 * time.Millisecond)
	wantStatus(t, e.call("GET", "/v1/sandboxes", "", e.apiKey, nil), 200, "")
	if err := e.srv.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	after, err := e.st.GetAPIKeyByHash(t.Context(), authHashKey(e.apiKey))
	if err != nil || !after.LastUsedAt.After(*before.LastUsedAt) {
		t.Fatalf("still %v after another use (%v)", after.LastUsedAt, err)
	}
}
