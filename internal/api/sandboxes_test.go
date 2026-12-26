package api

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

type page struct {
	Sandboxes, Events, Templates []struct{ ID string }
	NextCursor                   string `json:"next_cursor"`
}

// walk collects the ids of every page.
func (e *attackEnv) walk(path string, between func()) []string {
	e.t.Helper()
	var ids []string
	cursor := ""
	for range 1000 {
		rec := e.call("GET", path+"&cursor="+url.QueryEscape(cursor), "", e.apiKey, nil)
		wantStatus(e.t, rec, 200, "")
		p := decode[page](e.t, rec)
		for _, row := range append(append(p.Sandboxes, p.Events...), p.Templates...) {
			ids = append(ids, row.ID)
		}
		if p.NextCursor == "" {
			return ids
		}
		cursor = p.NextCursor
		if between != nil {
			between()
		}
	}
	e.t.Fatal("pages never end")
	return nil
}

func wantEachOnce(t *testing.T, got []string, prefix string, n int) {
	t.Helper()
	seen := map[string]int{}
	for _, id := range got {
		if strings.HasPrefix(id, prefix) {
			seen[id]++
		}
	}
	for i := range n {
		if id := fmt.Sprintf("%s%04d", prefix, i); seen[id] != 1 {
			t.Fatalf("%s returned %d times", id, seen[id])
		}
	}
	if len(seen) != n {
		t.Fatalf("%d distinct rows, want %d", len(seen), n)
	}
}

func TestListsPageThroughEverything(t *testing.T) {
	e := newAttackEnv(t)
	const n = 253
	base := time.Now().Add(-time.Hour).Truncate(time.Second)
	addSandbox := func(id string, at time.Time, state store.SandboxState) {
		err := e.st.CreateSandbox(t.Context(), &store.Sandbox{ID: id, OrgID: "org_1", ProjectID: "prj_1",
			State: state, Desired: "running", CreatedAt: at, UpdatedAt: at})
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := range n {
		at := base.Add(time.Duration(i/20) * time.Second) // runs of equal timestamps
		addSandbox(fmt.Sprintf("sb_page%04d", i), at, store.StatePaused)
		if err := e.st.AppendEvent(t.Context(), &store.Event{ID: fmt.Sprintf("ev_page%04d", i), TS: at, OrgID: "org_1", ProjectID: "prj_1", Type: "created"}); err != nil {
			t.Fatal(err)
		}
		if err := e.st.PutTemplate(t.Context(), &store.Template{ID: fmt.Sprintf("tpl_page%04d", i), ProjectID: "prj_1", Name: fmt.Sprint("n", i), CreatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	addSandbox("sb_gone", base, store.StateDestroyed)

	added := 0
	wantEachOnce(t, e.walk("/v1/sandboxes?limit=20", func() {
		added++
		addSandbox(fmt.Sprintf("sb_new%d", added), time.Now(), store.StatePaused)
	}), "sb_page", n)
	wantEachOnce(t, e.walk("/v1/events?limit=20", nil), "ev_page", n)
	wantEachOnce(t, e.walk("/v1/templates?limit=20", nil), "tpl_page", n)

	list := func(q string) string { return strings.Join(e.walk("/v1/sandboxes?limit=9999"+q, nil), " ") }
	if strings.Contains(list(""), "sb_gone") {
		t.Error("destroyed sandboxes are listed by default")
	}
	if !strings.Contains(list("&include_destroyed=true"), "sb_gone") || list("&state=destroyed") != "sb_gone" {
		t.Error("destroyed sandboxes cannot be listed")
	}
	for _, q := range []string{"limit=x", "limit=-1", "cursor=!!", "cursor=bm9wZQ"} {
		wantStatus(t, e.call("GET", "/v1/sandboxes?"+q, "", e.apiKey, nil), 400, "bad_request")
	}
}

func TestUsagePaging(t *testing.T) {
	e := newAttackEnv(t)
	const n = 7 // one of them without an end user
	for i := range n {
		user := fmt.Sprintf("u%04d", i)
		if i == 0 {
			user = ""
		}
		if err := e.st.InsertUsageSample(t.Context(), store.UsageSample{SandboxID: fmt.Sprint("sb_", i), TS: timeNow(),
			ProjectID: "prj_1", ExternalUserID: user, Running: true, CPUUS: 1}); err != nil {
			t.Fatal(err)
		}
	}
	for _, param := range []string{"cursor", "after"} {
		for _, limit := range []int{1, 3, 7} {
			var got []string
			cursor := ""
			for range 20 {
				rec := e.call("GET", fmt.Sprintf("/v1/usage?limit=%d&%s=%s", limit, param, cursor), "", e.apiKey, nil)
				wantStatus(t, rec, 200, "")
				p := decode[struct {
					Rows []struct{ Group string }
					Next string `json:"next_cursor"`
				}](t, rec)
				for _, row := range p.Rows {
					got = append(got, row.Group)
				}
				if cursor = p.Next; cursor == "" {
					break
				}
			}
			if strings.Join(got, ",") != ",u0001,u0002,u0003,u0004,u0005,u0006" {
				t.Errorf("%s, limit %d: %q", param, limit, got)
			}
		}
	}
	wantStatus(t, e.call("GET", "/v1/usage?from=yesterday", "", e.apiKey, nil), 400, "bad_request")
}

// ---- admission ----

func TestConcurrentCreatesRespectTheQuota(t *testing.T) {
	e := newAttackEnv(t)
	tpl := e.template("t")
	e.cfg.Limits.MaxSandboxesPerUser = 2
	var wg sync.WaitGroup
	codes := make(chan int, 10)
	for range cap(codes) {
		wg.Go(func() {
			codes <- e.call("POST", "/v1/sandboxes", `{"template_id":"`+tpl+`","external_user_id":"u"}`, e.apiKey, nil).Code
		})
	}
	wg.Wait()
	close(codes)
	count := map[int]int{}
	for c := range codes {
		count[c]++
	}
	if count[201]+count[202] != 2 || count[402] != 8 {
		t.Fatalf("statuses %v; want 2 created and 8 over quota", count)
	}
}

func TestCreateRefusals(t *testing.T) {
	e := newAttackEnv(t)
	tpl := e.template("t")
	body := `{"template_id":"` + tpl + `"}`

	e.srv.nodeMemMiB = 100
	wantStatus(t, e.call("POST", "/v1/sandboxes", body, e.apiKey, nil), 503, "node_full")
	e.srv.nodeMemMiB = 0

	if err := e.st.SetOrgEgressQuota(t.Context(), "org_1", 1000); err != nil {
		t.Fatal(err)
	}
	if err := e.st.InsertUsageSample(t.Context(), store.UsageSample{SandboxID: "sb_x", TS: timeNow(), ProjectID: "prj_1", OrgID: "org_1", TxBytes: 1001, Running: true}); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, e.call("POST", "/v1/sandboxes", body, e.apiKey, nil), 402, "egress_quota_exceeded")
	if err := e.st.SetOrgEgressQuota(t.Context(), "org_1", store.UnlimitedEgress); err != nil {
		t.Fatal(err)
	}

	// A template from before limits were checked must not get past them.
	if err := e.st.PutTemplate(t.Context(), &store.Template{ID: "tpl_big", ProjectID: "prj_1", Name: "big", MemMiB: 1 << 30, VCPUs: 1, CreatedAt: timeNow()}); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, e.call("POST", "/v1/sandboxes", `{"template_id":"tpl_big"}`, e.apiKey, nil), 400, "bad_request")
	wantStatus(t, e.call("POST", "/v1/sandboxes", `{"template_id":"`+tpl+`","env":{"A=B":"x"}}`, e.apiKey, nil), 400, "bad_request")
	wantStatus(t, e.call("POST", "/v1/sandboxes", `{"template_id":"`+tpl+`","external_user_id":"a\u0000"}`, e.apiKey, nil), 400, "bad_request")
	if rows, _ := e.st.ListSandboxes(t.Context(), store.SandboxFilter{}); len(rows) != 0 {
		t.Fatalf("%d sandboxes exist after refusals", len(rows))
	}
}

func TestFailedStartIsReported(t *testing.T) {
	e := newAttackEnv(t)
	body := `{"template_id":"` + e.template("t") + `"}`
	e.sup.Shutdown(t.Context()) // a draining node starts nothing
	rec := e.call("POST", "/v1/sandboxes", body, e.apiKey, nil)
	wantStatus(t, rec, 201, "")
	if s := extractJSON(rec.Body.String(), "state"); s != "error" {
		t.Fatalf("state %q", s)
	}
	if msg := extractJSON(rec.Body.String(), "error"); msg != "this node is shutting down" {
		t.Errorf("the tenant is told %q", msg)
	}
}

// ---- lifecycle ----

func TestDestroyedSandboxRefusesEverythingButDelete(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	del := func() { wantStatus(t, e.call("DELETE", "/v1/sandboxes/"+sb, "", e.apiKey, nil), 202, "") }
	del()
	check := func() {
		t.Helper()
		for _, c := range [][3]string{
			{"POST", "/exec", execBody("true")}, {"POST", "/pause", ""}, {"POST", "/resume", ""}, {"POST", "/snapshots", ""},
			{"POST", "/tokens", "{}"}, {"POST", "/ports", `{"port":80}`}, {"PUT", "/fs/a", "x"}, {"GET", "/fs/a", ""},
		} {
			wantStatus(t, e.call(c[0], "/v1/sandboxes/"+sb+c[1], c[2], e.apiKey, nil), 409, "sandbox_destroyed")
		}
	}
	check() // while it is being destroyed, or after: the same answer
	if err := e.srv.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	check()
	del()
	rec := e.call("GET", "/v1/sandboxes/"+sb, "", e.apiKey, nil)
	if s := extractJSON(rec.Body.String(), "state"); s != "destroyed" {
		t.Fatalf("a second DELETE left it %q", s)
	}
	evs, _ := e.st.ListEvents(t.Context(), store.EventFilter{OrgID: "org_1", ProjectID: "prj_1", Type: "destroying"})
	if len(evs) != 1 {
		t.Fatalf("%d destroying events for the tenant, want 1", len(evs))
	}
}

type noSnapshots struct{ store.Store }

func (noSnapshots) CreateSnapshot(context.Context, *store.Snapshot) error { return errors.New("down") }

type fakeSnapshotter struct {
	ref string
	err error
}

func (f fakeSnapshotter) Snapshot(context.Context, string, string) (string, error) {
	return f.ref, f.err
}

func TestSnapshotNeverStopsTheMachine(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	path := "/v1/sandboxes/" + sb + "/snapshots"
	e.srv.snapshots = nil
	wantStatus(t, e.call("POST", path, "", e.apiKey, nil), 409, "snapshot_unsupported")
	e.srv.snapshots = fakeSnapshotter{err: fmt.Errorf("driver: %w", vmm.ErrUnsupported)}
	wantStatus(t, e.call("POST", path, "", e.apiKey, nil), 409, "snapshot_unsupported")
	e.srv.snapshots = fakeSnapshotter{err: fmt.Errorf("/var/lib/secret: no space")}
	rec := e.call("POST", path, "", e.apiKey, nil)
	wantStatus(t, rec, 409, "snapshot_failed")
	if strings.Contains(rec.Body.String(), "/var/lib") {
		t.Errorf("host path shown to the tenant: %s", rec.Body)
	}
	if _, live := e.sup.Get(sb); !live {
		t.Fatal("the machine is gone")
	}

	e.srv.snapshots = fakeSnapshotter{ref: "ref-1"}
	rec = e.call("POST", path, "", e.apiKey, nil)
	wantStatus(t, rec, 201, "")
	sn, err := e.st.GetSnapshot(t.Context(), extractJSON(rec.Body.String(), "id"))
	if err != nil || sn.Ref != "ref-1" || sn.SandboxID != sb {
		t.Fatalf("stored %+v, %v", sn, err)
	}

	// Nothing would ever delete a copy that no row refers to.
	dir := t.TempDir() + "/copy"
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	e.srv.snapshots = fakeSnapshotter{ref: dir}
	e.srv.store = noSnapshots{e.st}
	wantStatus(t, e.call("POST", path, "", e.apiKey, nil), 503, "unavailable")
	e.srv.store = e.st
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the copy was left behind: %v", err)
	}
}

func TestPauseUnsupportedIsNotCachedAsSuccess(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	wantStatus(t, e.call("POST", "/v1/sandboxes/"+sb+"/pause", "", e.apiKey, nil), 409, "pause_unsupported")
}

// A sandbox that the node's stop paused is woken by the next start. A tenant who
// pauses it before that must find it paused afterwards.
func TestPauseOfAPausedSandboxCancelsItsWakeUp(t *testing.T) {
	e := newAttackEnv(t)
	const sb = "sb_0123456789abc"
	now := timeNow()
	if err := e.st.CreateSandbox(t.Context(), &store.Sandbox{ID: sb, OrgID: "org_1", ProjectID: "prj_1", TemplateID: "tpl_1",
		State: store.StatePaused, PauseRef: "mem|snap", Desired: "running", MemMiB: 128, VCPUs: 1, CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(e.cfg.Node.DataDir, "wake-records", sb+".json")
	if err := errors.Join(os.MkdirAll(filepath.Dir(record), 0o700), os.WriteFile(record, []byte("{}"), 0o600)); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, e.call("POST", "/v1/sandboxes/"+sb+"/pause", "", e.apiKey, nil), 200, "")
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Errorf("it would still be woken: %v", err)
	}
}

// fullDisk can pause in principle and never has room to.
type fullDisk struct{ vmm.Driver }

type fullDiskMachine struct{ vmm.Machine }

func (fullDisk) Caps() vmm.Caps        { return vmm.Caps{Tier: "process", Pause: true} }
func (fullDiskMachine) Caps() vmm.Caps { return vmm.Caps{Tier: "process", Pause: true} }

func (d fullDisk) Create(ctx context.Context, spec vmm.Spec) (vmm.Machine, error) {
	m, err := d.Driver.Create(ctx, spec)
	return fullDiskMachine{m}, err
}

func (fullDiskMachine) Pause(context.Context, string) (string, error) {
	return "", fmt.Errorf("%w: /secret/host/path", vmm.ErrNoCapacity)
}

func TestPauseWithoutRoomLeavesTheSandboxRunning(t *testing.T) {
	e := newAttackEnvOn(t, func(d vmm.Driver) vmm.Driver { return fullDisk{d} })
	sb := e.sandbox("")
	rec := e.call("POST", "/v1/sandboxes/"+sb+"/pause", "", e.apiKey, nil)
	wantStatus(t, rec, 503, "node_full")
	if strings.Contains(rec.Body.String(), "/secret") {
		t.Errorf("the answer names a path of the host: %s", rec.Body)
	}
	if state, code := e.waitExec(e.exec(sb, "exit 7")); code != 7 {
		t.Errorf("afterwards an exec ends %s with %d", state, code)
	}
}

// The ceiling is read when a sandbox is created, so that lowering it holds back a
// tenant who is there already.
func TestLoweredProjectCeilingApplies(t *testing.T) {
	e := newAttackEnv(t)
	body := `{"template_id":"` + e.template("t") + `"}`
	e.cfg.Limits.MaxSandboxesPerProject = 1
	if code := e.call("POST", "/v1/sandboxes", body, e.apiKey, nil).Code; code != 201 && code != 202 {
		t.Fatalf("first sandbox: %d", code)
	}
	wantStatus(t, e.call("POST", "/v1/sandboxes", body, e.apiKey, nil), 402, "quota_exceeded")
}
