package cell

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/cell/pgtest"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/store"
)

// fleet is a cell on a real Postgres, without TLS.
type fleet struct {
	t   *testing.T
	st  store.Store
	reg *Registry
	srv *Server
	// seen is what WatchNodes keeps between two sweeps.
	seen outages
}

func newFleet(t *testing.T) *fleet {
	t.Helper()
	st, err := store.OpenPostgres(pgtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	db, err := store.PostgresDB(st)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(16)
	f := &fleet{t: t, st: st, reg: NewRegistry(db), seen: outages{}}
	now := time.Now()
	for _, org := range []string{"own", "other"} {
		f.must(st.CreateOrg(t.Context(), &store.Org{ID: "org_" + org, Name: org, CreatedAt: now}))
		f.must(st.CreateProject(t.Context(), &store.Project{ID: "prj_" + org, OrgID: "org_" + org, Name: org, MaxSandboxes: 100, CreatedAt: now}))
		f.must(st.PutTemplate(t.Context(), &store.Template{ID: "tpl_" + org, ProjectID: "prj_" + org, Name: "t", MemMiB: 64, VCPUs: 1, CreatedAt: now}))
	}
	f.must(st.CreateAPIKey(t.Context(), &store.APIKey{ID: "k1", OrgID: "org_own", Kind: "org", KeyHash: auth.HashKey(ownKey), CreatedAt: now}))
	f.srv = f.newServer()
	return f
}

// newServer is a cell process: nothing in it survives a restart.
func (f *fleet) newServer() *Server {
	f.t.Helper()
	cfg := config.Defaults()
	cfg.Cell.NodeSecret, cfg.API.JWTSecret = strings.Repeat("n", 32), strings.Repeat("j", 32)
	cfg.Cell.AllowPlaintextDev, cfg.Cell.DefaultIsolation = true, "process"
	srv, err := NewServer(cfg, logging.New("error"), f.st, f.reg, nil, http.NotFoundHandler())
	f.must(err)
	return srv
}

func (f *fleet) must(err error) {
	f.t.Helper()
	if err != nil {
		f.t.Fatal(err)
	}
}

func (f *fleet) count(q string, args ...any) (n int) {
	f.t.Helper()
	f.must(f.reg.db.QueryRow(q, args...).Scan(&n))
	return n
}

func machine(id, addr string) Machine {
	return Machine{NodeID: id, Region: "eu", Tier: "process", APIAddr: addr, KeyHash: "key-" + id}
}

// join enrols a node and lets it send its first heartbeat.
func (f *fleet) join(orgID, addr string, memMiB int) *Node {
	f.t.Helper()
	id := ids.Node()
	_, secret, err := f.reg.CreateToken(f.t.Context(), orgID, "", time.Minute)
	f.must(err)
	n, err := f.reg.Enroll(f.t.Context(), secret, machine(id, addr))
	f.must(err)
	f.must(f.reg.heartbeat(f.t.Context(), n, link.Heartbeat{APIAddr: addr, Tier: "process", MemTotalMiB: memMiB, MemAvailableMiB: -1}, time.Now()))
	n, err = f.reg.Node(f.t.Context(), id)
	f.must(err)
	return n
}

func (f *fleet) want(key string) Request {
	return Request{OrgID: "org_own", ProjectID: "prj_own", Tier: "process", MemMiB: 64, IdemKey: key, ReqHash: "h", Spec: "spec"}
}

func (f *fleet) state(sandboxID string) (placement, mirror string) {
	f.t.Helper()
	p, err := f.reg.Placement(f.t.Context(), sandboxID)
	f.must(err)
	sb, err := f.st.GetSandbox(f.t.Context(), sandboxID)
	f.must(err)
	return p.State, string(sb.State)
}

func TestReplicasCanStartTogetherOnAnEmptyDatabase(t *testing.T) {
	dsn := pgtest.DSN(t)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			st, err := store.OpenPostgres(dsn)
			if err != nil {
				t.Error(err)
				return
			}
			defer st.Close()
			db, err := store.PostgresDB(st)
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := NewRegistry(db).Nodes(context.Background()); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
}

// ---- capacity and quota ----

func TestParallelCreatesNeverOvercommit(t *testing.T) {
	f := newFleet(t)
	for range 3 {
		f.join("", "127.0.0.1:1", 4096)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	perNode, full := map[string]int{}, 0
	for range 60 {
		wg.Go(func() {
			req := f.want(ids.New("key"))
			req.MemMiB = 1024
			_, n, err := f.reg.Reserve(context.Background(), req)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				perNode[n.ID]++
			case errors.Is(err, ErrNoCapacity):
				full++
			default:
				t.Error(err)
			}
		})
	}
	wg.Wait()
	for id, n := range perNode {
		if n != 4 {
			t.Errorf("%s got %d sandboxes, has room for 4", id, n)
		}
	}
	if len(perNode) != 3 || full != 48 {
		t.Errorf("placed on %d nodes, %d refused; want 3 and 48", len(perNode), full)
	}
}

func TestQuotaHoldsAcrossNodesAndParallelCreates(t *testing.T) {
	f := newFleet(t)
	f.join("", "127.0.0.1:1", 99999)
	f.join("", "127.0.0.1:1", 99999)
	_, err := f.reg.db.Exec(`UPDATE projects SET max_sandboxes = 5 WHERE id = 'prj_own'`)
	f.must(err)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			_, _, err := f.reg.Reserve(context.Background(), f.want(ids.New("key")))
			if quota := new(store.QuotaError); err != nil && !errors.As(err, &quota) {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := f.count(`SELECT COUNT(*) FROM placements`); n != 5 {
		t.Errorf("%d placed with a quota of 5", n)
	}

	_, err = f.reg.db.Exec(`UPDATE projects SET max_sandboxes = 0`)
	f.must(err)
	if _, _, err := f.reg.Reserve(t.Context(), f.want("no-limit")); err != nil {
		t.Errorf("a maximum of 0 means no limit: %v", err)
	}
	capped := f.want("ceiling")
	capped.PerProject = 6
	if _, _, err := f.reg.Reserve(t.Context(), capped); !errors.Is(err, store.ErrQuota) {
		t.Errorf("a seventh sandbox under a ceiling of 6: %v", err)
	}

	req := f.want("per-user")
	_, err = f.reg.db.Exec(`UPDATE projects SET max_sandboxes = 100`)
	f.must(err)
	req.ExternalUserID, req.PerUser = "u", 1
	_, _, err = f.reg.Reserve(t.Context(), req)
	f.must(err)
	req.IdemKey = "per-user-2"
	if _, _, err := f.reg.Reserve(t.Context(), req); err == nil {
		t.Error("the limit per user was ignored")
	}
	f.must(f.st.SetOrgSuspended(t.Context(), "org_own", true, "x"))
	if _, _, err := f.reg.Reserve(t.Context(), f.want("s")); !errors.Is(err, store.ErrOrgSuspended) {
		t.Errorf("suspended organisation: %v", err)
	}
}

func TestCustomerMachinesOnlyServeTheirOwner(t *testing.T) {
	f := newFleet(t)
	f.join("org_other", "127.0.0.1:1", 4096)
	if _, n, err := f.reg.Reserve(t.Context(), f.want("a")); !errors.Is(err, ErrNoCapacity) {
		t.Fatalf("placed on %v, %v", n, err)
	}
	own := f.join("org_own", "127.0.0.1:1", 4096)
	if _, n, err := f.reg.Reserve(t.Context(), f.want("b")); err != nil || n.ID != own.ID {
		t.Fatalf("owner: %v, %v", n, err)
	}
}

// ---- enrolment ----

func TestEnrolmentTokens(t *testing.T) {
	f := newFleet(t)
	ctx := t.Context()
	token := func(org, node string, ttl time.Duration) string {
		_, secret, err := f.reg.CreateToken(ctx, org, node, ttl)
		f.must(err)
		return secret
	}
	enroll := func(secret string, m Machine) (*Node, error) { return f.reg.Enroll(ctx, secret, m) }
	refused := func(what string, want error, secret string, m Machine) {
		t.Helper()
		if n, err := enroll(secret, m); !errors.Is(err, want) {
			t.Errorf("%s: %v, %v; want %v", what, n, err, want)
		}
	}

	a := machine(ids.Node(), "127.0.0.1:1")
	first := token("org_own", "", time.Minute)
	n, err := enroll(first, a)
	f.must(err)
	if n.OrgID != "org_own" || !n.BYO {
		t.Errorf("enrolled as %+v", n)
	}
	// The same machine did not get the answer. It must end up with the same credentials.
	if again, err := enroll(first, a); err != nil || again.Epoch != n.Epoch {
		t.Errorf("repeat: %+v, %v", again, err)
	}
	refused("second machine", ErrBadToken, first, machine(ids.Node(), "127.0.0.1:1"))
	stolen := a
	stolen.KeyHash = "another key"
	refused("same id, other key", ErrBadToken, first, stolen)
	refused("unknown", ErrBadToken, "et_nope", a)
	refused("expired", ErrBadToken, token("", "", -time.Second), machine(ids.Node(), "127.0.0.1:1"))
	refused("wrong node", ErrTokenNode, token("", ids.Node(), time.Minute), machine(ids.Node(), "127.0.0.1:1"))

	// A valid token alone must not let its holder become an existing node.
	refused("takeover", ErrNodeTaken, token("org_own", "", time.Minute), stolen)
	refused("takeover by another customer", ErrNodeTaken, token("org_other", "", time.Minute), stolen)
	refused("change of owner", ErrOwnerChange, token("org_other", a.NodeID, time.Minute), stolen)
	refused("into the shared fleet", ErrOwnerChange, token("", a.NodeID, time.Minute), stolen)

	replaced, err := enroll(token("org_own", a.NodeID, time.Minute), stolen)
	f.must(err)
	if replaced.Epoch == n.Epoch {
		t.Errorf("epoch %d after the machine was replaced; the old one keeps its access", replaced.Epoch)
	}
	if err := f.reg.heartbeat(ctx, n, link.Heartbeat{APIAddr: "127.0.0.1:1"}, time.Now()); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("heartbeat of the replaced machine: %v", err)
	}
}

func TestOneTokenOneMachineUnderConcurrency(t *testing.T) {
	f := newFleet(t)
	_, secret, err := f.reg.CreateToken(t.Context(), "", "", time.Minute)
	f.must(err)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { f.reg.Enroll(context.Background(), secret, machine(ids.Node(), "127.0.0.1:1")) })
	}
	wg.Wait()
	if n := f.count(`SELECT COUNT(*) FROM nodes`); n != 1 {
		t.Errorf("%d machines joined with one token", n)
	}
}

func TestEnrolmentChecksTheAddressAndKeepsTheToken(t *testing.T) {
	f := newFleet(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	f.must(err)
	addr := ln.Addr().String()
	ln.Close()
	key, err := link.NewKey()
	f.must(err)
	csr, err := link.NewCSR(key)
	f.must(err)
	_, secret, err := f.reg.CreateToken(t.Context(), "", "", time.Minute)
	f.must(err)
	req := link.EnrollRequest{Token: secret, NodeID: ids.Node(), CSR: csr, Region: "eu", Tier: "process", APIAddr: addr}
	if _, e := f.srv.enroll(t.Context(), req); e == nil || e.Code != "node_unreachable" {
		t.Fatalf("closed port: %v", e)
	}
	bad := req
	bad.Token = "et_wrong"
	if _, e := f.srv.enroll(t.Context(), bad); e == nil || e.Status != 401 {
		t.Errorf("without a valid token the cell must not connect anywhere: %v", e)
	}
	ln, err = net.Listen("tcp", addr)
	f.must(err)
	defer ln.Close()
	if _, e := f.srv.enroll(t.Context(), req); e != nil {
		t.Errorf("after the port was opened: %v", e)
	}
}

func TestNodeCredentials(t *testing.T) {
	f := newFleet(t)
	n, other := f.join("", "127.0.0.1:1", 1), f.join("", "127.0.0.1:1", 1)
	status := func(id, secret string) int {
		token, err := link.NodeToken(secret, id)
		f.must(err)
		r := httptest.NewRequest("POST", "/", strings.NewReader("{}"))
		r.Header.Set(link.NodeHeader, id)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		f.srv.FromNode(func(w http.ResponseWriter, _ *http.Request, _ *Node) { w.WriteHeader(204) }).ServeHTTP(w, r)
		return w.Code
	}
	if got := status(n.ID, f.srv.nodeSecret(n)); got != 204 {
		t.Errorf("node: %d", got)
	}
	if got := status(n.ID, f.srv.nodeSecret(other)); got != 401 {
		t.Errorf("one node in the name of another: %d", got)
	}
	f.must(f.reg.removeNode(t.Context(), n, false))
	if got := status(n.ID, f.srv.nodeSecret(n)); got != 401 {
		t.Errorf("removed node: %d", got)
	}
}

// ---- creating exactly once ----

// stubNode creates sandboxes the way a node does: once per Idempotency-Key.
type stubNode struct {
	mu      sync.Mutex
	byKey   map[string]link.Sandbox
	creates int
	// answer decides what happens to the answer of a create; nil sends it.
	answer func(w http.ResponseWriter) (handled bool)
	refuse func(w http.ResponseWriter) (handled bool)
	addr   string
}

// change alters the node's behaviour between requests.
func (n *stubNode) change(answer, refuse func(http.ResponseWriter) bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.answer, n.refuse = answer, refuse
}

func newStubNode(t *testing.T) *stubNode {
	n := &stubNode{byKey: map[string]link.Sandbox{}}
	srv := httptest.NewServer(n)
	t.Cleanup(srv.Close)
	n.addr = srv.Listener.Addr().String()
	return n
}

func (n *stubNode) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if r.Method == "GET" {
		for _, sb := range n.byKey {
			if strings.HasSuffix(r.URL.Path, sb.ID) {
				json.NewEncoder(w).Encode(sb)
				return
			}
		}
		http.NotFound(w, r)
		return
	}
	if r.URL.Path != "/v1/sandboxes" {
		w.WriteHeader(201)
		return
	}
	if n.refuse != nil && n.refuse(w) {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	sb, ok := n.byKey[key]
	if !ok {
		var req createRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(400)
			return
		}
		n.creates++
		sb = link.Sandbox{ID: ids.Sandbox(), OrgID: "org_own", ProjectID: req.ProjectID, TemplateID: req.TemplateID, State: "running",
			MemMiB: req.MemMiB, VCPUs: req.VCPUs, CreatedAt: time.Now(),
			Spec: link.Fingerprint(req.ProjectID, req.TemplateID, "", req.MemMiB, req.VCPUs, req.Env)}
		n.byKey[key] = sb
	}
	if n.answer != nil && n.answer(w) {
		return
	}
	w.WriteHeader(201)
	json.NewEncoder(w).Encode(sb)
}

func (n *stubNode) inventory() []link.Sandbox {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := []link.Sandbox{}
	for _, sb := range n.byKey {
		out = append(out, sb)
	}
	return out
}

func hangUp(w http.ResponseWriter) bool { panic(http.ErrAbortHandler) }

func (f *fleet) create(srv *Server, key string) (int, string) {
	f.t.Helper()
	r := httptest.NewRequest("POST", "/v1/sandboxes", bytes.NewReader([]byte(`{"template_id":"tpl_own"}`)))
	r.Header.Set("Authorization", "Bearer "+ownKey)
	r.Header.Set("Idempotency-Key", key)
	w := httptest.NewRecorder()
	srv.Tenant(APIKeyOnly, srv.CreateSandbox).ServeHTTP(w, r)
	var out struct{ ID, Code string }
	f.must(json.Unmarshal(w.Body.Bytes(), &out))
	return w.Code, out.ID + out.Code
}

func TestLostAnswerDoesNotCreateASecondSandbox(t *testing.T) {
	f := newFleet(t)
	nodes := []*stubNode{newStubNode(t), newStubNode(t)}
	for _, n := range nodes {
		n.change(hangUp, nil)
		f.join("", n.addr, 4096)
	}
	if status, code := f.create(f.srv, "k"); status != 503 || code != "create_pending" {
		t.Fatalf("%d %s", status, code)
	}
	for _, n := range nodes {
		n.change(nil, nil)
	}
	// The cell was restarted in between, so it knows only what is in the database.
	status, id := f.create(f.newServer(), "k")
	if status != 201 || !ids.ValidSandboxID(id) {
		t.Fatalf("%d %s", status, id)
	}
	if status, again := f.create(f.newServer(), "k"); status != 201 || again != id {
		t.Errorf("replay: %d %s, want %s", status, again, id)
	}
	if n := nodes[0].creates + nodes[1].creates; n != 1 {
		t.Errorf("%d sandboxes for one request", n)
	}
	if p, m := f.state(id); p != "running" || m != "running" {
		t.Errorf("recorded as %s, %s", p, m)
	}
}

// A retry may meet a node that by now refuses everything. That says nothing about
// whether the first request had created the sandbox.
func TestRefusedRetryKeepsTheReservation(t *testing.T) {
	f := newFleet(t)
	a, b := newStubNode(t), newStubNode(t)
	a.change(hangUp, nil)
	first := f.join("", a.addr, 4096)
	f.create(f.srv, "k")
	f.join("", b.addr, 4096)
	for _, status := range []int{401, 404, 429, 503, 402} {
		a.change(nil, func(w http.ResponseWriter) bool {
			w.WriteHeader(status)
			w.Write([]byte(`{"code":"draining","message":"x"}`))
			return true
		})
		if got, code := f.create(f.srv, "k"); got != 503 || code != "create_pending" {
			t.Errorf("node said %d: %d %s", status, got, code)
		}
	}
	if a.creates+b.creates != 1 {
		t.Errorf("%d sandboxes for one request", a.creates+b.creates)
	}
	// The client gave up. The heartbeat finds the sandbox.
	later := time.Now().Add(settleAfter + time.Second)
	destroy, err := f.srv.reconcile(t.Context(), first, a.inventory(), later)
	f.must(err)
	id := a.inventory()[0].ID
	if state, _ := f.state(id); len(destroy) != 0 || state != "running" {
		t.Errorf("state %s, to destroy %v", state, destroy)
	}
	if n := f.count(`SELECT COUNT(*) FROM placements`); n != 1 {
		t.Errorf("%d placements for one sandbox", n)
	}
}

func TestRefusalMovesOnToAnotherNode(t *testing.T) {
	f := newFleet(t)
	a, b := newStubNode(t), newStubNode(t)
	full := func(w http.ResponseWriter) bool {
		w.WriteHeader(503)
		w.Write([]byte(`{"code":"node_full","message":"x"}`))
		return true
	}
	a.change(nil, full)
	f.join("", a.addr, 4096)
	f.join("", b.addr, 4096)
	for range 5 {
		if status, code := f.create(f.srv, ids.New("k")); status != 201 {
			t.Fatalf("%d %s", status, code)
		}
	}
	if a.creates != 0 || b.creates != 5 {
		t.Errorf("created %d and %d", a.creates, b.creates)
	}
	b.change(nil, full)
	if status, code := f.create(f.srv, "k"); status != 503 || code != "no_capacity" {
		t.Errorf("%d %s", status, code)
	}
	if n := f.count(`SELECT COUNT(*) FROM placements WHERE state = 'reserved'`); n != 0 {
		t.Errorf("%d reservations left", n)
	}
}

func TestUnreachableNodeIsSkipped(t *testing.T) {
	f := newFleet(t)
	b := newStubNode(t)
	f.join("", "127.0.0.1:1", 4096)
	f.join("", b.addr, 4096)
	for range 3 {
		if status, code := f.create(f.srv, ids.New("k")); status != 201 {
			t.Fatalf("%d %s", status, code)
		}
	}
}

// ---- heartbeats ----

// place puts a sandbox on a node as a finished create does.
func (f *fleet) place(n *Node) link.Sandbox {
	f.t.Helper()
	p, _, err := f.reg.Reserve(f.t.Context(), f.want(ids.New("key")))
	f.must(err)
	p.NodeID = n.ID
	sb := link.Sandbox{ID: ids.Sandbox(), OrgID: "org_own", ProjectID: "prj_own", TemplateID: "tpl_own", State: "running", MemMiB: 64,
		VCPUs: 1, CreatedAt: time.Now(), Spec: "spec"}
	f.must(f.srv.adopt(f.t.Context(), n, p, sb))
	return sb
}

func TestReconcile(t *testing.T) {
	f := newFleet(t)
	n := f.join("", "127.0.0.1:1", 4096)
	ctx, now := t.Context(), time.Now()
	reconcile := func(at time.Time, inv ...link.Sandbox) []string {
		t.Helper()
		destroy, err := f.srv.reconcile(ctx, n, inv, at)
		f.must(err)
		return destroy
	}
	sb := f.place(n)
	reconcile(now) // the inventory was taken before the sandbox was created
	if p, _ := f.state(sb.ID); p != "running" {
		t.Fatalf("a fresh sandbox became %s", p)
	}
	sb.State, sb.Error = "error", "boom"
	reconcile(now, sb)
	if p, m := f.state(sb.ID); p != "error" || m != "error" {
		t.Errorf("states %s, %s", p, m)
	}
	late := now.Add(settleAfter + time.Second)
	reconcile(late)
	if p, m := f.state(sb.ID); p != StateDestroyed || m != StateDestroyed {
		t.Errorf("a sandbox that is gone is %s, %s", p, m)
	}
	if d := reconcile(late, sb); len(d) != 1 || d[0] != sb.ID {
		t.Errorf("a destroyed sandbox that is back: %v", d)
	}
	bogus := f.place(n)
	bogus.State = "invisible" // would escape the quota
	reconcile(late, bogus)
	if p, _ := f.state(bogus.ID); p != "running" {
		t.Errorf("state %s", p)
	}
}

func TestStrangersAreAdoptedNotDestroyed(t *testing.T) {
	f := newFleet(t)
	shared, theirs := f.join("", "127.0.0.1:1", 4096), f.join("org_other", "127.0.0.1:1", 4096)
	now := time.Now()
	sb := link.Sandbox{ID: ids.Sandbox(), OrgID: "org_own", ProjectID: "prj_own", State: "paused", MemMiB: 64, VCPUs: 1, CreatedAt: now, Spec: "s"}
	try := func(n *Node, at time.Time) {
		t.Helper()
		destroy, err := f.srv.reconcile(t.Context(), n, []link.Sandbox{sb}, at)
		if err != nil || len(destroy) != 0 {
			t.Fatalf("%v, %v", destroy, err)
		}
	}
	placed := func() bool { return f.count(`SELECT COUNT(*) FROM placements WHERE sandbox_id = $1`, sb.ID) == 1 }
	try(shared, now.Add(time.Minute))
	if placed() {
		t.Error("taken over while its create may still be under way")
	}
	try(theirs, now.Add(time.Hour))
	if placed() {
		t.Error("a customer's machine claimed a sandbox of another organisation")
	}
	try(shared, now.Add(time.Hour))
	if p, m := f.state(sb.ID); p != "paused" || m != "paused" {
		t.Errorf("states %s, %s", p, m)
	}
	try(theirs, now.Add(time.Hour)) // another node reports the same id
	if p, err := f.reg.Placement(t.Context(), sb.ID); err != nil || p.NodeID != shared.ID {
		t.Errorf("placement moved: %+v, %v", p, err)
	}
}

func TestUnconfirmedCreateWithoutEffectFreesItsMemory(t *testing.T) {
	f := newFleet(t)
	n := f.join("", "127.0.0.1:1", 64)
	p, _, err := f.reg.Reserve(t.Context(), f.want("k"))
	f.must(err)
	for _, tc := range []struct {
		age  time.Duration
		left int
	}{{settleAfter - time.Second, 1}, {settleAfter + time.Second, 0}} {
		_, err := f.srv.reconcile(t.Context(), n, nil, p.PlacedAt.Add(tc.age))
		f.must(err)
		if got := f.count(`SELECT COUNT(*) FROM placements`); got != tc.left {
			t.Errorf("after %s: %d placements, want %d", tc.age, got, tc.left)
		}
	}
}

// ---- dead nodes ----

func TestDeadNode(t *testing.T) {
	f := newFleet(t)
	ctx := t.Context()
	n := f.join("", "127.0.0.1:1", 4096)
	sb := f.place(n)
	pending, _, err := f.reg.Reserve(ctx, f.want("pending"))
	f.must(err)
	_, err = f.reg.db.Exec(`UPDATE nodes SET enrolled_at = 0`)
	f.must(err)
	dead := time.Now().Add(time.Duration(f.srv.cfg.Cell.NodeLostAfterMins)*time.Minute + time.Minute)

	// The cell has just started, or its database was away: every node looks silent.
	f.must(f.srv.sweepNodes(ctx, dead, f.seen))
	if p, _ := f.state(sb.ID); p != "running" {
		t.Fatal("a node was given up although it was the cell that was deaf")
	}
	for at := dead; at.Before(dead.Add(steadyFor + 2*sweepEvery)); at = at.Add(sweepEvery) {
		f.must(f.srv.sweepNodes(ctx, at, f.seen))
	}
	if p, m := f.state(sb.ID); p != StateLost || m != StateDestroyed {
		t.Fatalf("states %s, %s", p, m)
	}
	f.must(f.srv.announceLosses(ctx))
	if c := f.count(`SELECT COUNT(*) FROM events WHERE sandbox_id = $1 AND type = 'lost'`, sb.ID); c != 1 {
		t.Errorf("%d events", c)
	}
	if _, _, err := f.reg.Reserve(ctx, f.want("next")); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("a lost node got a sandbox: %v", err)
	}

	// It comes back with the sandbox still on it. The tenant has been told that it
	// is gone, so it must go.
	n, err = f.reg.Node(ctx, n.ID)
	f.must(err)
	destroy, err := f.srv.reconcile(ctx, n, []link.Sandbox{sb}, time.Now())
	f.must(err)
	if len(destroy) != 1 || destroy[0] != sb.ID {
		t.Errorf("to destroy: %v", destroy)
	}
	if _, err := f.reg.Placement(ctx, pending.SandboxID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("reservation on the lost node: %v", err)
	}
	f.must(f.reg.heartbeat(ctx, n, link.Heartbeat{APIAddr: "127.0.0.1:1", Tier: "process", MemTotalMiB: 4096, MemAvailableMiB: -1}, time.Now()))
	if _, _, err := f.reg.Reserve(ctx, f.want("again")); err != nil {
		t.Errorf("the node is back but gets nothing: %v", err)
	}
	_, err = f.srv.reconcile(ctx, n, nil, time.Now())
	f.must(err)
	if p, _ := f.state(sb.ID); p != StateDestroyed {
		t.Errorf("after the node destroyed it: %s", p)
	}
}

func TestRemoveNode(t *testing.T) {
	f := newFleet(t)
	n := f.join("", "127.0.0.1:1", 4096)
	sb := f.place(n)
	if err := f.reg.removeNode(t.Context(), n, false); !errors.Is(err, store.ErrConflict) {
		t.Errorf("removed a node in use: %v", err)
	}
	f.must(f.reg.removeNode(t.Context(), n, true))
	if p, err := f.reg.Placement(t.Context(), sb.ID); err != nil || p.State != StateLost {
		t.Errorf("%+v, %v", p, err)
	}
}

// ---- usage ----

func TestReportsAreBilledToTheOwnerOnce(t *testing.T) {
	f := newFleet(t)
	n, other := f.join("", "127.0.0.1:1", 4096), f.join("", "127.0.0.1:1", 4096)
	mine, foreign := f.place(n), f.place(other)
	now := time.Now().UnixMilli()
	rep := link.Report{
		Usage: []link.Usage{{SandboxID: mine.ID, TSMillis: now, CPUUS: 7, Running: true, IntervalS: 10},
			{SandboxID: foreign.ID, TSMillis: now, CPUUS: 1000},
			{SandboxID: mine.ID, TSMillis: now + 1, CPUUS: -5},
			{SandboxID: mine.ID, TSMillis: now + int64(time.Hour/time.Millisecond), CPUUS: 5}},
		Events: []link.Event{{ID: "ev_1", TSMillis: now, SandboxID: mine.ID, Type: "running"},
			{ID: "ev_2", TSMillis: now, SandboxID: foreign.ID, Type: "running"}},
	}
	body, err := json.Marshal(rep)
	f.must(err)
	for range 2 {
		w := httptest.NewRecorder()
		f.srv.NodeReport(w, httptest.NewRequest("POST", "/", bytes.NewReader(body)), n)
		var reply link.ReportReply
		f.must(json.Unmarshal(w.Body.Bytes(), &reply))
		if w.Code != 200 || len(reply.Unknown) != 1 || reply.Unknown[0] != foreign.ID {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	if c := f.count(`SELECT COALESCE(SUM(cpu_us), 0) FROM usage_samples`); c != 7 {
		t.Errorf("%d us recorded, want 7", c)
	}
	if c := f.count(`SELECT COUNT(*) FROM events WHERE id IN ('ev_1', 'ev_2')`); c != 1 {
		t.Errorf("%d events recorded, want 1", c)
	}
	if c := f.count(`SELECT COUNT(*) FROM events WHERE id = 'ev_1' AND org_id = 'org_own'`); c != 1 {
		t.Error("the event is not the owner's")
	}
}
