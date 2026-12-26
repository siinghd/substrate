package cell

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/store"
)

const (
	testNode   = "nd_0123456789abc"
	ownKey     = "sk_own"
	otherKey   = "sk_other"
	projectKey = "pk_second" // of org_own, but of another project
	testExec   = "ex_0123456789abc"
)

// fakeDirectory stands in for Postgres.
type fakeDirectory struct {
	mu         sync.Mutex
	placements map[string]*Placement
	execs      map[string]string
	nodes      map[string]*Node
}

func (d *fakeDirectory) Placement(_ context.Context, id string) (*Placement, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if p, ok := d.placements[id]; ok {
		return p, nil
	}
	return nil, store.ErrNotFound
}

func (d *fakeDirectory) ExecSandbox(_ context.Context, id string) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if sb, ok := d.execs[id]; ok {
		return sb, nil
	}
	return "", store.ErrNotFound
}

func (d *fakeDirectory) RecordExec(_ context.Context, id, sandboxID string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.execs[id] = sandboxID
	return nil
}

func (d *fakeDirectory) SetPlacementState(_ context.Context, id, state string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.placements[id].State = state
	return nil
}

func (d *fakeDirectory) Node(_ context.Context, id string) (*Node, error) {
	if n, ok := d.nodes[id]; ok {
		return n, nil
	}
	return nil, store.ErrNotFound
}

// testCell is a cell whose one node is a handler of the test, behind real TLS.
type testCell struct {
	t       *testing.T
	srv     *Server
	dir     *fakeDirectory
	url     string
	sandbox string
	node    http.HandlerFunc
	// seen is what the node believes about each request, after verifying it.
	seen chan nodeSaw
}

type nodeSaw struct {
	who    *auth.Principal
	path   string
	query  string
	header http.Header
}

func newTestCell(t *testing.T) *testCell {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "cell.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	now := time.Now()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, org := range []string{"own", "other"} {
		must(st.CreateOrg(ctx, &store.Org{ID: "org_" + org, Name: org, CreatedAt: now}))
		must(st.CreateProject(ctx, &store.Project{ID: "prj_" + org, OrgID: "org_" + org, Name: org, MaxSandboxes: 10, CreatedAt: now}))
	}
	must(st.CreateProject(ctx, &store.Project{ID: "prj_second", OrgID: "org_own", Name: "second", MaxSandboxes: 10, CreatedAt: now}))
	must(st.CreateAPIKey(ctx, &store.APIKey{ID: "k1", OrgID: "org_own", Kind: "org", KeyHash: auth.HashKey(ownKey), CreatedAt: now}))
	must(st.CreateAPIKey(ctx, &store.APIKey{ID: "k2", OrgID: "org_other", Kind: "org", KeyHash: auth.HashKey(otherKey), CreatedAt: now}))
	must(st.CreateAPIKey(ctx, &store.APIKey{ID: "k3", OrgID: "org_own", ProjectID: "prj_second", Kind: "project", KeyHash: auth.HashKey(projectKey), CreatedAt: now}))

	c := &testCell{t: t, sandbox: ids.Sandbox(), seen: make(chan nodeSaw, 100),
		node: func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"ok":true}`) }}
	must(st.CreateSandbox(ctx, &store.Sandbox{ID: c.sandbox, OrgID: "org_own", ProjectID: "prj_own", Desired: "running",
		State: "running", Tier: "process", NodeID: testNode, MemMiB: 64, VCPUs: 1, CreatedAt: now, UpdatedAt: now}))

	certPEM, keyPEM, err := link.GenerateCA(now)
	must(err)
	ca, err := link.ParseCA(certPEM, keyPEM)
	must(err)
	cfg := config.Defaults()
	cfg.Cell.NodeSecret, cfg.API.JWTSecret = strings.Repeat("n", 32), strings.Repeat("j", 32)
	c.srv, err = NewServer(cfg, logging.New("error"), st, NewRegistry(nil), ca, http.NotFoundHandler())
	must(err)

	verifier := auth.NewCellVerifier(testNode)
	verifier.SetSecret(link.AssertionSecret(link.NodeSecret(cfg.Cell.NodeSecret, testNode, 1)))
	key, err := link.NewKey()
	must(err)
	csr, err := link.NewCSR(key)
	must(err)
	cert, err := ca.IssueNode(csr, testNode, 1, "127.0.0.1:1")
	must(err)
	pair, err := tls.X509KeyPair([]byte(cert), key)
	must(err)
	machine := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		who, err := verifier.Verify(r.Header.Get(auth.CellAssertionHeader))
		if err != nil {
			t.Errorf("%s %s without a valid assertion: %v", r.Method, r.URL.Path, err)
		}
		c.seen <- nodeSaw{who, r.URL.Path, r.URL.RawQuery, r.Header.Clone()}
		c.node(w, r)
	}))
	machine.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: ca.Pool}
	machine.StartTLS()
	t.Cleanup(machine.Close)

	c.dir = &fakeDirectory{execs: map[string]string{testExec: c.sandbox},
		nodes: map[string]*Node{testNode: {ID: testNode, Status: NodeActive, Epoch: 1, LastHeartbeat: now.Add(time.Hour),
			APIAddr: machine.Listener.Addr().String()}},
		placements: map[string]*Placement{c.sandbox: {SandboxID: c.sandbox, NodeID: testNode, OrgID: "org_own", ProjectID: "prj_own", State: "running"}}}
	c.srv.dir = c.dir

	mux := http.NewServeMux()
	mux.Handle("GET /v1/sandboxes/{id}", c.srv.Tenant(AnyToken, c.srv.Proxy(false)))
	mux.Handle("DELETE /v1/sandboxes/{id}", c.srv.Tenant("destroy", c.srv.Proxy(false)))
	mux.Handle("POST /v1/sandboxes/{id}/exec", c.srv.Tenant("exec", c.srv.Proxy(false)))
	mux.Handle("GET /v1/sandboxes/{id}/fs/{path...}", c.srv.Tenant("fs", c.srv.Proxy(true)))
	mux.Handle("PUT /v1/sandboxes/{id}/fs/{path...}", c.srv.Tenant("fs", c.srv.Proxy(false)))
	mux.Handle("GET /v1/execs/{id}/stream", c.srv.Tenant("exec", c.srv.Proxy(false)))
	mux.Handle("POST /v1/sandboxes", c.srv.Tenant(APIKeyOnly, c.srv.CreateSandbox))
	front := httptest.NewServer(mux)
	t.Cleanup(front.Close)
	c.url = front.URL
	return c
}

func (c *testCell) do(key, method, path, body string, header ...string) (int, string) {
	c.t.Helper()
	req, err := http.NewRequest(method, c.url+path, strings.NewReader(body))
	if err != nil {
		c.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Idempotency-Key", ids.Idempotency())
	for i := 0; i < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := http.DefaultTransport.RoundTrip(req) // redirects are not followed
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, string(out) + " <cut: " + err.Error() + ">"
	}
	return resp.StatusCode, string(out)
}

func (c *testCell) untouched(what string) {
	c.t.Helper()
	select {
	case s := <-c.seen:
		c.t.Errorf("%s reached the node as %s", what, s.path)
	default:
	}
}

func (c *testCell) token(scopes ...string) string {
	c.t.Helper()
	tok, err := auth.MintSandboxToken(c.srv.cfg.API.JWTSecret, "t", c.sandbox, scopes, time.Minute)
	if err != nil {
		c.t.Fatal(err)
	}
	return tok
}

// The node believes the cell, so ownership is only ever checked here. Somebody
// else's sandbox must look exactly like one that does not exist: a 403 would
// confirm that it does.
func TestSandboxesOfOthersDoNotExist(t *testing.T) {
	c := newTestCell(t)
	unowned := ids.Sandbox() // as written before owners were recorded
	c.dir.placements[unowned] = &Placement{SandboxID: unowned, NodeID: testNode, State: "running"}
	missing := ids.Sandbox()
	for _, route := range []struct{ method, path string }{
		{"GET", "/v1/sandboxes/" + c.sandbox}, {"DELETE", "/v1/sandboxes/" + c.sandbox},
		{"POST", "/v1/sandboxes/" + c.sandbox + "/exec"}, {"GET", "/v1/sandboxes/" + c.sandbox + "/fs/etc/passwd"},
		{"PUT", "/v1/sandboxes/" + c.sandbox + "/fs/x"}, {"GET", "/v1/execs/" + testExec + "/stream"},
	} {
		for _, key := range []string{otherKey, projectKey} {
			status, body := c.do(key, route.method, route.path, "{}")
			if status != http.StatusNotFound || strings.Contains(body, "org_") {
				t.Errorf("%s: %s %s = %d %s", key, route.method, route.path, status, body)
			}
			_, absent := c.do(key, "GET", "/v1/sandboxes/"+missing, "")
			if strings.HasPrefix(route.path, "/v1/sandboxes/") && strings.ReplaceAll(body, c.sandbox, "X") != strings.ReplaceAll(absent, missing, "X") {
				t.Errorf("a foreign sandbox can be told from a missing one: %s and %s", body, absent)
			}
		}
	}
	if status, _ := c.do(ownKey, "GET", "/v1/sandboxes/"+unowned, ""); status != http.StatusNotFound {
		t.Errorf("a sandbox without an owner answered %d", status)
	}
	if mayUse(&auth.Principal{Kind: auth.KindOrg}, &Placement{}) {
		t.Error("nobody owns what has no owner")
	}
	c.untouched("a foreign request")
}

func TestNodeLearnsTheTenantOnlyFromTheAssertion(t *testing.T) {
	c := newTestCell(t)
	status, body := c.do(ownKey, "GET", "/v1/sandboxes/"+c.sandbox, "", "X-Substrate-Org", "org_other",
		auth.CellAssertionHeader, "forged", link.PreviewHeader, "forged", "Cookie", "a=b", "X-Forwarded-For", "10.0.0.1")
	if status != http.StatusOK || body != `{"ok":true}` {
		t.Fatalf("%d %s", status, body)
	}
	s := <-c.seen
	if s.who.OrgID != "org_own" || s.who.ProjectID != "prj_own" || s.who.SandboxID != c.sandbox {
		t.Errorf("the node took the caller for %+v", s.who)
	}
	for _, h := range []string{"Authorization", "Cookie", "X-Substrate-Org", "X-Forwarded-For", link.PreviewHeader} {
		if v := s.header.Get(h); v != "" {
			t.Errorf("the client's %s reached the node: %q", h, v)
		}
	}

	// A token keeps its scopes on the way.
	if status, body := c.do(c.token("fs"), "GET", "/v1/sandboxes/"+c.sandbox+"/fs/a", ""); status != http.StatusOK {
		t.Fatalf("%d %s", status, body)
	}
	if s := <-c.seen; !s.who.Can("fs") || s.who.Can("exec") {
		t.Errorf("scopes became %v", s.who.Scopes)
	}
	if status, _ := c.do(c.token("fs"), "POST", "/v1/sandboxes/"+c.sandbox+"/exec", "{}"); status != http.StatusForbidden {
		t.Errorf("a token without the exec scope got %d", status)
	}
	c.untouched("a request without the scope")
}

// The client may name a file anything, but must not leave its sandbox: past the
// cell's check the request has the cell's authority.
func TestContainedPath(t *testing.T) {
	const id = "sb_0123456789abc"
	const base = "/v1/sandboxes/" + id
	get := func(raw string) (string, bool) {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		r := &http.Request{URL: u}
		r.SetPathValue("id", id)
		return containedPath(r)
	}
	for raw, want := range map[string]string{
		base:                               base,
		base + "/exec":                     base + "/exec",
		base + "/fs/etc/hosts?offset=10":   base + "/fs/etc/hosts",
		base + "/fs/a/../b":                base + "/fs/b",
		base + "/ports/8080":               base + "/ports/8080",
		base + "/fs/dir/":                  base + "/fs/dir/",
		base + "/fs/what%3Fnow%23100%25":   base + "/fs/what?now#100%",
		base + "/fs/my%20notes%2Ftoday":    base + "/fs/my notes/today",
		base + "/fs/%C3%BC":                base + "/fs/\u00fc",
		"/v1/execs/" + id + "/stream?off=": "/v1/execs/" + id + "/stream",
	} {
		if got, ok := get(raw); !ok || got != want {
			t.Errorf("%s = %q, %v; want %q", raw, got, ok, want)
		}
	}
	for _, raw := range []string{
		base + "/../../../v1/sandboxes",
		base + "/../sb_ffffffffffff/exec",
		base + "/..", base + "/../..",
		base + "/fs/../../../../etc/passwd",
		"/v1/sandboxes/sb_otherrrrrrrr/exec",
		"/v1/nodes",
		base + "/exec%00/../../v1",
		base + "/..%2f..%2f..%2fv1%2fsandboxes",
		base + "/%2e%2e%2f%2e%2e%2fv1%2fnodes",
		base + "/fs/%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
		base + "/fs/%2e%2e/exec", // another route, judged by the fs scope
		base + "/fs/a%0ab",
	} {
		if got, ok := get(raw); ok {
			t.Errorf("TRAVERSAL: %s was forwarded as %q", raw, got)
		}
	}
}

func TestOddFileNamesArriveIntact(t *testing.T) {
	c := newTestCell(t)
	if status, body := c.do(ownKey, "PUT", "/v1/sandboxes/"+c.sandbox+"/fs/a%3Fb%20c%23d%25?mode=600", "x"); status != http.StatusOK {
		t.Fatalf("%d %s", status, body)
	}
	if s := <-c.seen; s.path != "/v1/sandboxes/"+c.sandbox+"/fs/a?b c#d%" || s.query != "mode=600" {
		t.Errorf("the node saw %q with query %q", s.path, s.query)
	}
}

func TestHostileIDsAreNotForwarded(t *testing.T) {
	c := newTestCell(t)
	for _, id := range []string{"sb_ok..%2F..%2Fadmin", "sb_x%2F..%2Fv1", "sb_short", "totally-not-a-sandbox", "rsv_0123456789abc"} {
		if status, body := c.do(ownKey, "GET", "/v1/sandboxes/"+id, ""); status != http.StatusNotFound {
			t.Errorf("%s: %d %s", id, status, body)
		}
	}
	c.untouched("a hostile id")
}

// Following one would take the assertion to a path the cell never decided on.
func TestRedirectsAreNotFollowed(t *testing.T) {
	c := newTestCell(t)
	c.node = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/metrics", http.StatusMovedPermanently)
	}
	if status, body := c.do(ownKey, "GET", "/v1/sandboxes/"+c.sandbox, ""); status != http.StatusServiceUnavailable {
		t.Errorf("%d %s", status, body)
	}
	if n := len(c.seen); n != 1 {
		t.Errorf("the node got %d requests", n)
	}
}

// An answer that dies half-way must never look complete.
func TestCutAnswers(t *testing.T) {
	c := newTestCell(t)
	c.node = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "1000")
		io.WriteString(w, `{"id":`)
	}
	n := c.dir.nodes[testNode]
	claims := auth.CellClaims{OrgID: "org_own", ProjectID: "prj_own", Scopes: []string{"*"}}
	if a := c.srv.callNode(t.Context(), n, claims, "GET", "/v1/x", "", nil); a.err == nil || a.ok() || !a.sent {
		t.Errorf("a cut answer passed: %+v", a)
	}
	if _, body := c.do(ownKey, "GET", "/v1/sandboxes/"+c.sandbox, ""); !strings.Contains(body, "<cut") {
		t.Errorf("the client took it for complete: %q", body)
	}
	c.node = func(w http.ResponseWriter, _ *http.Request) { w.Write(make([]byte, maxNodeAnswer+1)) }
	if a := c.srv.callNode(t.Context(), n, claims, "GET", "/v1/x", "", nil); a.err == nil {
		t.Error("an endless answer passed")
	}
}

func TestStreamsArriveAsTheyAreProduced(t *testing.T) {
	c := newTestCell(t)
	proceed := make(chan struct{})
	defer close(proceed)
	c.node = func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-proceed:
		case <-r.Context().Done():
		}
	}
	req, _ := http.NewRequest("GET", c.url+"/v1/execs/"+testExec+"/stream?offset=0", nil)
	req.Header.Set("Authorization", "Bearer "+ownKey)
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || line != "data: first\n" {
		t.Errorf("read %q, %v before the stream ended", line, err)
	}
	if s := <-c.seen; s.query != "offset=0" {
		t.Errorf("query = %q", s.query)
	}
}

func TestRevocationEndsAStream(t *testing.T) {
	defer func(d time.Duration) { tokenRecheck = d }(tokenRecheck)
	tokenRecheck = 20 * time.Millisecond
	c := newTestCell(t)
	started := make(chan struct{})
	c.node = func(w http.ResponseWriter, r *http.Request) {
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
	}
	done := make(chan string)
	go func() {
		_, body := c.do(c.token("exec"), "GET", "/v1/execs/"+testExec+"/stream", "")
		done <- body
	}()
	<-started
	select {
	case body := <-done:
		t.Fatalf("ended with a valid token: %s", body)
	case <-time.After(200 * time.Millisecond):
	}
	if err := c.srv.st.RevokeSandboxTokens(t.Context(), c.sandbox); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the stream outlived its token")
	}
}

func TestUploadsAreLimitedAndNotBuffered(t *testing.T) {
	c := newTestCell(t)
	got := make(chan int64, 2)
	c.node = func(_ http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		got <- n
	}
	path := "/v1/sandboxes/" + c.sandbox + "/fs/big"
	if status, _ := c.do(ownKey, "PUT", path, strings.Repeat("a", 20<<20)); status != http.StatusOK || <-got != 20<<20 {
		t.Errorf("a 20 MiB upload got %d", status)
	}
	if status, body := c.do(ownKey, "PUT", path, strings.Repeat("a", maxProxyBody+1)); status != http.StatusRequestEntityTooLarge {
		t.Errorf("an upload over the limit got %d %s", status, body)
	}
	if status, _ := c.do(ownKey, "POST", "/v1/sandboxes", strings.Repeat("a", maxJSONBody+1)); status != http.StatusRequestEntityTooLarge {
		t.Errorf("a create over the limit got %d", status)
	}
}

func TestDeadNodesAreReportedAtOnce(t *testing.T) {
	c := newTestCell(t)
	n := c.dir.nodes[testNode]
	n.LastHeartbeat = time.Now().Add(-2 * downAfter)
	if status, body := c.do(ownKey, "GET", "/v1/sandboxes/"+c.sandbox, ""); status != 503 || !strings.Contains(body, "node_unavailable") {
		t.Errorf("silent node: %d %s", status, body)
	}
	c.untouched("a request for a silent node")
	c.dir.placements[c.sandbox].State = StateLost
	if status, body := c.do(ownKey, "POST", "/v1/sandboxes/"+c.sandbox+"/exec", "{}"); status != 410 || !strings.Contains(body, "sandbox_lost") {
		t.Errorf("lost sandbox: %d %s", status, body)
	}
}

// A node that has replaced this one, or was replaced by it, has another epoch.
func TestReplacedNodeIsNotSpokenTo(t *testing.T) {
	c := newTestCell(t)
	c.dir.nodes[testNode].Epoch = 2
	if status, _ := c.do(ownKey, "GET", "/v1/sandboxes/"+c.sandbox, ""); status != http.StatusServiceUnavailable {
		t.Errorf("status %d", status)
	}
	c.untouched("a request for the new machine")
}

func TestExecIsAddressableAndKeysAreSeparate(t *testing.T) {
	c := newTestCell(t)
	id := ids.Exec()
	c.node = func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"exec_id": id})
	}
	path := "/v1/sandboxes/" + c.sandbox + "/exec"
	if status, body := c.do(ownKey, "POST", path, "{}", "Idempotency-Key", "same"); status != 200 || !strings.Contains(body, id) {
		t.Fatalf("%d %s", status, body)
	}
	if c.dir.execs[id] != c.sandbox {
		t.Error("the exec cannot be found again")
	}
	c.do(c.token("exec"), "POST", path, "{}", "Idempotency-Key", "same")
	c.do(ownKey, "POST", path, "{}", "Idempotency-Key", "same")
	a, b, again := <-c.seen, <-c.seen, <-c.seen
	if key := a.header.Get("Idempotency-Key"); key == b.header.Get("Idempotency-Key") || key != again.header.Get("Idempotency-Key") {
		t.Error("keys of different callers must differ, and those of a retry must not")
	}
}

func TestSuspendedOrgsChangeNothing(t *testing.T) {
	c := newTestCell(t)
	if err := c.srv.st.SetOrgSuspended(t.Context(), "org_own", true, "unpaid"); err != nil {
		t.Fatal(err)
	}
	for _, r := range []struct{ method, path string }{
		{"POST", "/v1/sandboxes/" + c.sandbox + "/exec"}, {"GET", "/v1/sandboxes/" + c.sandbox + "/fs/a"}, // starts it
	} {
		if status, body := c.do(ownKey, r.method, r.path, "{}"); status != 403 || !strings.Contains(body, "org_suspended") {
			t.Errorf("%s %s: %d %s", r.method, r.path, status, body)
		}
	}
	c.untouched("a request of a suspended organisation")
	if status, _ := c.do(ownKey, "GET", "/v1/sandboxes/"+c.sandbox, ""); status != http.StatusOK {
		t.Errorf("reading got %d", status)
	}
}

func TestCreateRejectsGarbage(t *testing.T) {
	c := newTestCell(t)
	c.srv.reg = nil // reached only with a sane request
	if status, _ := c.do(ownKey, "POST", "/v1/sandboxes", "{}", "Idempotency-Key", ""); status != 400 {
		t.Errorf("no idempotency key: %d", status)
	}
	if e := decode([]byte("{not json"), &createRequest{}); e == nil || e.Status != 400 {
		t.Errorf("malformed JSON: %v", e)
	}
}

func TestPreviewReachesTheGatewayOfTheNode(t *testing.T) {
	c := newTestCell(t)
	c.srv.cfg.Gateway.BaseDomain = "run.test"
	var got *http.Request
	secret := c.srv.nodeSecret(c.dir.nodes[testNode])
	machine := c.dir.nodes[testNode]
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.Clone(context.Background()) }))
	defer plain.Close()
	machine.APIAddr, c.srv.ca = plain.Listener.Addr().String(), nil
	front := httptest.NewServer(c.srv.Preview())
	defer front.Close()
	visit := func(host string) int {
		req, _ := http.NewRequest("GET", front.URL+"/a%2Fb?x=1", nil)
		req.Host = host
		req.Header.Set(link.PreviewClientHeader, "6.6.6.6")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	host := "3000-" + c.sandbox + ".run.test"
	if status := visit(host); status != 200 || got == nil {
		t.Fatalf("status %d", status)
	}
	if got.Host != host || got.URL.RequestURI() != "/a%2Fb?x=1" || got.Header.Get(link.PreviewClientHeader) != "127.0.0.1" {
		t.Errorf("the node saw %s%s from %q", got.Host, got.URL, got.Header.Get(link.PreviewClientHeader))
	}
	if id, err := link.VerifyPreviewToken(secret, got.Header.Get(link.PreviewHeader)); err != nil || id != c.sandbox {
		t.Errorf("token for %q, %v", id, err)
	}
	for _, host := range []string{"3000-" + ids.Sandbox() + ".run.test", "3000-" + c.sandbox + ".evil.test", "x-" + c.sandbox + ".run.test", "run.test"} {
		if status := visit(host); status != http.StatusNotFound {
			t.Errorf("%s: %d", host, status)
		}
	}
}

// All previews share a parent domain, and a customer's machine answers what its
// owner likes. The login of a private preview has to get through all the same.
func TestPreviewCannotReachOtherPreviews(t *testing.T) {
	c := newTestCell(t)
	c.srv.cfg.Gateway.BaseDomain = "run.test"
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "session=attacker; Domain=run.test; HttpOnly; dOmAiN = .run.test")
		w.Header().Set("Clear-Site-Data", `"cookies"`)
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Add("Set-Cookie", "__Host-substrate_preview=1.mac; Path=/; Secure")
		w.WriteHeader(http.StatusOK)
	}))
	defer plain.Close()
	c.dir.nodes[testNode].APIAddr, c.srv.ca = plain.Listener.Addr().String(), nil
	front := httptest.NewServer(c.srv.Preview())
	defer front.Close()

	check := func(what string, h http.Header, want ...string) {
		t.Helper()
		if got := h.Values("Set-Cookie"); !slices.Equal(got, want) || h.Get("Clear-Site-Data") != "" {
			t.Errorf("%s: cookies %q, Clear-Site-Data %q", what, got, h.Get("Clear-Site-Data"))
		}
	}
	interim := 0
	req, err := http.NewRequest("GET", front.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req = req.WithContext(httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		Got1xxResponse: func(_ int, h textproto.MIMEHeader) error {
			interim++
			check("interim response", http.Header(h), "session=attacker; HttpOnly")
			return nil
		}}))
	req.Host = "3000-" + c.sandbox + ".run.test"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	check("response", resp.Header, "session=attacker; HttpOnly", "__Host-substrate_preview=1.mac; Path=/; Secure")
	if interim != 1 {
		t.Errorf("%d interim responses", interim)
	}
}

// Nodes register where traffic will be sent. Private and loopback addresses are
// normal for them. What must fail is metadata and link-local space, and names,
// which could point elsewhere later.
func TestValidateNodeAddr(t *testing.T) {
	for _, addr := range []string{
		"169.254.169.254:80", "169.254.1.1:8080", "0.0.0.0:8080", "fe80::1:8080", "fe80::1%eth0:8080", "[fe80::1]:8080",
		"::ffff:169.254.169.254:80", "[::ffff:169.254.169.254]:80", "example.com:8080", "node.internal:8080", "224.0.0.1:80",
		"1.2.3.4", "1.2.3.4:0", "no-port-here", "",
	} {
		if validateNodeAddr(addr) == nil {
			t.Errorf("%q was accepted", addr)
		}
	}
	for _, addr := range []string{"52.1.2.3:8080", "10.0.0.5:8080", "192.168.1.10:9090", "127.0.0.1:8080", "[::1]:8080", "[2606:4700::1111]:80"} {
		if err := validateNodeAddr(addr); err != nil {
			t.Errorf("%q was refused: %v", addr, err)
		}
	}
}

func TestServerFailsClosed(t *testing.T) {
	cfg := config.Defaults()
	cfg.Cell.NodeSecret = "x"
	if _, err := NewServer(cfg, logging.New("error"), nil, nil, nil, nil); err == nil {
		t.Error("started without a CA outside development")
	}
	cfg.Cell.AllowPlaintextDev, cfg.Cell.NodeSecret = true, ""
	if _, err := NewServer(cfg, logging.New("error"), nil, nil, nil, nil); err == nil {
		t.Error("started without a node secret")
	}
}

func TestChoose(t *testing.T) {
	now := time.Now()
	node := func(id string, change func(*Node)) candidate {
		n := &Node{ID: id, Status: NodeActive, Region: "eu", Tier: "hv", MemTotalMiB: 4096, MemAvailableMiB: -1, LastHeartbeat: now}
		if change != nil {
			change(n)
		}
		return candidate{node: n}
	}
	req := Request{OrgID: "org_a", Region: "eu", Tier: "hv", TemplateID: "tpl", MemMiB: 1024}
	fuller := node("full", nil)
	fuller.usedMiB = 2048
	tight := node("tight", nil)
	tight.usedMiB = 3073
	for name, tc := range map[string]struct {
		nodes []candidate
		want  string
	}{
		"template affinity":      {[]candidate{fuller, node("hot", func(n *Node) { n.SnapshotCache = []string{"tpl"} })}, "hot"},
		"packs":                  {[]candidate{node("empty", nil), fuller}, "full"},
		"no room":                {[]candidate{tight}, ""},
		"room taken unseen":      {[]candidate{node("n", func(n *Node) { n.MemAllocMiB = 3500 })}, ""},
		"host short of memory":   {[]candidate{node("n", func(n *Node) { n.MemAvailableMiB = 500 })}, ""},
		"silent":                 {[]candidate{node("n", func(n *Node) { n.LastHeartbeat = now.Add(-time.Minute) })}, ""},
		"draining":               {[]candidate{node("n", func(n *Node) { n.Draining = true })}, ""},
		"lost":                   {[]candidate{node("n", func(n *Node) { n.Status = NodeLost })}, ""},
		"weaker tier":            {[]candidate{node("n", func(n *Node) { n.Tier = "process" })}, ""},
		"other region":           {[]candidate{node("n", func(n *Node) { n.Region = "us" })}, ""},
		"another customer's":     {[]candidate{node("n", func(n *Node) { n.OrgID, n.BYO = "org_b", true })}, ""},
		"own machine":            {[]candidate{node("n", func(n *Node) { n.OrgID, n.BYO = "org_a", true })}, "n"},
		"customer's, no owner":   {[]candidate{node("n", func(n *Node) { n.BYO = true })}, ""},
		"owner without the flag": {[]candidate{node("n", func(n *Node) { n.OrgID = "org_a" })}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := ""
			if n := choose(tc.nodes, req, now); n != nil {
				got = n.ID
			}
			if got != tc.want {
				t.Errorf("chose %q, want %q", got, tc.want)
			}
		})
	}
	req.Skip = []string{"n"}
	if choose([]candidate{node("n", nil)}, req, now) != nil {
		t.Error("chose a node that has already refused")
	}
	req.Skip, req.Image = nil, "py"
	if choose([]candidate{node("n", nil)}, req, now) != nil {
		t.Error("chose a node without the image")
	}
}
