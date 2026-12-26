package api

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/store"
)

// TestClientTimeoutThenRetryCreatesOneSandbox: the case the key exists for. The
// client hangs up while its create is running; the work and its record must not
// depend on the connection.
func TestClientTimeoutThenRetryCreatesOneSandbox(t *testing.T) {
	e := newAttackEnv(t)
	body := `{"template_id":"` + e.template("t") + `"}`
	send := func(ctx context.Context) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/v1/sandboxes", strings.NewReader(body)).WithContext(ctx)
		req.Header.Set("Authorization", "Bearer "+e.apiKey)
		req.Header.Set("Idempotency-Key", "timeout")
		rec := httptest.NewRecorder()
		e.srv.Routes().ServeHTTP(rec, req)
		return rec
	}
	ctx, hangUp := context.WithCancel(t.Context())
	defer hangUp()
	e.srv.store = &hangUpStore{Store: e.st, hangUp: hangUp}
	first := send(ctx)
	if ctx.Err() == nil {
		t.Fatal("the client never hung up")
	}
	retry := send(t.Context())
	if retry.Code != 201 && retry.Code != 202 {
		t.Fatalf("retry: %d %s", retry.Code, retry.Body)
	}
	if first.Body.String() != retry.Body.String() || retry.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("retry was not a replay:\n%s\n%s", first.Body, retry.Body)
	}
	if rows, _ := e.st.ListSandboxes(t.Context(), store.SandboxFilter{}); len(rows) != 1 {
		t.Fatalf("%d sandboxes exist, want 1", len(rows))
	}
}

// hangUpStore disconnects the client in the middle of its create.
type hangUpStore struct {
	store.Store
	hangUp func()
}

func (h *hangUpStore) OrgEgressState(ctx context.Context, org string, at time.Time) (*store.EgressState, error) {
	h.hangUp()
	return h.Store.OrgEgressState(ctx, org, at)
}

// idempotentCall runs handler behind the idempotency layer alone.
func idempotentCall(e *attackEnv, handler http.HandlerFunc, key, url, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", url, strings.NewReader(body))
	req.Header.Set("Idempotency-Key", key)
	req = req.WithContext(contextWithPrincipal(req.Context(), &auth.Principal{Kind: auth.KindOrg, OrgID: "org_1"}))
	rec := httptest.NewRecorder()
	e.srv.recoverMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.srv.idempotent(w, r, handler)
	})).ServeHTTP(rec, req)
	return rec
}

func TestSecondRequestWhileFirstIsRunning(t *testing.T) {
	e := newAttackEnv(t)
	entered, finish := make(chan struct{}), make(chan struct{})
	slow := func(w http.ResponseWriter, r *http.Request) {
		close(entered)
		<-finish
		writeJSON(w, 201, map[string]any{"id": "x"})
	}
	done := make(chan *httptest.ResponseRecorder)
	go func() { done <- idempotentCall(e, slow, "k", "/v1/x", "{}") }()
	<-entered
	never := func(http.ResponseWriter, *http.Request) { t.Error("the handler ran twice") }
	rec := idempotentCall(e, never, "k", "/v1/x", "{}")
	wantStatus(t, rec, 409, "idempotency_in_progress")
	if rec.Header().Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	close(finish)
	wantStatus(t, <-done, 201, "")
	wantStatus(t, idempotentCall(e, never, "k", "/v1/x", "{}"), 201, "")
	// The query is part of the request: ?close=1 is not the same as without.
	wantStatus(t, idempotentCall(e, never, "k", "/v1/x?close=1", "{}"), 422, "idempotency_key_reused")
}

// TestFailuresAreNotReplayed: a 409 describes a moment. Replaying it for a day
// would keep a client from ever succeeding with that key.
func TestFailuresAreNotReplayed(t *testing.T) {
	e := newAttackEnv(t)
	runs := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch runs++; runs {
		case 1:
			writeErr(w, &apiError{Status: 409, Code: "not_running"})
		case 2:
			panic("bug")
		default:
			writeJSON(w, 200, map[string]any{"run": runs})
		}
	}
	for i, want := range []int{409, 500, 200, 200} {
		rec := idempotentCall(e, handler, "k", "/v1/x", "{}")
		if rec.Code != want {
			t.Fatalf("call %d: %d %s, want %d", i+1, rec.Code, rec.Body, want)
		}
	}
	if runs != 3 {
		t.Fatalf("handler ran %d times, want 3", runs)
	}
}

// TestLostClaimStopsTheRequest: whoever took the claim over is running the same
// request, so ours has to stop.
func TestLostClaimStopsTheRequest(t *testing.T) {
	old := idempotencyHeartbeat
	idempotencyHeartbeat = 10 * time.Millisecond
	t.Cleanup(func() { idempotencyHeartbeat = old })
	e := newAttackEnv(t)
	handler := func(w http.ResponseWriter, r *http.Request) {
		if err := e.st.DeleteIdempotency(r.Context(), "org:org_1:::k", "/v1/x"); err != nil {
			t.Error(err)
		}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
			t.Error("the request went on without its claim")
		}
		writeErr(w, errUnavailable("x"))
	}
	wantStatus(t, idempotentCall(e, handler, "k", "/v1/x", "{}"), 503, "")
}

func TestOverlongKeyIsRefused(t *testing.T) {
	e := newAttackEnv(t)
	never := func(http.ResponseWriter, *http.Request) { t.Error("the handler ran") }
	wantStatus(t, idempotentCall(e, never, strings.Repeat("k", 256), "/v1/x", "{}"), 400, "bad_request")
}

func TestContainsNUL(t *testing.T) {
	for body, want := range map[string]bool{
		`{"a":"\u0000"}`: true, `{"a":"\\\u0000"}`: true, `{"a":"\\u0000 \u0000"}`: true,
		`{"a":"\\u0000"}`: false, `{"a":"x"}`: false, `\u0001`: false,
	} {
		if got := containsNUL([]byte(body)); got != want {
			t.Errorf("%s: %v", body, got)
		}
	}
}

// TestStalledBodyIsCutOff: a client that stops sending must not hold its
// connection for ever.
func TestStalledBodyIsCutOff(t *testing.T) {
	old := bodyGrace
	bodyGrace = 200 * time.Millisecond
	t.Cleanup(func() { bodyGrace = old })
	e := newAttackEnv(t)
	conn, err := net.Dial("tcp", strings.TrimPrefix(e.serve(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /v1/sandboxes HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nIdempotency-Key: slow\r\nContent-Length: 1000\r\n\r\n{", e.apiKey)
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	answer, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("still connected: %v", err)
	}
	if !strings.HasPrefix(string(answer), "HTTP/1.1 400") {
		t.Fatalf("answer %q", answer)
	}
}

// TestCreateRetriedAfterCrash: the process died after it stored the sandbox and
// before it stored the response. The retry used to make a second sandbox, and
// the first went on running unknown to the client.
func TestCreateRetriedAfterCrash(t *testing.T) {
	e := newAttackEnv(t)
	body := `{"template_id":"` + e.template("t") + `"}`
	create := func() *httptest.ResponseRecorder {
		return e.call("POST", "/v1/sandboxes", body, e.apiKey, hdr{"Idempotency-Key": "crash"})
	}
	forget := func() { // as when a stale claim is taken over
		if err := e.st.DeleteIdempotency(t.Context(), "project:org_1:prj_1::crash", "/v1/sandboxes"); err != nil {
			t.Fatal(err)
		}
	}
	first := extractJSON(create().Body.String(), "id")
	waitRunningAttack(e, first)
	forget()
	retry := create()
	if retry.Header().Get("Idempotent-Replayed") != "" {
		t.Fatal("the stored response is still there, so this tests nothing")
	}
	if retry.Code != 201 || extractJSON(retry.Body.String(), "id") != first {
		t.Fatalf("retry: %d %s, want sandbox %s", retry.Code, retry.Body, first)
	}
	if rows, _ := e.st.ListSandboxes(t.Context(), store.SandboxFilter{}); len(rows) != 1 {
		t.Fatalf("%d sandboxes exist, want 1", len(rows))
	}

	// Once it is destroyed, the key may make a new one.
	if rec := e.call("DELETE", "/v1/sandboxes/"+first, "", e.apiKey, nil); rec.Code >= 300 {
		t.Fatalf("destroy: %d %s", rec.Code, rec.Body)
	}
	forget()
	if again := create(); again.Code >= 300 || extractJSON(again.Body.String(), "id") == first {
		t.Fatalf("after the destroy of %s: %d %s", first, again.Code, again.Body)
	}
}

// TestReplayNeedsTheSameRights: a replay skips the handler and with it the
// check of what the token may grant.
func TestReplayNeedsTheSameRights(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	path := "/v1/sandboxes/" + sb + "/tokens"
	mint := func(token, scopes string) *httptest.ResponseRecorder {
		return e.call("POST", path, `{"scopes":[`+scopes+`]}`, token, hdr{"Idempotency-Key": "guessed"})
	}
	full := extractJSON(e.call("POST", path, `{"scopes":["exec","fs","ports"]}`, e.apiKey, nil).Body.String(), "token")
	narrow := extractJSON(e.call("POST", path, `{"scopes":["ports"]}`, e.apiKey, nil).Body.String(), "token")
	wantStatus(t, mint(full, `"exec"`), 201, "")
	wantStatus(t, mint(narrow, `"exec"`), 403, "forbidden")
}
