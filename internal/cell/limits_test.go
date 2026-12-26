package cell

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/ids"
)

// Previews that never end must not add up to all that the cell can serve.
func TestOpenPreviewsAreBoundedPerVisitorAndSandbox(t *testing.T) {
	c := newTestCell(t)
	c.srv.cfg.Gateway.BaseDomain = "run.test"
	entered, finish := make(chan struct{}), make(chan struct{})
	machine := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hang" {
			entered <- struct{}{}
			<-finish
		}
	}))
	defer machine.Close()
	c.dir.nodes[testNode].APIAddr, c.srv.ca = machine.Listener.Addr().String(), nil
	busy, other := c.sandbox, ids.Sandbox()
	c.dir.placements[other] = &Placement{SandboxID: other, NodeID: testNode, OrgID: "org_other", ProjectID: "prj_other", State: "running"}

	previews := c.srv.Preview()
	get := func(id, visitor, path string) int {
		r := httptest.NewRequest("GET", "http://80-"+id+".run.test"+path, nil)
		r.RemoteAddr = visitor + ":1"
		w := httptest.NewRecorder()
		previews.ServeHTTP(w, r)
		return w.Code
	}
	const visitors = maxOpenPerSandbox / maxOpenPerVisitor
	ended := make(chan int, maxOpenPerSandbox)
	for i := range maxOpenPerSandbox {
		go func() { ended <- get(busy, fmt.Sprintf("192.0.2.%d", i%visitors), "/hang") }()
	}
	for range maxOpenPerSandbox {
		select {
		case <-entered:
		case code := <-ended:
			t.Fatalf("a request below the limits ended with %d", code)
		}
	}
	if code := get(other, "192.0.2.0", "/"); code != http.StatusTooManyRequests {
		t.Errorf("a visitor at its limit: %d", code)
	}
	if code := get(busy, "198.51.100.1", "/"); code != http.StatusServiceUnavailable {
		t.Errorf("a sandbox at its limit: %d", code)
	}
	if code := get(other, "198.51.100.1", "/"); code != http.StatusOK {
		t.Errorf("somebody else's preview: %d", code)
	}
	close(finish)
	for range maxOpenPerSandbox {
		if code := <-ended; code != http.StatusOK {
			t.Fatalf("an accepted request ended with %d", code)
		}
	}
	if code := get(busy, "192.0.2.0", "/"); code != http.StatusOK {
		t.Errorf("after the others ended: %d", code)
	}
}

// A replay skips the checks of the handler, so a token must not be given the
// answer to a request that only a broader one may make.
func TestTokensOfDifferentScopesShareNoReplay(t *testing.T) {
	c := newTestCell(t)
	path := "/v1/sandboxes/" + c.sandbox + "/exec"
	c.node = func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintf(w, `{"exec_id":%q}`, ids.Exec()) }
	keyAtNode := func(scopes ...string) string {
		t.Helper()
		if status, body := c.do(c.token(scopes...), "POST", path, "{}", "Idempotency-Key", "same"); status != http.StatusOK {
			t.Fatalf("%d %s", status, body)
		}
		return (<-c.seen).header.Get("Idempotency-Key")
	}
	narrow := keyAtNode("exec")
	if keyAtNode("exec", "fs") == narrow {
		t.Error("the node takes a narrow and a broad token for one caller")
	}
	if keyAtNode("exec") != narrow {
		t.Error("a new token with the same scopes is not recognised as a retry")
	}

	// The cell's own records follow the same rule.
	runs := 0
	once := func(epoch int64, scopes ...string) {
		p := &auth.Principal{Kind: auth.KindSandbox, OrgID: "org_own", ProjectID: "prj_own", SandboxID: c.sandbox, Scopes: scopes, TokenEpoch: epoch}
		r := httptest.NewRequest("POST", path, strings.NewReader("{}"))
		r.Header.Set("Idempotency-Key", "same")
		w := httptest.NewRecorder()
		c.srv.once(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)),
			func(context.Context, []byte, string, string) (result, *Error) {
				runs++
				return jsonResult(http.StatusOK, runs), nil
			})
		if w.Code != http.StatusOK {
			body, _ := io.ReadAll(w.Body)
			t.Fatalf("%d %s", w.Code, body)
		}
	}
	once(1, "exec")
	once(1, "exec")
	if runs != 1 {
		t.Fatalf("a retry ran again: %d runs", runs)
	}
	once(1, "exec", "fs")
	once(2, "exec") // minted after a revocation
	if runs != 3 {
		t.Errorf("%d of 3 callers got an answer of their own", runs)
	}
}
