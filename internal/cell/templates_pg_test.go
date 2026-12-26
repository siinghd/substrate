package cell

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/store"
)

// templateNode answers DELETE /v1/templates/{id} with a fixed status and code.
type templateNode struct {
	addr   string
	answer atomic.Value // "STATUS code"
	asked  atomic.Int32
}

func newTemplateNode(t *testing.T, answer string) *templateNode {
	n := &templateNode{}
	n.answer.Store(answer)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "DELETE" || r.URL.Path != "/v1/templates/tpl_own" || r.Header.Get(auth.CellAssertionHeader) == "" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		n.asked.Add(1)
		var status int
		var code string
		fmt.Sscan(n.answer.Load().(string), &status, &code)
		w.WriteHeader(status)
		if status != http.StatusNoContent {
			fmt.Fprintf(w, `{"code":%q}`, code)
		}
	}))
	t.Cleanup(srv.Close)
	n.addr = srv.Listener.Addr().String()
	return n
}

func (f *fleet) deleteTemplate(id string) (int, string) {
	f.t.Helper()
	mux := http.NewServeMux()
	mux.Handle("DELETE /v1/templates/{id}", f.srv.Tenant(APIKeyOnly, f.srv.DeleteTemplate))
	r := httptest.NewRequest("DELETE", "/v1/templates/"+id, nil)
	r.Header.Set("Authorization", "Bearer "+ownKey)
	r.Header.Set("Idempotency-Key", ids.Idempotency())
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func (f *fleet) wantDelete(status int, code string) {
	f.t.Helper()
	if got, text := f.deleteTemplate("tpl_own"); got != status || !strings.Contains(text, code) {
		f.t.Errorf("got %d %s; want %d %s", got, text, status, code)
	}
}

func (f *fleet) hasTemplate() bool {
	f.t.Helper()
	return f.count(`SELECT COUNT(*) FROM templates WHERE id = 'tpl_own'`) == 1
}

func TestDeleteTemplateReachesEveryNodeThatMayHaveIt(t *testing.T) {
	f := newFleet(t)
	had, never, foreign := newTemplateNode(t, "204"), newTemplateNode(t, "404 not_found"), newTemplateNode(t, "204")
	f.join("", had.addr, 4096)
	f.join("org_own", never.addr, 4096)
	f.join("org_other", foreign.addr, 4096)
	dead := f.join("", "127.0.0.1:1", 4096)
	if _, err := f.reg.db.Exec(`UPDATE nodes SET last_heartbeat_ms = $1 WHERE id = $2`, time.Now().Add(-2*downAfter).UnixMilli(), dead.ID); err != nil {
		t.Fatal(err)
	}
	f.wantDelete(204, "")
	if f.hasTemplate() {
		t.Error("the cell kept it")
	}
	if had.asked.Load() != 1 || never.asked.Load() != 1 || foreign.asked.Load() != 0 {
		t.Errorf("asked %d, %d and, of another organisation, %d times", had.asked.Load(), never.asked.Load(), foreign.asked.Load())
	}
	f.wantDelete(404, "not_found")
}

func TestDeleteTemplateIsRefusedWhileANodeUsesIt(t *testing.T) {
	f := newFleet(t)
	// The node may know of a sandbox that the cell has not recorded yet.
	n, broken := newTemplateNode(t, "409 template_in_use"), newTemplateNode(t, "500 internal")
	f.join("", broken.addr, 4096)
	f.join("", n.addr, 4096)
	f.wantDelete(409, "template_in_use")

	// Without an answer the image might stay in use unnoticed, so the tenant is
	// told to repeat the request, and can.
	n.answer.Store("204")
	f.wantDelete(503, "node_unavailable")
	if !f.hasTemplate() {
		t.Fatal("deleted although it could not be confirmed")
	}
	broken.answer.Store("204")

	sb := &store.Sandbox{ID: ids.Sandbox(), OrgID: "org_own", ProjectID: "prj_own", TemplateID: "tpl_own", State: store.StatePaused,
		CreatedAt: time.Now(), UpdatedAt: time.Now()}
	f.must(f.st.CreateSandbox(t.Context(), sb))
	f.wantDelete(409, "template_in_use")
	sb.State, sb.Desired = store.StateDestroyed, store.DesiredDestroyed
	f.must(f.st.UpdateSandbox(t.Context(), sb))
	f.wantDelete(204, "")
}

func TestDeleteTemplateOfSomebodyElse(t *testing.T) {
	f := newFleet(t)
	if status, text := f.deleteTemplate("tpl_other"); status != 404 {
		t.Errorf("%d %s", status, text)
	}
	if f.count(`SELECT COUNT(*) FROM templates WHERE id = 'tpl_other'`) != 1 {
		t.Error("it is gone")
	}
}
