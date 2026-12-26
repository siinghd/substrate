package api

import (
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/store"
)

// The operator can delete an image only once no template names it, so a tenant
// has to be able to delete templates.
func TestTemplateDeletionFreesTheImage(t *testing.T) {
	e, admin := adminEnv(t)
	dir := imageDir(t, e)
	img := e.must(201, "POST", "/v1/admin/images", `{"name":"alpine","rootfs_path":"`+dir+`"}`, admin, "")
	image := "/v1/admin/images/" + img["id"].(string)
	tpl := e.must(201, "POST", "/v1/templates", `{"name":"mine","image":"alpine"}`, e.apiKey, "make")
	path := "/v1/templates/" + tpl["id"].(string)

	e.must(409, "DELETE", image, "", admin, "")
	e.must(204, "DELETE", path, "", e.apiKey, "delete")
	e.must(204, "DELETE", path, "", e.apiKey, "delete") // a retry gets the first answer
	e.must(404, "DELETE", path, "", e.apiKey, "again")
	e.must(204, "DELETE", image, "", admin, "")
}

func TestTemplateInUseCannotBeDeleted(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	wantStatus(t, e.call("DELETE", "/v1/templates/tpl_t", "", e.apiKey, nil), 409, "template_in_use")
	if _, err := e.st.GetTemplate(t.Context(), "tpl_t"); err != nil {
		t.Fatalf("a refused delete removed it: %v", err)
	}
	if rec := e.call("DELETE", "/v1/sandboxes/"+sb, "", e.apiKey, nil); rec.Code >= 300 {
		t.Fatalf("destroy: %d %s", rec.Code, rec.Body)
	}
	for deadline := time.Now().Add(20 * time.Second); ; sleepMS(20) {
		if got, err := e.st.GetSandbox(t.Context(), sb); err == nil && got.State == store.StateDestroyed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the sandbox was not destroyed")
		}
	}
	wantStatus(t, e.call("DELETE", "/v1/templates/tpl_t", "", e.apiKey, nil), 204, "")
}

func TestTemplatesOfOthersCannotBeDeleted(t *testing.T) {
	e := newAttackEnv(t)
	orgKey, otherOrgKey := tenantKeys(t, e)
	now := timeNow()
	siblingKey := "pk_sibling_project"
	for _, err := range []error{
		e.st.CreateProject(t.Context(), &store.Project{ID: "prj_sibling", OrgID: "org_1", Name: "s", MaxSandboxes: 5, CreatedAt: now}),
		e.st.CreateAPIKey(t.Context(), &store.APIKey{ID: "k_sibling", OrgID: "org_1", ProjectID: "prj_sibling", Kind: "project",
			KeyHash: authHashKey(siblingKey), CreatedAt: now}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	path := "/v1/templates/" + e.template("t")
	for name, key := range map[string]string{"another organisation": otherOrgKey, "another project": siblingKey} {
		rec := e.call("DELETE", path, "", key, nil)
		if rec.Code != 404 || extractJSON(rec.Body.String(), "code") != "not_found" {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if _, err := e.st.GetTemplate(t.Context(), "tpl_t"); err != nil {
		t.Fatalf("it is gone: %v", err)
	}
	wantStatus(t, e.call("DELETE", path, "", orgKey, nil), 204, "") // covers every project of its own
}

// A create reads the template first and stores the sandbox later. If the
// template goes in between, the sandbox could never be started a second time.
func TestCreateIsRefusedIfItsTemplateHasJustGone(t *testing.T) {
	e := newAttackEnv(t)
	r := httptest.NewRequest("POST", "/v1/sandboxes", nil)
	r = r.WithContext(contextWithPrincipal(r.Context(), &auth.Principal{Kind: auth.KindOrg, OrgID: "org_1"}))
	sb := &store.Sandbox{ID: "sb_late", OrgID: "org_1", ProjectID: "prj_1", TemplateID: "tpl_gone", State: store.StateCreating,
		MemMiB: 64, VCPUs: 1, CreatedAt: timeNow(), UpdatedAt: timeNow()}
	if refused := e.srv.admitSandbox(r, sb); refused == nil || refused.Status != 404 {
		t.Errorf("admitted: %+v", refused)
	}
	if _, err := e.st.GetSandbox(t.Context(), "sb_late"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("its row was kept: %v", err)
	}
}
