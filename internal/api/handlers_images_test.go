package api

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/substrate-sh/substrate/internal/store"
)

// imageDir makes the template root of e's config and one rootfs inside it.
func imageDir(t *testing.T, e *attackEnv) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	e.cfg.Driver.TemplateRoots = []string{root}
	dir := filepath.Join(root, "alpine")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestImagePathsStayInsideTheTemplateRoots(t *testing.T) {
	e, admin := adminEnv(t)
	dir := imageDir(t, e)
	root := filepath.Dir(dir)
	secret := t.TempDir()
	if err := os.Symlink(secret, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{secret, "/etc", root, root + "/../..", filepath.Join(root, "escape"), "alpine", filepath.Join(root, "missing")} {
		out := e.must(400, "POST", "/v1/admin/images", `{"name":"x","rootfs_path":"`+path+`"}`, admin, "")
		if out["code"] != "image_path_refused" {
			t.Errorf("%s: %v", path, out)
		}
		e.must(400, "POST", "/v1/admin/images", `{"name":"x","rootfs_path":"`+dir+`","kernel_path":"`+path+`"}`, admin, "")
	}

	// No roots means nothing is allowed.
	e.cfg.Driver.TemplateRoots = nil
	e.must(400, "POST", "/v1/admin/images", `{"name":"x","rootfs_path":"`+dir+`"}`, admin, "")
	if imgs, _ := e.st.ListImages(t.Context()); len(imgs) != 0 {
		t.Errorf("registered %d refused images", len(imgs))
	}
}

func TestImageLifecycle(t *testing.T) {
	e, admin := adminEnv(t)
	dir := imageDir(t, e)
	link := filepath.Join(filepath.Dir(dir), "current")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	img := e.must(201, "POST", "/v1/admin/images", `{"name":"alpine","rootfs_path":"`+link+`"}`, admin, "")
	if img["rootfs_path"] != dir {
		t.Errorf("stored %v, want the resolved path %s", img["rootfs_path"], dir)
	}
	e.must(409, "POST", "/v1/admin/images", `{"name":"alpine","rootfs_path":"`+dir+`"}`, admin, "")
	e.must(400, "POST", "/v1/admin/images", `{"name":"Not Valid","rootfs_path":"`+dir+`"}`, admin, "")
	if list := e.must(200, "GET", "/v1/admin/images", "", admin, ""); len(list["images"].([]any)) != 1 {
		t.Errorf("got %v", list)
	}

	if err := e.st.PutTemplate(t.Context(), &store.Template{ID: "tpl_i", ProjectID: "prj_1", Name: "i", Image: "alpine", CreatedAt: timeNow()}); err != nil {
		t.Fatal(err)
	}
	path := "/v1/admin/images/" + img["id"].(string)
	if out := e.must(409, "DELETE", path, "", admin, ""); out["code"] != "image_in_use" {
		t.Errorf("got %v", out)
	}
	if err := e.st.DeleteTemplate(t.Context(), "tpl_i"); err != nil {
		t.Fatal(err)
	}
	e.must(204, "DELETE", path, "", admin, "")
	e.must(404, "DELETE", path, "", admin, "")
}
