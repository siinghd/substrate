package console

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func get(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	api := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("api " + r.URL.Path)) })
	rec := httptest.NewRecorder()
	Handler(api).ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec
}

func TestServesOnlyThePageAndTheAdminAPI(t *testing.T) {
	for path, want := range map[string]string{
		"/": "<!doctype html>", "/app.js": "import ", "/v1/admin/orgs": "api /v1/admin/orgs", "/readyz": "api /readyz",
	} {
		if rec := get(t, path); rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), want) {
			t.Errorf("%s: %d %.60q", path, rec.Code, rec.Body)
		}
	}
	for _, path := range []string{"/v1/sandboxes", "/v1/keys", "/v1/adminx", "/v1/node/enroll", "/metrics", "/static/", "/static/app.js", "/console.go", "/nope"} {
		if rec := get(t, path); rec.Code != 404 {
			t.Errorf("%s: %d, want 404", path, rec.Code)
		}
	}
	// A path that climbs out of the admin routes is cleaned, not passed on.
	if rec := get(t, "/v1/admin/../sandboxes"); strings.HasPrefix(rec.Body.String(), "api") {
		t.Errorf("climbed out of the admin routes: %q", rec.Body)
	}
}

func TestEveryAnswerIsHardened(t *testing.T) {
	for _, path := range []string{"/", "/app.js", "/nope", "/v1/admin/orgs"} {
		h := get(t, path).Header()
		for name, want := range map[string]string{
			"Content-Security-Policy": "default-src 'none'", "X-Content-Type-Options": "nosniff",
			"X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
		} {
			if !strings.Contains(h.Get(name), want) {
				t.Errorf("%s: %s is %q", path, name, h.Get(name))
			}
		}
		if csp := h.Get("Content-Security-Policy"); strings.Contains(csp, "unsafe") {
			t.Errorf("%s: %s", path, csp)
		}
	}
}

// Tenants choose names, labels and error texts, so nothing on the page may be
// built from markup. The page must also work on a machine without internet.
func TestThePageHasNoMarkupSinksAndNoOutsideResources(t *testing.T) {
	entries, err := fs.ReadDir(embedded, "static")
	if err != nil {
		t.Fatal(err)
	}
	sinks := regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|srcdoc|createContextualFragment|\beval\(|new Function|javascript:`)
	outside := regexp.MustCompile(`(?:https?:)?//[a-z0-9.-]+\.[a-z]{2,}`)
	inline := regexp.MustCompile(`<script>|<style|\sstyle="|\son[a-z]+="`)
	for _, e := range entries {
		if contentTypes[e.Name()] == "" {
			t.Errorf("%s is compiled in but not served", e.Name())
		}
		raw, err := fs.ReadFile(embedded, "static/"+e.Name())
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(raw), "http://www.w3.org/2000/svg", "")
		for what, re := range map[string]*regexp.Regexp{"markup sink": sinks, "outside address": outside, "inline code": inline} {
			if m := re.FindString(text); m != "" {
				t.Errorf("%s: %s %q", e.Name(), what, m)
			}
		}
	}
	for name := range contentTypes {
		if get(t, "/"+name).Code != 200 {
			t.Errorf("%s is listed but missing", name)
		}
	}
}
