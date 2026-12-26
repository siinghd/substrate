// Package console is the operator's web page: machines, sandboxes, organisations,
// images, plans and the audit log. It is files that talk to /v1/admin like any
// other client, with the admin key the operator types in. It holds no secret and
// no state of its own.
package console

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed static
var embedded embed.FS

// Types are named here because mime.TypeByExtension also reads the host's tables.
var contentTypes = map[string]string{
	"index.html": "text/html; charset=utf-8",
	"style.css":  "text/css; charset=utf-8",
	"icon.svg":   "image/svg+xml",
	"api.js":     "text/javascript; charset=utf-8",
	"ui.js":      "text/javascript; charset=utf-8",
	"views.js":   "text/javascript; charset=utf-8",
	"app.js":     "text/javascript; charset=utf-8",
}

// Tenants choose many of the texts the page shows. It never treats them as
// markup, and if it ever did, this would keep a script in them from running.
const contentSecurityPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
	"connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// Handler serves the page, and of api only what the page needs. The tenants'
// routes are left out: the console is no second way to them.
func Handler(api http.Handler) http.Handler {
	files, err := fs.Sub(embedded, "static")
	if err != nil {
		panic(err) // the directory is compiled in
	}
	mux := http.NewServeMux()
	mux.Handle("/v1/admin/", api)
	mux.Handle("GET /readyz", api)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(r.URL.Path, "/")
		if name == "" {
			name = "index.html"
		}
		kind, ok := contentTypes[name]
		if !ok {
			http.NotFound(w, r)
			return
		}
		body, err := fs.ReadFile(files, name)
		if err != nil {
			http.Error(w, "the console is incomplete in this build", http.StatusInternalServerError)
			return
		}
		h := w.Header()
		h.Set("Content-Type", kind)
		h.Set("Cache-Control", "no-store") // an upgraded server must not meet an old page
		w.Write(body)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		mux.ServeHTTP(w, r)
	})
}
