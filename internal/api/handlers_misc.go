package api

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/pathguard"
	"github.com/substrate-sh/substrate/internal/store"
)

func (s *Server) handleListTemplates(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, e := pageLimit(q, 100, 500)
	if e != nil {
		writeErr(w, e)
		return
	}
	cursor, e := pageCursor(q)
	if e != nil {
		writeErr(w, e)
		return
	}
	proj, ok := s.resolveProject(w, r, q.Get("project_id"))
	if !ok {
		return
	}
	rows, err := s.store.ListTemplatesPage(r.Context(), proj.ID, store.Page{Limit: limit + 1, Cursor: cursor})
	if err != nil {
		writeErr(w, s.storeErr(r, "templates", err))
		return
	}
	rows, next := cutPage(rows, limit, func(t *store.Template) store.Cursor { return store.NewCursor(t.CreatedAt, t.ID) })
	out := make([]map[string]any, 0, len(rows))
	for _, t := range rows {
		out = append(out, templateView(t))
	}
	writeJSON(w, 200, pageBody("templates", out, next))
}

const (
	defaultTemplateMemMiB = 512
	maxTemplateName       = 128
	maxWarmCmd            = 4096
)

// templateIDPattern keeps ids usable in paths, file names and logs.
var templateIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

func (s *Server) handlePutTemplate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		ProjectID  string `json:"project_id"`
		Image      string `json:"image"`
		RootfsPath string `json:"rootfs_path"`
		KernelPath string `json:"kernel_path"`
		MemMiB     int    `json:"mem_mib"`
		VCPUs      int    `json:"vcpus"`
		WarmCmd    string `json:"warm_cmd"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	// These name files on the HOST, which the node reads as root. No tenant
	// credential may choose them, however harmless the path looks.
	if req.RootfsPath != "" || req.KernelPath != "" {
		writeErr(w, &apiError{Status: 403, Code: "host_path_forbidden",
			Message: "templates cannot name host paths",
			Fix:     `use "image" with the name of an image your operator registered`})
		return
	}
	proj, ok := s.resolveProject(w, r, req.ProjectID)
	if !ok {
		return
	}
	switch {
	case strings.TrimSpace(req.Name) == "" || len(req.Name) > maxTemplateName:
		writeErr(w, errBadRequest(fmt.Sprintf("name must be 1-%d characters", maxTemplateName), ""))
		return
	case req.ID != "" && !templateIDPattern.MatchString(req.ID):
		writeErr(w, errBadRequest("invalid template id", "omit id to have one generated"))
		return
	case len(req.WarmCmd) > maxWarmCmd:
		writeErr(w, errBadRequest(fmt.Sprintf("warm_cmd is longer than %d characters", maxWarmCmd), "put the script into the image"))
		return
	}
	if req.MemMiB == 0 {
		req.MemMiB = defaultTemplateMemMiB
	}
	if req.VCPUs == 0 {
		req.VCPUs = 1
	}
	if e := s.validateResources(req.MemMiB, req.VCPUs); e != nil {
		writeErr(w, e)
		return
	}
	t := &store.Template{
		ID: orNew(req.ID, ids.Template), ProjectID: proj.ID, Name: req.Name, Image: req.Image,
		MemMiB: req.MemMiB, VCPUs: req.VCPUs, WarmCmd: req.WarmCmd,
		CreatedAt: time.Now(),
	}
	if req.Image != "" {
		var e *apiError
		if t.RootfsPath, t.KernelPath, e = s.imagePaths(r, req.Image); e != nil {
			writeErr(w, e)
			return
		}
	}
	if err := s.store.PutTemplate(r.Context(), t); err != nil {
		// A supplied id that belongs to another project is a tenancy refusal,
		// not a server fault: say so instead of returning 500.
		if errors.Is(err, store.ErrConflict) {
			writeErr(w, &apiError{Status: 409, Code: "template_id_taken",
				Message: "that template id belongs to another project",
				Fix:     "omit id to have one generated, or use an id from this project"})
			return
		}
		writeErr(w, s.storeErr(r, "template", err))
		return
	}
	// A changed template must take effect on this node's next sandbox start.
	s.sup.InvalidateTemplate(t.ID)
	writeJSON(w, 201, templateView(t))
}

// handleDeleteTemplate forgets a template, which is what lets the operator delete
// its image. A template of somebody else gets the answer of one that never was.
func (s *Server) handleDeleteTemplate(w http.ResponseWriter, r *http.Request) {
	ctx, id := r.Context(), r.PathValue("id")
	tpl, err := s.store.GetTemplate(ctx, id)
	if err != nil {
		writeErr(w, s.storeErr(r, "template "+id, err))
		return
	}
	proj, err := s.store.GetProject(ctx, tpl.ProjectID)
	if err != nil {
		writeErr(w, s.storeErr(r, "template "+id, err))
		return
	}
	p := principal(r)
	if proj.OrgID != p.OrgID || (p.Kind == auth.KindProject && p.ProjectID != proj.ID) {
		writeErr(w, errNotFound("template "+id))
		return
	}
	err = s.store.DeleteTemplate(ctx, id)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, &apiError{Status: 409, Code: "template_in_use", Message: "sandboxes still use template " + id,
			Fix: "destroy them first; paused and failed ones count too"})
		return
	}
	if err != nil {
		writeErr(w, s.storeErr(r, "template "+id, err))
		return
	}
	s.sup.InvalidateTemplate(id)
	w.WriteHeader(http.StatusNoContent)
}

// imagePaths looks up an operator-registered image and checks that its files are
// still where images may be. The drivers check again when they use them.
func (s *Server) imagePaths(r *http.Request, name string) (rootfs, kernel string, e *apiError) {
	img, err := s.store.GetImageByName(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		return "", "", errBadRequest(fmt.Sprintf("unknown image %q", name), "ask your operator which images are registered")
	}
	if err != nil {
		return "", "", s.storeErr(r, "image", err)
	}
	resolve := func(path string) (string, error) {
		if path == "" {
			return "", nil
		}
		return pathguard.Resolve(path, s.cfg.Driver.TemplateRoots)
	}
	rootfs, err = resolve(img.RootfsPath)
	if err == nil {
		kernel, err = resolve(img.KernelPath)
	}
	if err != nil {
		s.log.Error("image is unusable", "image", name, "err", err.Error())
		return "", "", &apiError{Status: 409, Code: "image_unavailable",
			Message: fmt.Sprintf("image %q is not available on this node", name), Fix: "tell your operator"}
	}
	return rootfs, kernel, nil
}

func orNew(id string, gen func() string) string {
	if id != "" {
		return id
	}
	return gen()
}

func templateView(t *store.Template) map[string]any {
	return map[string]any{
		"id": t.ID, "name": t.Name, "mem_mib": t.MemMiB, "vcpus": t.VCPUs,
		"image": t.Image, "warm_cmd": t.WarmCmd, "created_at": t.CreatedAt,
	}
}

func (s *Server) handleListEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	// The store reads at most 1000 rows, one of which only tells whether there
	// is another page.
	limit, e := pageLimit(q, 200, 999)
	if e != nil {
		writeErr(w, e)
		return
	}
	cursor, e := pageCursor(q)
	if e != nil {
		writeErr(w, e)
		return
	}
	f := store.EventFilter{SandboxID: q.Get("sandbox_id"), Type: q.Get("type"), Limit: limit + 1, Cursor: cursor}
	if f.OrgID, f.ProjectID, e = s.listScope(r, principal(r), q.Get("project_id")); e != nil {
		writeErr(w, e)
		return
	}
	if f.After, e = queryTime(q, "after"); e != nil {
		writeErr(w, e)
		return
	}
	rows, err := s.store.ListEvents(r.Context(), f)
	if err != nil {
		writeErr(w, s.storeErr(r, "events", err))
		return
	}
	// The cursor comes from the rows as stored: a page may be all internal
	// events and still have more after it.
	rows, next := cutPage(rows, limit, func(ev *store.Event) store.Cursor { return store.NewCursor(ev.TS, ev.ID) })
	out := make([]map[string]any, 0, len(rows))
	for _, ev := range rows {
		// Internal observability spans (stage timings) stay server-side:
		// they are diagnostics, not customer-facing ledger entries.
		if strings.HasPrefix(ev.Type, "stage.") || strings.Contains(ev.Type, ".stage.") {
			continue
		}
		out = append(out, map[string]any{
			"id": ev.ID, "ts": ev.TS, "type": ev.Type,
			"sandbox_id": ev.SandboxID, "data": jsonRaw(ev.Data),
		})
	}
	writeJSON(w, 200, pageBody("events", out, next))
}

func (s *Server) handleUsage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.UsageFilter{GroupBy: q.Get("group_by")}
	var e *apiError
	if f.OrgID, f.ProjectID, e = s.listScope(r, principal(r), q.Get("project_id")); e != nil {
		writeErr(w, e)
		return
	}
	if f.From, e = queryTime(q, "from"); e != nil {
		writeErr(w, e)
		return
	}
	if f.To, e = queryTime(q, "to"); e != nil {
		writeErr(w, e)
		return
	}
	if f.To.IsZero() {
		// The window excludes its end, so this includes what was just recorded.
		f.To = time.Now().Add(time.Millisecond)
	}
	retained, err := s.store.UsageRetainedSince(r.Context())
	if err != nil {
		writeErr(w, s.storeErr(r, "usage", err))
		return
	}
	// Without bounds this would aggregate the whole ledger on a request path. So
	// it covers one billing period by default and a quarter at most; the
	// response names the window, so a default is never mistaken for "all time".
	if f.From.IsZero() {
		f.From = f.To.Add(-defaultUsageWindow)
		if f.From.Before(retained) && retained.Before(f.To) {
			f.From = retained
		}
	}
	if f.To.Before(f.From) {
		writeErr(w, errBadRequest("to is before from", "pass millisecond timestamps"))
		return
	}
	if f.To.Sub(f.From) > maxUsageWindow {
		writeErr(w, &apiError{Status: 400, Code: "window_too_wide",
			Message: "usage window exceeds 92 days",
			Fix:     "request narrower windows and sum them client-side"})
		return
	}
	if f.From.Before(retained) {
		// Answering would report too little without saying so.
		writeErr(w, &apiError{Status: 400, Code: "period_not_retained",
			Message: "usage before " + retained.UTC().Format(time.RFC3339) + " is no longer stored",
			Fix:     "start the window later"})
		return
	}
	limit, e := pageLimit(q, defaultUsageLimit, maxUsageLimit)
	if e != nil {
		writeErr(w, e)
		return
	}
	f.Limit = limit + 1
	// Both names carry the last group of the previous page; "after" is the older.
	if f.After = q.Get("cursor"); f.After == "" {
		f.After = q.Get("after")
	}
	rows, err := s.store.UsageRollup(r.Context(), f)
	if err != nil {
		writeErr(w, s.storeErr(r, "usage", err))
		return
	}
	next := ""
	if len(rows) > limit {
		if rows[limit-1].Group == "" {
			// Usage without an end user sorts first under an empty name, which
			// cannot be a cursor. Only possible with limit=1.
			limit++
		}
		rows = rows[:limit]
		next = rows[limit-1].Group
	}
	resp := map[string]any{
		"group_by": f.GroupBy,
		"rows":     rows,
		"from":     f.From.UnixMilli(),
		"to":       f.To.UnixMilli(),
	}
	// A truncated bill has to say so.
	if next != "" {
		resp["next_cursor"] = next
	}
	writeJSON(w, 200, resp)
}

const (
	// defaultUsageWindow is one billing period.
	defaultUsageWindow = 30 * 24 * time.Hour
	maxUsageWindow     = 92 * 24 * time.Hour
	defaultUsageLimit  = 1000
	maxUsageLimit      = 10000
)

// queryTime reads a millisecond timestamp; absent means the zero time.
func queryTime(q url.Values, name string) (time.Time, *apiError) {
	ms, e := queryInt(q, name, 0)
	if e != nil {
		return time.Time{}, errBadRequest(name+" must be a millisecond timestamp", "")
	}
	if q.Get(name) == "" {
		return time.Time{}, nil
	}
	return time.UnixMilli(ms), nil
}

func jsonRaw(b []byte) any {
	var v any
	jsonUnmarshal(b, &v)
	return v
}
