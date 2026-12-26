package cell

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/store"
)

type templateRequest struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	ProjectID  string `json:"project_id"`
	Image      string `json:"image"`
	RootfsPath string `json:"rootfs_path,omitempty"`
	KernelPath string `json:"kernel_path,omitempty"`
	MemMiB     int    `json:"mem_mib"`
	VCPUs      int    `json:"vcpus"`
	WarmCmd    string `json:"warm_cmd"`
}

const (
	maxTemplateName       = 128
	maxWarmCmd            = 4096
	defaultTemplateMemMiB = 512
)

var templateIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// PutTemplate handles POST /v1/templates. The cell keeps the template and sends
// it to a node when a sandbox needs it there.
func (s *Server) PutTemplate(w http.ResponseWriter, r *http.Request) {
	if e := s.requireActiveOrg(r.Context(), principal(r).OrgID); e != nil {
		writeErr(w, e)
		return
	}
	s.once(w, r, func(ctx context.Context, body []byte, _, _ string) (result, *Error) {
		return s.putTemplate(ctx, principal(r), body)
	})
}

func (s *Server) putTemplate(ctx context.Context, p *auth.Principal, body []byte) (result, *Error) {
	var req templateRequest
	if e := decode(body, &req); e != nil {
		return result{}, e
	}
	// These name files on the host, which the node reads as root.
	if req.RootfsPath != "" || req.KernelPath != "" {
		return result{}, &Error{Status: 403, Code: "host_path_forbidden", Message: "templates cannot name host paths",
			Fix: `use "image" with the name of an image your operator registered`}
	}
	proj, e := s.resolveProject(ctx, p, req.ProjectID)
	if e != nil {
		return result{}, e
	}
	switch {
	case strings.TrimSpace(req.Name) == "" || len(req.Name) > maxTemplateName:
		return result{}, errBadRequest(fmt.Sprintf("name must be 1-%d characters", maxTemplateName), "")
	case req.ID != "" && !templateIDPattern.MatchString(req.ID):
		return result{}, errBadRequest("invalid template id", "omit id to have one generated")
	case len(req.WarmCmd) > maxWarmCmd:
		return result{}, errBadRequest(fmt.Sprintf("warm_cmd is longer than %d characters", maxWarmCmd), "put the script into the image")
	}
	if req.MemMiB == 0 {
		req.MemMiB = defaultTemplateMemMiB
	}
	if req.VCPUs == 0 {
		req.VCPUs = 1
	}
	if e := s.checkResources(req.MemMiB, req.VCPUs); e != nil {
		return result{}, e
	}
	if e := s.checkImage(ctx, proj.OrgID, req.Image); e != nil {
		return result{}, e
	}
	if req.ID == "" {
		req.ID = ids.Template()
	}
	t := &store.Template{ID: req.ID, ProjectID: proj.ID, Name: req.Name, Image: req.Image,
		MemMiB: req.MemMiB, VCPUs: req.VCPUs, WarmCmd: req.WarmCmd, CreatedAt: time.Now()}
	if err := s.st.PutTemplate(ctx, t); errors.Is(err, store.ErrConflict) {
		return result{}, &Error{Status: 409, Code: "template_id_taken", Message: "that template id belongs to another project",
			Fix: "omit id to have one generated, or use an id from this project"}
	} else if err != nil {
		return result{}, s.storeErr("template", err)
	}
	return jsonResult(201, map[string]any{"id": t.ID, "name": t.Name, "mem_mib": t.MemMiB, "vcpus": t.VCPUs,
		"image": t.Image, "warm_cmd": t.WarmCmd, "created_at": t.CreatedAt}), nil
}

// DeleteTemplate handles DELETE /v1/templates/{id}.
func (s *Server) DeleteTemplate(w http.ResponseWriter, r *http.Request) {
	if e := s.requireActiveOrg(r.Context(), principal(r).OrgID); e != nil {
		writeErr(w, e)
		return
	}
	s.once(w, r, func(ctx context.Context, _ []byte, _, _ string) (result, *Error) {
		return s.deleteTemplate(ctx, principal(r), r.PathValue("id"))
	})
}

// deleteTemplate also removes the copies on the nodes, as each of them would
// stop the operator of that node from deleting the image. The cell's own record
// goes last, so that a request that failed half way can be repeated.
func (s *Server) deleteTemplate(ctx context.Context, p *auth.Principal, id string) (result, *Error) {
	what := "template " + id
	tpl, err := s.st.GetTemplate(ctx, id)
	if err != nil {
		return result{}, s.storeErr(what, err)
	}
	proj, err := s.st.GetProject(ctx, tpl.ProjectID)
	if err != nil {
		return result{}, s.storeErr(what, err)
	}
	if proj.OrgID != p.OrgID || (p.Kind == auth.KindProject && p.ProjectID != proj.ID) {
		return result{}, errNotFound(what)
	}
	if e := s.deleteTemplateOnNodes(ctx, proj, id); e != nil {
		return result{}, e
	}
	err = s.st.DeleteTemplate(ctx, id)
	if errors.Is(err, store.ErrConflict) {
		return result{}, errTemplateInUse(id)
	}
	if err != nil {
		return result{}, s.storeErr(what, err)
	}
	return result{status: http.StatusNoContent}, nil
}

func errTemplateInUse(id string) *Error {
	return &Error{Status: 409, Code: "template_in_use", Message: "sandboxes still use template " + id,
		Fix: "destroy them first; paused and failed ones count too"}
}

const (
	templateDeleteTimeout = 15 * time.Second
	templateDeleteCalls   = 16 // at a time
)

func (s *Server) deleteTemplateOnNodes(ctx context.Context, proj *store.Project, id string) *Error {
	nodes, err := s.reg.Nodes(ctx)
	if err != nil {
		return s.storeErr("nodes", err)
	}
	ctx, cancel := context.WithTimeout(ctx, templateDeleteTimeout)
	defer cancel()
	failures := make([]*Error, len(nodes))
	slots := make(chan struct{}, templateDeleteCalls)
	var wg sync.WaitGroup
	for i, n := range nodes {
		if n.OrgID != "" && n.OrgID != proj.OrgID {
			continue // never sent this organisation's templates
		}
		if n.Status != NodeActive || n.Silent(time.Now(), downAfter) {
			// One dead machine must not keep tenants from deleting anything.
			s.log.Warn("template may remain on a node that does not answer", "node", n.ID, "template", id)
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			failures[i] = s.deleteTemplateOnNode(ctx, n, proj, id)
		}()
	}
	wg.Wait()
	var failed *Error
	for _, e := range failures {
		// "In use" is the tenant's to resolve, so it wins over a passing failure.
		if e != nil && (failed == nil || e.Status == http.StatusConflict) {
			failed = e
		}
	}
	return failed
}

func (s *Server) deleteTemplateOnNode(ctx context.Context, n *Node, proj *store.Project, id string) *Error {
	answer := s.callNode(ctx, n, projectClaims(proj), "DELETE", "/v1/templates/"+id, ids.Idempotency(), nil)
	if answer.ok() {
		return nil
	}
	if answer.err == nil {
		switch refusal := answer.apiError(); refusal.Code {
		case "not_found":
			return nil
		case "template_in_use":
			return errTemplateInUse(id)
		}
	}
	s.log.Warn("template not deleted on a node", "node", n.ID, "template", id, "status", answer.status, "err", fmt.Sprint(answer.err))
	return &Error{Status: 503, Code: "node_unavailable", RetryAfter: 5,
		Message: "a machine that may have the template did not confirm its deletion", Fix: "retry shortly"}
}

// checkImage requires that some node the organisation may use has the image.
// Images are files on the nodes, where the operator registers them.
func (s *Server) checkImage(ctx context.Context, orgID, image string) *Error {
	if image == "" {
		return nil
	}
	nodes, err := s.reg.Nodes(ctx)
	if err != nil {
		return s.storeErr("nodes", err)
	}
	now := time.Now()
	for _, n := range nodes {
		if eligible(n, orgID, image, now) {
			return nil
		}
	}
	return errBadRequest(fmt.Sprintf("unknown image %q", image), "ask your operator which images are registered")
}

// pushedTemplates remembers what each node was sent, because the node starts a
// template afresh whenever it is told about it.
type pushedTemplates struct {
	mu   sync.Mutex
	sent map[string]string // node and template id -> content
}

func (s *Server) pushTemplate(ctx context.Context, n *Node, t *store.Template, claims auth.CellClaims, force bool) nodeAnswer {
	body, err := json.Marshal(templateRequest{ID: t.ID, Name: t.Name, ProjectID: t.ProjectID, Image: t.Image,
		MemMiB: t.MemMiB, VCPUs: t.VCPUs, WarmCmd: t.WarmCmd})
	if err != nil {
		return nodeAnswer{err: err}
	}
	slot, content := fmt.Sprintf("%s/%d/%s", n.ID, n.Epoch, t.ID), hash(string(body))
	s.pushed.mu.Lock()
	known := s.pushed.sent[slot] == content
	s.pushed.mu.Unlock()
	if known && !force {
		return nodeAnswer{status: http.StatusOK}
	}
	answer := s.callNode(ctx, n, claims, "POST", "/v1/templates", ids.Idempotency(), body)
	if answer.ok() {
		s.pushed.mu.Lock()
		if s.pushed.sent == nil || len(s.pushed.sent) > 100_000 { // forgetting only costs another push
			s.pushed.sent = map[string]string{}
		}
		s.pushed.sent[slot] = content
		s.pushed.mu.Unlock()
	}
	return answer
}
