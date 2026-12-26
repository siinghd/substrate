package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/reconcile"
	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// authorizeSandboxRecord enforces tenant isolation between the authenticated
// principal and a fetched sandbox. Another tenant's sandbox looks like one that
// does not exist. A kind of principal not named here has no access.
func authorizeSandboxRecord(p *auth.Principal, sb *store.Sandbox) *apiError {
	if p.SandboxID != "" && p.SandboxID != sb.ID {
		return errForbidden("token is scoped to a different sandbox")
	}
	allowed := false
	switch p.Kind {
	case auth.KindSandbox:
		allowed = p.SandboxID == sb.ID
	case auth.KindProject:
		allowed = p.ProjectID != "" && p.ProjectID == sb.ProjectID
	case auth.KindOrg:
		allowed = p.OrgID != "" && p.OrgID == sb.OrgID
	}
	if !allowed {
		return errNotFound("sandbox " + sb.ID)
	}
	return nil
}

// loadSandbox fetches and authorizes.
func (s *Server) loadSandbox(w http.ResponseWriter, r *http.Request) (*store.Sandbox, bool) {
	id := r.PathValue("id")
	sb, err := s.store.GetSandbox(r.Context(), id)
	if err != nil {
		writeErr(w, s.storeErr(r, "sandbox "+id, err))
		return nil, false
	}
	if e := authorizeSandboxRecord(principal(r), sb); e != nil {
		writeErr(w, e)
		return nil, false
	}
	return sb, true
}

// loadUsableSandbox also refuses a sandbox that is on its way out. Without this
// the answer to a late request depended on how far the destruction had got.
func (s *Server) loadUsableSandbox(w http.ResponseWriter, r *http.Request) (*store.Sandbox, bool) {
	sb, ok := s.loadSandbox(w, r)
	if ok && isDestroyed(sb) {
		writeErr(w, errDestroyed(sb.ID))
		return nil, false
	}
	return sb, ok
}

func isDestroyed(sb *store.Sandbox) bool {
	return sb.Desired == store.DesiredDestroyed || sb.State == store.StateDestroying || sb.State == store.StateDestroyed
}

func (s *Server) resolveProject(w http.ResponseWriter, r *http.Request, requested string) (*store.Project, bool) {
	p := principal(r)
	fail := func(e *apiError) (*store.Project, bool) {
		writeErr(w, e)
		return nil, false
	}
	if p.Kind == auth.KindProject && p.ProjectID != "" {
		requested = p.ProjectID
	}
	if requested == "" {
		projects, err := s.store.ListProjects(r.Context(), p.OrgID)
		if err != nil {
			return fail(s.storeErr(r, "project", err))
		}
		if len(projects) == 1 {
			return projects[0], true
		}
		return fail(errBadRequest("project_id required", "org keys must name the project; project keys are pre-scoped"))
	}
	proj, err := s.store.GetProject(r.Context(), requested)
	if err != nil {
		return fail(s.storeErr(r, "project", err))
	}
	if proj.OrgID != p.OrgID {
		return fail(errNotFound("project"))
	}
	return proj, true
}

type createSandboxReq struct {
	TemplateID      string            `json:"template_id"`
	TemplateName    string            `json:"template_name"`
	ProjectID       string            `json:"project_id"`
	ExternalUserID  string            `json:"external_user_id"`
	Env             map[string]string `json:"env"`
	MemMiB          int               `json:"mem_mib"`
	VCPUs           int               `json:"vcpus"`
	TTLIdleSecs     int               `json:"ttl_idle_secs"`
	TTLAbsoluteSecs int               `json:"ttl_absolute_secs"`
	// Isolation is the tier the CALLER asked for. The field was absent
	// entirely, so a request for "hv" was silently dropped and the sandbox came
	// back stamped with whatever tier the node happened to run -- on a
	// KVM-less box, a bare host process. The cell's scheduler already reads
	// this field (internal/cell/proxy.go) and openapi.yaml documents it as
	// "Never silently downgraded (plan §2.4)", so the node was the one link in
	// the chain that ignored it.
	Isolation string `json:"isolation"`
}

// knownTiers is the isolation enum from openapi.yaml.
var knownTiers = map[string]bool{"hv": true, "kernel": true, "process": true}

func (s *Server) handleCreateSandbox(w http.ResponseWriter, r *http.Request) {
	var req createSandboxReq
	if !readJSON(w, r, &req) {
		return
	}
	if s.answerWithClaimed(w, r) {
		return
	}
	proj, ok := s.resolveProject(w, r, req.ProjectID)
	if !ok {
		return
	}
	ctx := r.Context()

	var tpl *store.Template
	var err error
	if req.TemplateID != "" {
		tpl, err = s.store.GetTemplate(ctx, req.TemplateID)
	} else if req.TemplateName != "" {
		tpl, err = s.store.GetTemplateByName(ctx, proj.ID, req.TemplateName)
	} else {
		writeErr(w, errBadRequest("template_id or template_name required", "list templates via GET /v1/templates"))
		return
	}
	if err != nil {
		writeErr(w, s.storeErr(r, "template", err))
		return
	}
	if tpl.ProjectID != proj.ID {
		writeErr(w, errNotFound("template"))
		return
	}
	// Honour or refuse the requested tier -- never quietly substitute one.
	// Handing a caller who asked for hardware virtualisation a shared-kernel
	// host process, with a 201 and no warning, is the failure mode the plan
	// calls out by name.
	if req.Isolation != "" {
		if !knownTiers[req.Isolation] {
			writeErr(w, errBadRequest("unknown isolation tier "+req.Isolation, "one of: hv, kernel, process"))
			return
		}
		if actual := s.driverTier(); req.Isolation != actual {
			writeErr(w, &apiError{
				Status: 409, Code: "isolation_unavailable",
				Message: fmt.Sprintf("this node provides isolation tier %q, not %q", actual, req.Isolation),
				Fix:     "place on a node with the requested tier, or ask for " + actual + " explicitly",
			})
			return
		}
	}
	if len(req.ExternalUserID) > 256 {
		writeErr(w, errBadRequest("external_user_id too long", "keep it under 256 characters"))
		return
	}
	if e := validateEnv(req.Env); e != nil {
		writeErr(w, e)
		return
	}

	// Resource-shaped input needs a ceiling. mem_mib becomes a cgroup memory
	// limit and vcpus a CPU share, and neither had any bound anywhere in the
	// stack: one request could ask for terabytes of memory or thousands of
	// vCPUs, and the node would try to honour it -- on a host packing 2,000
	// sandboxes, that is a denial of service from a single API call.
	if req.MemMiB < 0 || req.VCPUs < 0 || req.TTLAbsoluteSecs < 0 || req.TTLIdleSecs < 0 {
		writeErr(w, errBadRequest("negative resource or ttl value", "all of mem_mib, vcpus and the ttls must be >= 0"))
		return
	}
	mem, vcpus := tpl.MemMiB, tpl.VCPUs
	if req.MemMiB > 0 {
		mem = req.MemMiB
	}
	if req.VCPUs > 0 {
		vcpus = req.VCPUs
	}
	if e := s.validateResources(mem, vcpus); e != nil {
		writeErr(w, e)
		return
	}
	if max := s.cfg.Limits.MaxTTLAbsoluteSecs; max > 0 && req.TTLAbsoluteSecs > max {
		writeErr(w, errBadRequest(fmt.Sprintf("ttl_absolute_secs %d exceeds the limit of %d", req.TTLAbsoluteSecs, max),
			"a sandbox may not pin resources indefinitely"))
		return
	}
	// Same ceiling for the idle ttl. Both are multiplied by time.Second before
	// comparison, and time.Duration is int64 NANOseconds: above ~9.2e9 seconds
	// that wraps negative, which flips the idle check to always-true and pauses
	// the sandbox instantly. Only the tenant's own sandbox suffers, but a value
	// that means the opposite of what was asked for is not a limit, it is a bug.
	if max := s.cfg.Limits.MaxTTLAbsoluteSecs; max > 0 && req.TTLIdleSecs > max {
		writeErr(w, errBadRequest(fmt.Sprintf("ttl_idle_secs %d exceeds the limit of %d", req.TTLIdleSecs, max),
			"an idle ttl longer than the absolute ttl ceiling has no effect"))
		return
	}
	idle := req.TTLIdleSecs
	if idle == 0 {
		idle = s.cfg.Limits.DefaultIdlePauseSecs
	}

	ttl := req.TTLAbsoluteSecs
	if ttl == 0 && s.sup != nil && !s.sup.CanPause() {
		// The idle TTL works by pausing. Where that is impossible, a sandbox
		// without a deadline would hold its memory for ever once its user is gone.
		ttl = s.cfg.Limits.MaxTTLAbsoluteSecs
	}

	now := time.Now()
	sb := &store.Sandbox{
		ID: ids.Sandbox(), OrgID: proj.OrgID, ProjectID: proj.ID,
		TemplateID: tpl.ID, ExternalUserID: req.ExternalUserID,
		Desired: "running", State: store.StateCreating,
		Tier: s.driverTier(), MemMiB: mem, VCPUs: vcpus,
		Env: req.Env, LineageID: "lin_" + sbLineage(),
		TTLIdleSecs: idle, TTLAbsoluteSecs: ttl,
		LastActivityMS: now.UnixMilli(), CreatedAt: now, UpdatedAt: now,
	}
	if e := s.admitSandbox(r, sb); e != nil {
		// The same create may have been admitted since the look at the top.
		if e.Code != codeAlreadyCreated || !s.answerWithClaimed(w, r) {
			writeErr(w, e)
		}
		return
	}
	s.recordEvent(ctx, sb, "created")

	started := make(chan struct{})
	machine := *sb // the supervisor may change its copy while we use ours
	s.spawn(func() {
		defer close(started)
		s.startSandbox(&machine, tpl)
	})
	status := 202
	select {
	case <-started:
		status = 201
	case <-time.After(createWait):
	case <-ctx.Done():
	}
	writeJSON(w, status, sandboxView(s.reload(ctx, sb)))
}

// answerWithClaimed answers a create that already made its sandbox, before this
// process died and could store the response. The reconciler starts that sandbox;
// making another would leave the client with one it does not know about.
func (s *Server) answerWithClaimed(w http.ResponseWriter, r *http.Request) bool {
	id := claimID(r.Context())
	if id == "" {
		return false
	}
	sb, err := store.ClaimedSandbox(r.Context(), s.store, id, time.Now())
	if errors.Is(err, store.ErrNotFound) {
		return false
	}
	if err != nil {
		writeErr(w, s.storeErr(r, "sandbox", err))
		return true
	}
	status := 202
	if sb.State == store.StateRunning {
		status = 201
	}
	writeJSON(w, status, sandboxView(sb))
	return true
}

const codeAlreadyCreated = "already_created"

const (
	// createWait is how long a create waits for the machine before it answers
	// 202 with the sandbox still starting.
	createWait   = 10 * time.Second
	startTimeout = 60 * time.Second
)

// admitSandbox stores the row if every limit allows it.
func (s *Server) admitSandbox(r *http.Request, sb *store.Sandbox) *apiError {
	ctx := r.Context()
	egress, err := s.store.OrgEgressState(ctx, sb.OrgID, time.Now())
	if err != nil {
		return s.storeErr(r, "egress usage", err)
	}
	if egress.Exceeded() {
		return errEgressQuota()
	}

	limits := store.CreateLimits{PerUser: s.cfg.Limits.MaxSandboxesPerUser,
		PerProject: s.cfg.Limits.MaxSandboxesPerProject, NodeMemMiB: s.nodeMemMiB}
	if s.sup != nil {
		if mib := s.sup.SchedulableMiB(); mib > 0 {
			limits.NodeMemMiB = mib
		}
	}
	asserted := principal(r).MaxSandboxes
	err = s.store.Tx(ctx, func(tx store.Store) error {
		if err := tx.CreateSandboxWithinLimits(ctx, sb, limits); err != nil {
			return err
		}
		// The template may have been deleted since it was read. From here on the
		// new row prevents that.
		if _, err := tx.GetTemplate(ctx, sb.TemplateID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errNotFound("template")
			}
			return err
		}
		if id := claimID(ctx); id != "" {
			err := store.ClaimSandbox(ctx, tx, id, sb.ID, time.Now())
			if errors.Is(err, store.ErrConflict) {
				return &apiError{Status: 409, Code: codeAlreadyCreated, Message: "this request has already created a sandbox", Fix: "retry with the same key"}
			}
			if err != nil {
				return err
			}
		}
		if asserted == 0 {
			return nil
		}
		// The quota the control plane named for this tenant. Counted after the
		// insert, which serialises creates per project on both databases.
		n, err := tx.CountSandboxesByProject(ctx, sb.ProjectID)
		if err == nil && n > asserted {
			return &store.QuotaError{Scope: "project", Limit: asserted}
		}
		return err
	})
	var quota *store.QuotaError
	var refused *apiError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &refused):
		return refused
	case errors.Is(err, store.ErrOrgSuspended):
		// Suspended since the route's own check, which can name the reason.
		if e := s.requireActiveOrg(r, sb.OrgID); e != nil {
			return e
		}
		return errSuspended("")
	case errors.As(err, &quota) && quota.Scope == "node":
		return &apiError{Status: 503, Code: "node_full", Message: "this node has no memory left for another sandbox",
			Fix: "retry later, request less memory, or destroy sandboxes you no longer need"}
	case errors.As(err, &quota):
		return errQuota(quota.Error())
	}
	return s.storeErr(r, "project", err)
}

// startSandbox runs detached from the request that created the sandbox.
func (s *Server) startSandbox(sb *store.Sandbox, tpl *store.Template) {
	ctx, cancel := contextWithTimeout(startTimeout)
	defer cancel()
	err := s.sup.EnsureRunning(ctx, sb, tpl, nil)
	if err == nil {
		return
	}
	// The tenant can read the row, so it gets the public message, not the cause.
	// The reconciler keeps trying, and clears the error if it succeeds.
	msg := s.machineErr(sb.ID, "start_failed", "the sandbox could not be started", err).Message
	ctx, cancel = contextWithTimeout(10 * time.Second) // the first one may have run out
	defer cancel()
	state := store.StateError
	err = s.store.TransitionSandbox(ctx, sb.ID, []store.SandboxState{store.StateCreating},
		store.SandboxPatch{State: &state, Error: &msg})
	// Both mean that somebody else has moved the sandbox on.
	if err != nil && !errors.Is(err, store.ErrDestroyed) && !errors.Is(err, store.ErrConflict) {
		s.log.Error("start failure not recorded", "sandbox", sb.ID, "err", err.Error())
	}
}

// reload returns the current row, or sb if it cannot be read. What the caller is
// about to report has happened, so a failed read must not turn it into an error.
func (s *Server) reload(ctx context.Context, sb *store.Sandbox) *store.Sandbox {
	got, err := s.store.GetSandbox(ctx, sb.ID)
	if err != nil {
		s.log.Warn("sandbox not re-read", "sandbox", sb.ID, "err", err.Error())
		return sb
	}
	return got
}

func (s *Server) recordEvent(ctx context.Context, sb *store.Sandbox, kind string) {
	err := s.store.AppendEvent(ctx, &store.Event{ID: ids.Event(), TS: time.Now(),
		OrgID: sb.OrgID, ProjectID: sb.ProjectID, SandboxID: sb.ID, Type: kind})
	if err != nil {
		s.log.Error("event not recorded", "sandbox", sb.ID, "type", kind, "err", err.Error())
	}
}

// validateResources checks the values a machine will get, whether they came from
// the request or from its template.
func (s *Server) validateResources(memMiB, vcpus int) *apiError {
	if memMiB < 1 || vcpus < 1 {
		return errBadRequest("mem_mib and vcpus must be at least 1", "")
	}
	if max := s.cfg.Limits.MaxMemMiB; max > 0 && memMiB > max {
		return errBadRequest(fmt.Sprintf("mem_mib %d exceeds the limit of %d", memMiB, max),
			"request less memory, or ask your operator to raise limits.max_mem_mib")
	}
	if max := s.cfg.Limits.MaxVCPUs; max > 0 && vcpus > max {
		return errBadRequest(fmt.Sprintf("vcpus %d exceeds the limit of %d", vcpus, max),
			"request fewer vcpus, or ask your operator to raise limits.max_vcpus")
	}
	return nil
}

func sbLineage() string { return strings.ToLower(ids.Sandbox()[3:]) }

func (s *Server) driverTier() string {
	if s.sup == nil {
		return "process"
	}
	return s.sup.Tier()
}

func (s *Server) handleGetSandbox(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.loadSandbox(w, r)
	if !ok {
		return
	}
	view := sandboxView(sb) // looking at a sandbox does not count as using it
	if !principal(r).Can("exec") {
		delete(view, "env") // it may hold secrets, and only commands can use it
	}
	if !isDestroyed(sb) {
		ports, err := s.sandboxPorts(r.Context(), sb.ID)
		if err != nil {
			writeErr(w, s.storeErr(r, "ports", err))
			return
		}
		view["ports"] = ports
	}
	writeJSON(w, 200, view)
}

func (s *Server) handleListSandboxes(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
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
	f := store.SandboxFilter{
		State:          q.Get("state"),
		ExternalUserID: q.Get("external_user_id"),
		// Destroyed sandboxes are kept for their history and would soon fill
		// every page.
		ExcludeDestroyed: q.Get("state") == "" && q.Get("include_destroyed") != "true",
		Limit:            limit + 1,
		Cursor:           cursor,
	}
	if f.OrgID, f.ProjectID, e = s.listScope(r, p, q.Get("project_id")); e != nil {
		writeErr(w, e)
		return
	}
	rows, err := s.store.ListSandboxes(r.Context(), f)
	if err != nil {
		writeErr(w, s.storeErr(r, "sandboxes", err))
		return
	}
	rows, next := cutPage(rows, limit, func(sb *store.Sandbox) store.Cursor { return store.NewCursor(sb.CreatedAt, sb.ID) })
	out := make([]map[string]any, 0, len(rows))
	for _, sb := range rows {
		out = append(out, sandboxView(sb))
	}
	writeJSON(w, 200, pageBody("sandboxes", out, next))
}

// listScope returns the tenant a listing is restricted to. The org is always
// set, so no filter can widen a listing past it. A project key is pinned to its
// project; an org key may name one of its own.
func (s *Server) listScope(r *http.Request, p *auth.Principal, requested string) (orgID, projectID string, e *apiError) {
	switch p.Kind {
	case auth.KindProject:
		return p.OrgID, p.ProjectID, nil
	case auth.KindOrg:
	default:
		return "", "", errForbidden("this credential cannot list")
	}
	if requested == "" {
		return p.OrgID, "", nil
	}
	proj, err := s.store.GetProject(r.Context(), requested)
	if err != nil {
		return "", "", s.storeErr(r, "project", err)
	}
	if proj.OrgID != p.OrgID {
		return "", "", errNotFound("project")
	}
	return p.OrgID, proj.ID, nil
}

// handleDestroySandbox answers 202 however often it is called: the caller wants
// the sandbox gone, and it is or will be.
func (s *Server) handleDestroySandbox(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.loadSandbox(w, r)
	if !ok {
		return
	}
	state := store.StateDestroying
	err := s.store.TransitionSandbox(r.Context(), sb.ID, nil, store.SandboxPatch{State: &state})
	if errors.Is(err, store.ErrDestroyed) {
		writeJSON(w, 202, map[string]any{"id": sb.ID, "state": store.StateDestroyed})
		return
	}
	if err != nil {
		writeErr(w, s.storeErr(r, "sandbox "+sb.ID, err))
		return
	}
	s.routeChanged(sb.ID, 0)
	if !isDestroyed(sb) {
		s.recordEvent(r.Context(), sb, "destroying")
	}
	s.spawn(func() {
		ctx, cancel := contextWithTimeout(startTimeout)
		defer cancel()
		if err := s.sup.Destroy(ctx, sb.ID); err != nil {
			// The reconciler retries it.
			s.log.Warn("destroy failed", "sandbox", sb.ID, "err", err.Error())
		}
	})
	writeJSON(w, 202, map[string]any{"id": sb.ID, "state": state})
}

func (s *Server) handlePause(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.loadUsableSandbox(w, r)
	if !ok {
		return
	}
	// Also if it is paused already: the node may be about to wake it.
	if err := s.sup.Pause(r.Context(), sb.ID); err != nil {
		if errors.Is(err, vmm.ErrUnsupported) {
			writeErr(w, &apiError{Status: 409, Code: "pause_unsupported", Message: "this isolation tier cannot pause", Fix: "use the kernel or hv tier, or destroy instead"})
			return
		}
		if errors.Is(err, vmm.ErrNoCapacity) {
			s.log.Warn("no room for a pause image", "sandbox", sb.ID, "err", err.Error())
			writeErr(w, &apiError{Status: 503, Code: "node_full", Message: "this node has no room to save the sandbox's memory; the sandbox runs on", Fix: "retry later"})
			return
		}
		writeErr(w, s.machineErr(sb.ID, "pause_failed", "the sandbox could not be paused", err))
		return
	}
	writeJSON(w, 200, sandboxView(s.reload(r.Context(), sb)))
}

func (s *Server) handleResume(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.loadUsableSandbox(w, r)
	if !ok {
		return
	}
	if err := s.resumeIfNeeded(r.Context(), sb); err != nil {
		writeErr(w, s.machineErr(sb.ID, "resume_failed", "the sandbox could not be resumed", err))
		return
	}
	writeJSON(w, 200, sandboxView(s.reload(r.Context(), sb)))
}

func (s *Server) handleSnapshot(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.loadUsableSandbox(w, r)
	if !ok {
		return
	}
	unsupported := &apiError{Status: 409, Code: "snapshot_unsupported",
		Message: "this isolation tier cannot take snapshots of a running sandbox"}
	if s.snapshots == nil {
		// Machine.Pause is NOT a substitute: it stops the machine, and nothing
		// would remember how to bring its state back.
		writeErr(w, unsupported)
		return
	}
	sn := &store.Snapshot{ID: ids.Snapshot(), SandboxID: sb.ID, Kind: "user", LineageID: sb.LineageID, CreatedAt: time.Now()}
	ref, err := s.snapshots.Snapshot(r.Context(), sb.ID, sn.ID)
	if errors.Is(err, vmm.ErrUnsupported) {
		writeErr(w, unsupported)
		return
	}
	if err != nil {
		writeErr(w, s.machineErr(sb.ID, "snapshot_failed", "the snapshot could not be taken", err))
		return
	}
	sn.Ref = ref
	if err := s.store.CreateSnapshot(r.Context(), sn); err != nil {
		// Without its row nothing refers to the copy, which is as large as the
		// sandbox's memory and disk.
		if rerr := os.RemoveAll(ref); rerr != nil {
			s.log.Warn("could not remove an unrecorded snapshot", "sandbox", sb.ID, "err", rerr.Error())
		}
		writeErr(w, s.storeErr(r, "snapshot", err))
		return
	}
	s.recordEvent(r.Context(), sb, "snapshotted")
	writeJSON(w, 201, map[string]any{"id": sn.ID, "kind": sn.Kind, "lineage": sn.LineageID, "created_at": sn.CreatedAt})
}

// machineErr maps a supervisor or driver failure. The cause goes to the log, not
// to the tenant: it names host paths and commands.
func (s *Server) machineErr(sandboxID, code, msg string, err error) *apiError {
	switch {
	case errors.Is(err, store.ErrDestroyed):
		return errDestroyed(sandboxID)
	case errors.Is(err, store.ErrOrgSuspended):
		return errSuspended("")
	case errors.Is(err, reconcile.ErrEgressQuota):
		return errEgressQuota()
	case errors.Is(err, reconcile.ErrNoCapacity):
		s.log.Warn("no capacity for a sandbox", "sandbox", sandboxID, "err", err.Error())
		return &apiError{Status: 503, Code: "node_full", Message: "this node has no room for the sandbox right now", Fix: "retry later"}
	case errors.Is(err, reconcile.ErrDraining):
		return &apiError{Status: 503, Code: "draining", Message: "this node is shutting down", Fix: "retry shortly"}
	case errors.Is(err, vmm.ErrMachineGone):
		code, msg = "not_running", "the sandbox is not running"
	}
	s.log.Warn(msg, "sandbox", sandboxID, "err", err.Error())
	return &apiError{Status: 409, Code: code, Message: msg}
}

// grantableScopes are what a sandbox token may carry: use of the sandbox, never
// its lifecycle.
var grantableScopes = []string{"exec", "fs", "ports"}

const (
	defaultTokenTTL = 24 * time.Hour
	maxTokenTTL     = 7 * 24 * time.Hour
)

func (s *Server) handleMintToken(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.loadUsableSandbox(w, r)
	if !ok {
		return
	}
	var req struct {
		Scopes  []string `json:"scopes"`
		TTLSecs int64    `json:"ttl_secs"`
	}
	if !readJSON(w, r, &req) {
		return
	}
	p := principal(r)
	scopes := req.Scopes
	if len(scopes) == 0 {
		scopes = grantableScopes
	}
	for _, sc := range scopes {
		if !slices.Contains(grantableScopes, sc) {
			writeErr(w, errBadRequest("scope "+sc+" not grantable to end users", "choose from exec, fs, ports"))
			return
		}
		if !p.Can(sc) {
			writeErr(w, errForbidden("token cannot grant scope "+sc+" which it does not hold"))
			return
		}
	}
	if req.TTLSecs < 0 {
		writeErr(w, errBadRequest("ttl_secs must not be negative", ""))
		return
	}
	ttl := defaultTokenTTL
	if req.TTLSecs > 0 {
		// Compared in seconds: a huge value would wrap time.Duration.
		ttl = time.Duration(min(req.TTLSecs, int64(maxTokenTTL/time.Second))) * time.Second
	}
	expires := time.Now().Add(ttl)
	if p.Kind == auth.KindSandbox {
		// A token that could mint a longer-lived one would never really expire.
		if p.ExpiresAt.IsZero() {
			writeErr(w, errForbidden("this credential cannot mint tokens"))
			return
		}
		if expires.After(p.ExpiresAt) {
			expires = p.ExpiresAt
		}
	}
	epoch := sb.TokenEpoch
	if p.Kind == auth.KindSandbox {
		// If the caller's own token was revoked since it was checked, the row
		// already has the next epoch, and the new token must not survive.
		epoch = p.TokenEpoch
	}
	tok, err := auth.MintSandboxTokenInEpoch(s.cfg.API.JWTSecret, "substrate", sb.ID, epoch, scopes, expires)
	if err != nil {
		s.log.Error("token not minted", "sandbox", sb.ID, "err", err.Error())
		writeErr(w, errInternal(err))
		return
	}
	writeJSON(w, 201, map[string]any{
		"token":      tok,
		"sandbox_id": sb.ID,
		"scopes":     scopes,
		"expires_at": expires.UTC().Truncate(time.Second), // the token has whole seconds
	})
}

// handleRevokeTokens ends every sandbox token of one sandbox, the only way to
// withdraw a leaked one before it expires. API keys and the access tokens of
// exposed ports are not affected.
func (s *Server) handleRevokeTokens(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.loadSandbox(w, r)
	if !ok {
		return
	}
	if err := s.store.RevokeSandboxTokens(r.Context(), sb.ID); err != nil {
		writeErr(w, s.storeErr(r, "sandbox "+sb.ID, err))
		return
	}
	s.recordEvent(r.Context(), sb, "tokens_revoked")
	w.WriteHeader(http.StatusNoContent)
}

// resumeIfNeeded implements implicit resume: any use of a paused sandbox
// restores it; callers just see a slower first response (§3.6).
func (s *Server) resumeIfNeeded(ctx context.Context, sb *store.Sandbox) error {
	if sb.State != store.StatePaused {
		return nil
	}
	tpl, err := s.store.GetTemplate(ctx, sb.TemplateID)
	if err != nil {
		return fmt.Errorf("template of sandbox: %w", err)
	}
	return s.sup.Resume(ctx, sb, tpl, nil)
}

// liveMachine returns the sandbox's machine, resuming it if it was paused.
func (s *Server) liveMachine(w http.ResponseWriter, r *http.Request, sb *store.Sandbox) (vmm.Machine, bool) {
	if err := s.resumeIfNeeded(r.Context(), sb); err != nil {
		writeErr(w, s.machineErr(sb.ID, "not_running", "the sandbox could not be resumed", err))
		return nil, false
	}
	m, live := s.sup.Get(sb.ID)
	if !live {
		writeErr(w, &apiError{Status: 409, Code: "not_running", Message: "sandbox machine not live yet; retry shortly"})
		return nil, false
	}
	s.touch(r.Context(), sb.ID)
	return m, true
}

// touch marks the sandbox as in use, which postpones its idle pause.
func (s *Server) touch(ctx context.Context, id string) {
	if s.activity != nil {
		s.activity.Touch(id)
		return
	}
	if err := s.store.TouchSandbox(ctx, id, time.Now().UnixMilli()); err != nil {
		s.log.Warn("activity not recorded", "sandbox", id, "err", err.Error())
	}
}

func (s *Server) dataDir() string { return s.cfg.Node.DataDir }

func sandboxView(sb *store.Sandbox) map[string]any {
	v := map[string]any{
		"id":               sb.ID,
		"template_id":      sb.TemplateID,
		"external_user_id": sb.ExternalUserID,
		"state":            string(sb.State),
		"isolation":        sb.Tier,
		"mem_mib":          sb.MemMiB,
		"vcpus":            sb.VCPUs,
		"ttl_idle_secs":    sb.TTLIdleSecs,
		"created_at":       sb.CreatedAt,
	}
	if sb.TTLAbsoluteSecs > 0 {
		v["ttl_absolute_secs"] = sb.TTLAbsoluteSecs
	}
	if sb.Error != "" {
		v["error"] = sb.Error
	}
	if sb.StartedAt != nil {
		v["started_at"] = *sb.StartedAt
	}
	if len(sb.Env) > 0 {
		v["env"] = sb.Env
	}
	return v
}
