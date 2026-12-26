package cell

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

// Creating a sandbox exactly once
//
// The cell writes a reservation before it calls the node, and replaces it by the
// sandbox afterwards. If the cell dies in between, or the node's answer is lost,
// the reservation is what remains. It names the node, so nothing is ever sent to
// a second one while the first may still have created the sandbox.
//
//	age < resendWithin   A retry sends the same request to the same node, with
//	                     the same Idempotency-Key. The node keeps a claim for at
//	                     least 60s after it first saw the key (longer if it did
//	                     not crash), so it cannot create a second sandbox.
//	then                 Retries are told to wait.
//	age > settleAfter    The next heartbeat lists what is on the node. Either
//	                     the sandbox is there and is taken over, or it was never
//	                     created and the reservation is dropped. See settle.
const (
	resendWithin = 50 * time.Second
	// createBudget bounds one exchange with a node. A create waits 10s for the
	// machine to start.
	createBudget = 30 * time.Second
	// settleAfter leaves time for a request sent at the last moment, and for the
	// age of the inventory when it arrives.
	settleAfter = resendWithin + createBudget + 20*time.Second

	maxCreateAttempts = 3
)

type createRequest struct {
	TemplateID      string            `json:"template_id"`
	TemplateName    string            `json:"template_name,omitempty"`
	ProjectID       string            `json:"project_id"`
	ExternalUserID  string            `json:"external_user_id"`
	Env             map[string]string `json:"env,omitempty"`
	MemMiB          int               `json:"mem_mib"`
	VCPUs           int               `json:"vcpus"`
	TTLIdleSecs     int               `json:"ttl_idle_secs"`
	TTLAbsoluteSecs int               `json:"ttl_absolute_secs"`
	Isolation       string            `json:"isolation"`
	Region          string            `json:"region,omitempty"`
}

// CreateSandbox handles POST /v1/sandboxes.
func (s *Server) CreateSandbox(w http.ResponseWriter, r *http.Request) {
	s.once(w, r, func(ctx context.Context, body []byte, key, reqHash string) (result, *Error) {
		return s.create(ctx, principal(r), body, hash(key), reqHash)
	})
}

func (s *Server) create(ctx context.Context, p *auth.Principal, body []byte, idemKey, reqHash string) (result, *Error) {
	if done, res, e := s.resumeCreate(ctx, p, body, idemKey, reqHash); done {
		return res, e
	}
	req, tpl, proj, e := s.resolveCreate(ctx, p, body)
	if e != nil {
		return result{}, e
	}
	egress, err := s.st.OrgEgressState(ctx, proj.OrgID, time.Now())
	if err != nil {
		return result{}, s.storeErr("egress usage", err)
	}
	if egress.Exceeded() {
		return result{}, &Error{Status: 402, Code: "egress_quota_exceeded",
			Message: "the organisation has used its egress quota for this month",
			Fix:     "wait for the next calendar month (UTC), or ask your operator to raise the quota"}
	}

	want := Request{
		OrgID: proj.OrgID, ProjectID: proj.ID, ExternalUserID: req.ExternalUserID,
		Region: req.Region, Tier: req.Isolation, TemplateID: tpl.ID, Image: tpl.Image, MemMiB: req.MemMiB,
		IdemKey: idemKey, ReqHash: reqHash, PerUser: s.cfg.Limits.MaxSandboxesPerUser,
		PerProject: s.cfg.Limits.MaxSandboxesPerProject,
		Spec:       link.Fingerprint(proj.ID, tpl.ID, req.ExternalUserID, req.MemMiB, req.VCPUs, req.Env),
	}
	var refusal *Error
	for range maxCreateAttempts {
		start := time.Now()
		placed, node, err := s.reg.Reserve(ctx, want)
		if errors.Is(err, ErrNoCapacity) && refusal != nil {
			return result{}, refusal // says more than "no other node"
		}
		if err != nil {
			return result{}, s.reserveErr(err, want)
		}
		metrics.ObserveStage("cell.create", "placement", time.Since(start))
		res, e, elsewhere := s.createOn(ctx, node, placed, req, tpl, proj, true)
		if !elsewhere {
			return res, e
		}
		s.log.Warn("node refused a sandbox; trying another", "node", node.ID, "code", e.Code, "message", e.Message)
		refusal, want.Skip = e, append(want.Skip, node.ID)
	}
	return result{}, refusal
}

// resumeCreate deals with a request that an earlier attempt has already got
// somewhere with. done is false if there is none and the create starts afresh.
func (s *Server) resumeCreate(ctx context.Context, p *auth.Principal, body []byte, idemKey, reqHash string) (done bool, res result, e *Error) {
	placed, err := s.reg.placementByKey(ctx, idemKey)
	if errors.Is(err, store.ErrNotFound) {
		return false, result{}, nil
	}
	if err != nil {
		return true, result{}, s.storeErr("placement", err)
	}
	age := time.Since(placed.PlacedAt)
	reservation := placed.State == StateReserved
	if !reservation && age > store.IdempotencyReplayWindow || placed.State == StateLost && !ids.ValidSandboxID(placed.SandboxID) {
		// Too old to count as a retry; or it is unknown whether the lost machine
		// had created anything. If it had, settle destroys that.
		if err := s.reg.forgetKey(ctx, idemKey); err != nil {
			return true, result{}, s.storeErr("placement", err)
		}
		return false, result{}, nil
	}
	if placed.ReqHash != reqHash {
		return true, result{}, errKeyReused()
	}
	node, err := s.reg.Node(ctx, placed.NodeID)
	if err != nil {
		return true, result{}, s.storeErr("node", err)
	}
	if !reservation {
		// Created, but the answer was never stored.
		res, e := s.describe(ctx, node, placed)
		return true, res, e
	}
	if age >= resendWithin {
		return true, result{}, errInProgress(int(link.HeartbeatEvery / time.Second))
	}
	req, tpl, proj, e := s.resolveCreate(ctx, p, body)
	if e != nil {
		return true, result{}, e
	}
	res, e, _ = s.createOn(ctx, node, placed, req, tpl, proj, false)
	return true, res, e
}

// createOn asks the node for the sandbox. fresh says that the node has not been
// asked before. elsewhere means that the node has certainly not created it and
// that another one may be tried; the reservation is then gone.
func (s *Server) createOn(ctx context.Context, n *Node, placed *Placement, req *createRequest, tpl *store.Template, proj *store.Project, fresh bool) (res result, e *Error, elsewhere bool) {
	call, cancel := context.WithTimeout(ctx, createBudget)
	defer cancel()
	claims := projectClaims(proj)

	unreachable := func(a nodeAnswer) (result, *Error, bool) {
		s.log.Warn("create not confirmed by the node", "node", n.ID, "reservation", placed.SandboxID, "sent", a.sent,
			"status", a.status, "err", fmt.Sprint(a.err))
		if fresh && !a.sent {
			return s.refused(ctx, placed, errNodeUnavailable(), true)
		}
		return result{}, &Error{Status: 503, Code: "create_pending", RetryAfter: 5,
			Message: "the machine chosen for the sandbox did not confirm it",
			Fix:     "retry with the same Idempotency-Key; no second sandbox is created"}, false
	}

	answer := nodeAnswer{status: http.StatusNotFound}
	body, err := json.Marshal(req)
	if err != nil {
		return result{}, &Error{Status: 500, Code: "internal", Message: "internal error"}, false
	}
	// A node that was reinstalled has lost the templates it was sent, so a 404
	// is worth one more try.
	for _, again := range []bool{false, true} {
		if pushed := s.pushTemplate(call, n, tpl, claims, again); !pushed.ok() {
			if pushed.err != nil {
				pushed.sent = false // not the create
				return unreachable(pushed)
			}
			if !fresh {
				return unreachable(pushed)
			}
			return s.refused(ctx, placed, pushed.apiError(), true)
		}
		answer = s.callNode(call, n, claims, "POST", "/v1/sandboxes", "create-"+placed.SandboxID, body)
		if answer.err != nil || answer.status != http.StatusNotFound {
			break
		}
	}

	switch {
	case answer.ok():
		return s.created(ctx, n, placed, req, answer)
	// A refusal to a repeated request says nothing about the first one: the node
	// may be draining by now, or refuse before it looks at the key.
	case answer.err != nil || !fresh:
		return unreachable(answer)
	}
	refusal := answer.apiError()
	switch {
	// The node could not tell what became of it.
	case refusal.Code == "idempotency_in_progress", refusal.Code == "idempotency_key_reused",
		answer.status >= 500 && !slices.Contains([]string{"node_full", "draining"}, refusal.Code):
		return unreachable(answer)
	// Problems of this node, not of the request.
	case answer.status >= 500, answer.status == http.StatusUnauthorized, answer.status == http.StatusNotFound,
		answer.status == http.StatusTooManyRequests, refusal.Code == "isolation_unavailable":
		return s.refused(ctx, placed, &Error{Status: 503, Code: "no_capacity", RetryAfter: 5,
			Message: "no machine could take the sandbox (" + refusal.Code + ")", Fix: "retry shortly"}, true)
	}
	return s.refused(ctx, placed, refusal, false)
}

// refused ends an attempt that has certainly created nothing.
func (s *Server) refused(ctx context.Context, placed *Placement, e *Error, elsewhere bool) (result, *Error, bool) {
	if err := s.reg.dropReservation(ctx, placed.SandboxID); err != nil {
		// The heartbeat of the node clears it up. Until then its key is taken.
		return result{}, s.storeErr("reservation", err), false
	}
	return result{}, e, elsewhere
}

func (s *Server) created(ctx context.Context, n *Node, placed *Placement, req *createRequest, answer nodeAnswer) (result, *Error, bool) {
	var sb link.Sandbox
	err := json.Unmarshal(answer.body, &sb)
	if err == nil && !ids.ValidSandboxID(sb.ID) {
		err = errors.New("the node returned no sandbox id")
	}
	if err == nil {
		sb.OrgID, sb.ProjectID, sb.TemplateID, sb.ExternalUserID = placed.OrgID, placed.ProjectID, req.TemplateID, req.ExternalUserID
		err = s.adopt(ctx, n, placed, sb)
	}
	if err != nil {
		// The reservation still stands, so a retry or a heartbeat finishes this.
		s.log.Error("sandbox created but not recorded", "node", n.ID, "sandbox", sb.ID, "err", err.Error())
		return result{}, &Error{Status: 503, Code: "create_pending", RetryAfter: 5,
			Message: "the sandbox could not be recorded", Fix: "retry with the same Idempotency-Key"}, false
	}
	return result{answer.status, answer.body}, nil, false
}

// adopt records a sandbox that exists on a node. from is the reservation it came
// from, if any. The row in the store comes first: a placement without one could
// be neither listed nor billed.
func (s *Server) adopt(ctx context.Context, n *Node, from *Placement, sb link.Sandbox) error {
	err := s.st.CreateSandbox(ctx, &store.Sandbox{
		ID: sb.ID, OrgID: sb.OrgID, ProjectID: sb.ProjectID, TemplateID: sb.TemplateID, ExternalUserID: sb.ExternalUserID,
		Desired: "running", State: store.SandboxState(sb.State), Tier: n.Tier, NodeID: n.ID, MemMiB: sb.MemMiB, VCPUs: sb.VCPUs,
		Error: sb.Error, TTLIdleSecs: sb.TTLIdleSecs, TTLAbsoluteSecs: sb.TTLAbsoluteSecs,
		LastActivityMS: sb.CreatedAt.UnixMilli(), CreatedAt: sb.CreatedAt, UpdatedAt: time.Now(),
	})
	if errors.Is(err, store.ErrConflict) {
		// An earlier attempt got this far. A node must not lay claim to a sandbox
		// that is not its own, though.
		var known *store.Sandbox
		known, err = s.st.GetSandbox(ctx, sb.ID)
		if err == nil && (known.NodeID != n.ID || known.OrgID != sb.OrgID || known.ProjectID != sb.ProjectID) {
			err = fmt.Errorf("node %s reports sandbox %s, which belongs elsewhere", n.ID, sb.ID)
		}
	}
	if err != nil {
		return err
	}
	p := Placement{SandboxID: sb.ID, NodeID: n.ID, OrgID: sb.OrgID, ProjectID: sb.ProjectID, ExternalUserID: sb.ExternalUserID,
		MemMiB: sb.MemMiB, State: sb.State, PlacedAt: time.Now()}
	reservation := ""
	if from != nil {
		reservation = from.SandboxID
		p.IdemKey, p.ReqHash, p.Spec, p.PlacedAt = from.IdemKey, from.ReqHash, from.Spec, from.PlacedAt
	}
	return s.reg.confirm(ctx, reservation, p)
}

// describe answers a repeated create whose sandbox exists.
func (s *Server) describe(ctx context.Context, n *Node, p *Placement) (result, *Error) {
	if p.State == StateLost {
		return result{}, errLost(p.SandboxID)
	}
	call, cancel := context.WithTimeout(ctx, createBudget)
	defer cancel()
	claims := auth.CellClaims{OrgID: p.OrgID, ProjectID: p.ProjectID, SandboxID: p.SandboxID, Scopes: []string{"*"}}
	answer := s.callNode(call, n, claims, "GET", "/v1/sandboxes/"+p.SandboxID, "", nil)
	if answer.err != nil || answer.status >= 500 || answer.status == http.StatusUnauthorized {
		return result{}, errNodeUnavailable()
	}
	if !answer.ok() {
		return result{}, answer.apiError()
	}
	return result{http.StatusCreated, answer.body}, nil
}

func projectClaims(proj *store.Project) auth.CellClaims {
	return auth.CellClaims{OrgID: proj.OrgID, ProjectID: proj.ID, MaxSandboxes: proj.MaxSandboxes, Scopes: []string{"*"}}
}

func (s *Server) reserveErr(err error, want Request) *Error {
	var quota *store.QuotaError
	switch {
	case errors.Is(err, ErrNoCapacity):
		return &Error{Status: 503, Code: "no_capacity", RetryAfter: 5,
			Message: fmt.Sprintf("no machine has room for a sandbox with %d MiB and isolation %q", want.MemMiB, want.Tier),
			Fix:     "retry later, request less memory, or choose another isolation tier or region"}
	case errors.Is(err, store.ErrOrgSuspended):
		return errSuspended("")
	case errors.As(err, &quota):
		return &Error{Status: 402, Code: "quota_exceeded", Message: quota.Error()}
	}
	return s.storeErr("project", err)
}

// resolveCreate fills in everything the request leaves open. The node is then
// told explicit values, so that it cannot decide differently from what the
// capacity check assumed, or run the sandbox with less isolation.
func (s *Server) resolveCreate(ctx context.Context, p *auth.Principal, body []byte) (*createRequest, *store.Template, *store.Project, *Error) {
	fail := func(e *Error) (*createRequest, *store.Template, *store.Project, *Error) { return nil, nil, nil, e }
	var req createRequest
	if e := decode(body, &req); e != nil {
		return fail(e)
	}
	proj, e := s.resolveProject(ctx, p, req.ProjectID)
	if e != nil {
		return fail(e)
	}
	if e := s.requireActiveOrg(ctx, proj.OrgID); e != nil {
		return fail(e)
	}
	var tpl *store.Template
	var err error
	switch {
	case req.TemplateID != "":
		tpl, err = s.st.GetTemplate(ctx, req.TemplateID)
	case req.TemplateName != "":
		tpl, err = s.st.GetTemplateByName(ctx, proj.ID, req.TemplateName)
	default:
		return fail(errBadRequest("template_id or template_name required", "list templates via GET /v1/templates"))
	}
	if err != nil {
		return fail(s.storeErr("template", err))
	}
	if tpl.ProjectID != proj.ID {
		return fail(errNotFound("template"))
	}
	req.TemplateID, req.TemplateName, req.ProjectID = tpl.ID, "", proj.ID
	if req.MemMiB == 0 {
		req.MemMiB = tpl.MemMiB
	}
	if req.VCPUs == 0 {
		req.VCPUs = tpl.VCPUs
	}
	if e := s.checkResources(req.MemMiB, req.VCPUs); e != nil {
		return fail(e)
	}
	if req.Isolation == "" {
		req.Isolation = s.cfg.Cell.DefaultIsolation
	}
	if !slices.Contains([]string{"hv", "kernel", "process"}, req.Isolation) {
		return fail(errBadRequest("unknown isolation tier "+req.Isolation, "one of: hv, kernel, process"))
	}
	return &req, tpl, proj, nil
}

func (s *Server) checkResources(memMiB, vcpus int) *Error {
	l := s.cfg.Limits
	switch {
	case memMiB < 1 || vcpus < 1:
		return errBadRequest("mem_mib and vcpus must be at least 1", "")
	case l.MaxMemMiB > 0 && memMiB > l.MaxMemMiB:
		return errBadRequest(fmt.Sprintf("mem_mib %d exceeds the limit of %d", memMiB, l.MaxMemMiB), "request less memory")
	case l.MaxVCPUs > 0 && vcpus > l.MaxVCPUs:
		return errBadRequest(fmt.Sprintf("vcpus %d exceeds the limit of %d", vcpus, l.MaxVCPUs), "request fewer vcpus")
	}
	return nil
}

// resolveProject returns the project a request is about. A project key is pinned
// to its own; an organisation key may leave it out if there is only one.
func (s *Server) resolveProject(ctx context.Context, p *auth.Principal, requested string) (*store.Project, *Error) {
	if p.Kind == auth.KindProject {
		requested = p.ProjectID
	}
	if requested == "" {
		projects, err := s.st.ListProjects(ctx, p.OrgID)
		if err != nil {
			return nil, s.storeErr("project", err)
		}
		if len(projects) == 1 {
			return projects[0], nil
		}
		return nil, errBadRequest("project_id required", "org keys must name the project; project keys are pre-scoped")
	}
	proj, err := s.st.GetProject(ctx, requested)
	if err != nil {
		return nil, s.storeErr("project", err)
	}
	if proj.OrgID != p.OrgID {
		return nil, errNotFound("project")
	}
	return proj, nil
}
