package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/store"
)

// The tenant-provisioning surface.
//
// Before this, orgs, projects and keys were created by ONE bootstrap path at
// first start: a single org, a single project, a single key. Onboarding a
// customer meant hand-writing rows into the database. Every operation the store
// needed already existed; nothing exposed them.
//
// These routes are gated on a credential that is deliberately NOT in the
// database (see auth.KindAdmin): a bug that leaks tenant data cannot leak the
// ability to mint tenants, and a database restore cannot resurrect a rotated
// admin key.

// requireAdmin rejects anything that is not the admin principal.
func requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := principal(r)
		if p == nil || p.Kind != auth.KindAdmin {
			// 404, not 403: an org key probing /v1/admin should not learn that
			// the surface exists or that its own credential is the wrong kind.
			writeErr(w, errNotFound("not found"))
			return
		}
		next(w, r)
	}
}

type createOrgReq struct {
	Name string `json:"name"`
}

func (s *Server) handleAdminCreateOrg(w http.ResponseWriter, r *http.Request) {
	var req createOrgReq
	if !readStrict(w, r, &req, `{"name": "..."}`) {
		return
	}
	name, bad := cleanText("name", req.Name, 1, 128)
	if bad != nil {
		writeErr(w, bad)
		return
	}
	org := &store.Org{ID: ids.Org(), Name: name, CreatedAt: time.Now()}
	err := s.audited(r, "org.create", func(tx store.Store, e *store.AuditEntry) error {
		e.TargetType, e.TargetID, e.OrgID = "org", org.ID, org.ID
		e.Detail = auditDetail(map[string]any{"name": name})
		return tx.CreateOrg(r.Context(), org)
	})
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, org)
}

func (s *Server) handleAdminListOrgs(w http.ResponseWriter, r *http.Request) {
	pg, aerr := adminPage(r)
	if aerr != nil {
		writeErr(w, aerr)
		return
	}
	orgs, err := s.store.ListOrgsPage(r.Context(), pg)
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, adminList("orgs", orgs, pg, func(o *store.Org) store.Cursor {
		return store.NewCursor(o.CreatedAt, o.ID)
	}))
}

type createProjectReq struct {
	OrgID        string `json:"org_id"`
	Name         string `json:"name"`
	MaxSandboxes int    `json:"max_sandboxes"`
}

func (s *Server) handleAdminCreateProject(w http.ResponseWriter, r *http.Request) {
	var req createProjectReq
	if !readStrict(w, r, &req, `{"org_id":"...","name":"..."}`) {
		return
	}
	name, bad := cleanText("name", req.Name, 1, 128)
	if bad != nil {
		writeErr(w, bad)
		return
	}
	ceiling := s.cfg.Limits.MaxSandboxesPerProject
	limit := req.MaxSandboxes
	if limit < 0 {
		writeErr(w, errBadRequest("max_sandboxes must not be negative", "omit it for the node's default"))
		return
	}
	if limit == 0 {
		limit = ceiling
	}
	if ceiling > 0 && limit > ceiling {
		writeErr(w, errBadRequest("max_sandboxes exceeds the node limit", "raise limits.max_sandboxes_per_project"))
		return
	}
	p := &store.Project{ID: ids.Project(), OrgID: req.OrgID, Name: name, MaxSandboxes: limit, CreatedAt: time.Now()}
	err := s.audited(r, "project.create", func(tx store.Store, e *store.AuditEntry) error {
		if err := knownOrg(r.Context(), tx, req.OrgID); err != nil {
			return err
		}
		e.TargetType, e.TargetID, e.OrgID = "project", p.ID, p.OrgID
		e.Detail = auditDetail(map[string]any{"name": name, "max_sandboxes": limit})
		return tx.CreateProject(r.Context(), p)
	})
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, p)
}

// knownOrg checks an org id taken from a request body.
func knownOrg(ctx context.Context, st store.Store, id string) error {
	_, err := st.GetOrg(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return errBadRequest("unknown org_id "+id, "create the organisation first")
	}
	return err
}

func (s *Server) handleAdminListProjects(w http.ResponseWriter, r *http.Request) {
	orgID := r.URL.Query().Get("org_id")
	if orgID == "" {
		writeErr(w, errBadRequest("org_id is required", "pass ?org_id=org_..."))
		return
	}
	pg, aerr := adminPage(r)
	if aerr != nil {
		writeErr(w, aerr)
		return
	}
	ps, err := s.store.ListProjectsPage(r.Context(), orgID, pg)
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, adminList("projects", ps, pg, func(p *store.Project) store.Cursor {
		return store.NewCursor(p.CreatedAt, p.ID)
	}))
}

// ---- API keys ----

type createKeyReq struct {
	OrgID     string     `json:"org_id"`
	ProjectID string     `json:"project_id"`
	Label     string     `json:"label"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// handleAdminCreateKey mints an organisation key, or a project key when
// project_id is given.
func (s *Server) handleAdminCreateKey(w http.ResponseWriter, r *http.Request) {
	var req createKeyReq
	if !readStrict(w, r, &req, `{"org_id":"..."}`) {
		return
	}
	s.mintKey(w, r, req)
}

// handleCreateOwnKey lets a tenant mint project keys. Not organisation keys:
// whoever steals one could then create a second that survives its revocation.
func (s *Server) handleCreateOwnKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProjectID string     `json:"project_id"`
		Label     string     `json:"label"`
		ExpiresAt *time.Time `json:"expires_at"`
	}
	if !readStrict(w, r, &req, `{"project_id":"prj_..."}`) {
		return
	}
	if req.ProjectID == "" {
		writeErr(w, errBadRequest("project_id is required", "organisation keys are issued by your operator"))
		return
	}
	if r.Header.Get("Idempotency-Key") == "" {
		writeErr(w, &apiError{Status: 400, Code: "idempotency_key_required",
			Message: "mutating requests require an Idempotency-Key header", Fix: "generate a UUID per logical operation"})
		return
	}
	s.mintKey(w, r, createKeyReq{OrgID: principal(r).OrgID, ProjectID: req.ProjectID, Label: req.Label, ExpiresAt: req.ExpiresAt})
}

// mintKey creates a tenant credential and returns the plaintext EXACTLY ONCE.
// Only the hash is stored, so it cannot be shown again and a database dump does
// not yield usable credentials.
//
// That is also why it does not use the idempotency middleware, which keeps
// response bodies in the database. A repeated request gets an error naming the
// key that the first one created, never a second key.
func (s *Server) mintKey(w http.ResponseWriter, r *http.Request, req createKeyReq) {
	label, bad := cleanText("label", req.Label, 0, 128)
	if bad != nil {
		writeErr(w, bad)
		return
	}
	now := time.Now()
	kind, prefix := "org", "sk"
	if req.ProjectID != "" {
		kind, prefix = "project", "pk"
	}
	plain, err := auth.NewAPIKey(prefix)
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	k := &store.APIKey{
		ID: ids.New("key"), OrgID: req.OrgID, ProjectID: req.ProjectID, Kind: kind,
		KeyHash: auth.HashKey(plain), Label: label, ExpiresAt: req.ExpiresAt, CreatedAt: now,
	}

	claim, ok := s.claimMint(w, r, req)
	if !ok {
		return
	}
	err = s.audited(r, "key.create", func(tx store.Store, e *store.AuditEntry) error {
		// Checked after the claim, so that repeating a request still names the
		// key it created even if that key has expired in the meantime.
		if req.ExpiresAt != nil && !req.ExpiresAt.After(now) {
			return errBadRequest("expires_at is in the past", "omit it for a key that does not expire")
		}
		if err := checkKeyScope(r.Context(), tx, req); err != nil {
			return err
		}
		e.TargetType, e.TargetID, e.OrgID = "key", k.ID, k.OrgID
		e.Detail = auditDetail(map[string]any{"kind": kind, "project_id": k.ProjectID, "label": label, "expires_at": k.ExpiresAt})
		if err := tx.CreateAPIKey(r.Context(), k); err != nil {
			return err
		}
		return claim.finish(r.Context(), tx, k.ID)
	})
	if err != nil {
		// The client may be gone, and an unreleased claim would block its retry.
		if rerr := claim.release(context.WithoutCancel(r.Context()), s.store); rerr != nil {
			s.log.Warn("idempotency claim not released", "path", r.URL.Path, "err", rerr.Error())
		}
		s.writeChangeErr(w, r, err)
		return
	}
	// `key` appears in this response and nowhere else, ever.
	body := map[string]any{
		"id": k.ID, "org_id": k.OrgID, "project_id": k.ProjectID, "kind": k.Kind,
		"label": k.Label, "created_at": k.CreatedAt, "key": plain,
		"warning": "this is the only time the key is shown; store it now",
	}
	if k.ExpiresAt != nil {
		body["expires_at"] = *k.ExpiresAt
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, body)
}

// checkKeyScope makes sure the key's project belongs to its org. A key for
// another org's project would be a cross-tenant credential, so the pair is
// never taken on trust. Both failures read the same: a tenant must not learn
// which project ids exist elsewhere.
func checkKeyScope(ctx context.Context, st store.Store, req createKeyReq) error {
	if err := knownOrg(ctx, st, req.OrgID); err != nil {
		return err
	}
	if req.ProjectID == "" {
		return nil
	}
	proj, err := st.GetProject(ctx, req.ProjectID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if err != nil || proj.OrgID != req.OrgID {
		return errBadRequest("the organisation has no project "+req.ProjectID, "check org_id and project_id")
	}
	return nil
}

// mintClaim is the idempotency claim of one key creation. The zero value stands
// for a request without an Idempotency-Key.
type mintClaim struct{ key, path, token string }

func (c mintClaim) finish(ctx context.Context, tx store.Store, keyID string) error {
	if c.token == "" {
		return nil
	}
	return tx.FinishIdempotency(ctx, c.key, c.path, c.token, http.StatusCreated, keyID)
}

func (c mintClaim) release(ctx context.Context, st store.Store) error {
	if c.token == "" {
		return nil
	}
	return st.ReleaseIdempotency(ctx, c.key, c.path, c.token)
}

// claimMint reserves the request's Idempotency-Key, or answers the request.
func (s *Server) claimMint(w http.ResponseWriter, r *http.Request, req createKeyReq) (mintClaim, bool) {
	idem := r.Header.Get("Idempotency-Key")
	if idem == "" {
		return mintClaim{}, true
	}
	p := principal(r)
	c := mintClaim{key: "mint:" + string(p.Kind) + ":" + p.OrgID + ":" + idem, path: r.URL.Path}
	raw, err := json.Marshal(req)
	if err != nil {
		s.writeChangeErr(w, r, err)
		return c, false
	}
	got, err := s.store.BeginIdempotency(r.Context(), c.key, c.path, auth.HashKey(string(raw)))
	if err != nil {
		s.log.Error("idempotency claim failed", "path", r.URL.Path, "err", err.Error())
		writeErr(w, &apiError{Status: 503, Code: "idempotency_unavailable", Message: "cannot check the Idempotency-Key", Fix: "retry with the same key"})
		return c, false
	}
	switch got.State {
	case store.IdempotencyClaimed:
		c.token = got.Token
		return c, true
	case store.IdempotencyReplay:
		writeErr(w, &apiError{Status: 409, Code: "key_already_created",
			Message: "this request already created key " + got.Record.Body + ", whose secret was shown once and is not stored",
			Fix:     "if the secret was lost, revoke that key and create another with a new Idempotency-Key"})
	case store.IdempotencyKeyReused:
		writeErr(w, &apiError{Status: 422, Code: "idempotency_key_reused",
			Message: "this Idempotency-Key was used for a different request", Fix: "generate a new key per logical operation"})
	default:
		w.Header().Set("Retry-After", "1")
		writeErr(w, &apiError{Status: 409, Code: "idempotency_in_progress",
			Message: "the first request with this Idempotency-Key is still running", Fix: "retry with the same key"})
	}
	return c, false
}

func (s *Server) handleAdminListKeys(w http.ResponseWriter, r *http.Request) {
	orgID := r.URL.Query().Get("org_id")
	if orgID == "" {
		writeErr(w, errBadRequest("org_id is required", "pass ?org_id=org_..."))
		return
	}
	s.listKeys(w, r, orgID)
}

func (s *Server) handleListOwnKeys(w http.ResponseWriter, r *http.Request) {
	s.listKeys(w, r, principal(r).OrgID)
}

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request, orgID string) {
	pg, aerr := adminPage(r)
	if aerr != nil {
		writeErr(w, aerr)
		return
	}
	keys, err := s.store.ListAPIKeysPage(r.Context(), orgID, pg)
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	// store.APIKey tags KeyHash `json:"-"`, so no secret material can leak
	// through this listing even if a key row somehow held plaintext.
	writeJSON(w, http.StatusOK, adminList("keys", keys, pg, func(k *store.APIKey) store.Cursor {
		return store.NewCursor(k.CreatedAt, k.ID)
	}))
}

func (s *Server) handleAdminRevokeKey(w http.ResponseWriter, r *http.Request) {
	s.revokeKey(w, r, func(*store.APIKey) error { return nil })
}

func (s *Server) handleRevokeOwnKey(w http.ResponseWriter, r *http.Request) {
	orgID := principal(r).OrgID
	s.revokeKey(w, r, func(k *store.APIKey) error {
		if k.OrgID != orgID {
			return errNotFound("key " + k.ID)
		}
		// Otherwise a stolen organisation key could lock its owner out.
		if k.Kind != "project" {
			return errForbidden("organisation keys are revoked by your operator")
		}
		return nil
	})
}

// revokeKey revokes the key in the path if allowed says so. An unknown id is a
// 404: an operator who mistypes one must not believe a leaked key is dead.
func (s *Server) revokeKey(w http.ResponseWriter, r *http.Request, allowed func(*store.APIKey) error) {
	id := r.PathValue("id")
	err := s.audited(r, "key.revoke", func(tx store.Store, e *store.AuditEntry) error {
		k, err := tx.GetAPIKey(r.Context(), id)
		if errors.Is(err, store.ErrNotFound) {
			return errNotFound("key " + id)
		}
		if err != nil {
			return err
		}
		if err := allowed(k); err != nil {
			return err
		}
		e.TargetType, e.TargetID, e.OrgID = "key", k.ID, k.OrgID
		e.Detail = auditDetail(map[string]any{"kind": k.Kind, "project_id": k.ProjectID, "already_revoked": k.RevokedAt != nil})
		return tx.RevokeOrgAPIKey(r.Context(), k.OrgID, k.ID, e.Actor)
	})
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type suspendReq struct {
	Suspended *bool  `json:"suspended"`
	Reason    string `json:"reason"`
}

// handleAdminSuspendOrg is the abuse and non-payment lever.
//
// Suspension is a reversible STATE, not a deletion: the audit trail and the
// usage records survive, so a wrongly-suspended tenant can be restored and a
// disputed bill can still be reconstructed. Running sandboxes are stopped too:
// blocking new creations while leaving a miner running would not be a control at
// all. Their disks are kept for a grace period; see reconcile/suspend.go.
func (s *Server) handleAdminSuspendOrg(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req suspendReq
	if !readStrict(w, r, &req, `{"suspended":true,"reason":"..."}`) {
		return
	}
	// Reading {} as "suspended: false" would lift a suspension by accident.
	if req.Suspended == nil {
		writeErr(w, errBadRequest("suspended is required", `send {"suspended":true} or {"suspended":false}`))
		return
	}
	reason, bad := cleanText("reason", req.Reason, 0, 512)
	if bad != nil {
		writeErr(w, bad)
		return
	}
	action := "org.unsuspend"
	if *req.Suspended {
		action = "org.suspend"
	}
	var org *store.Org
	err := s.audited(r, action, func(tx store.Store, e *store.AuditEntry) error {
		e.TargetType, e.TargetID, e.OrgID = "org", id, id
		e.Detail = auditDetail(map[string]any{"reason": reason})
		if err := tx.SetOrgSuspended(r.Context(), id, *req.Suspended, reason); err != nil {
			return orgErr(id, err)
		}
		var err error
		org, err = tx.GetOrg(r.Context(), id)
		return err
	})
	if err != nil {
		s.writeChangeErr(w, r, err)
		return
	}
	s.OrgSuspensionChanged(context.WithoutCancel(r.Context()), id)
	writeJSON(w, http.StatusOK, org)
}

// OrgSuspensionChanged makes a committed change of an org's suspension take
// effect now: its sandboxes are stopped and open preview connections are cut.
// Whoever else suspends orgs on this node should call it as well. Without it the
// reconciler gets there a tick later.
func (s *Server) OrgSuspensionChanged(ctx context.Context, orgID string) {
	if s.sup != nil {
		s.sup.InvalidateOrg(orgID)
	}
	org, err := s.store.GetOrg(ctx, orgID)
	if err == nil && org.SuspendedAt == nil {
		return // nothing to cut
	}
	ids, err := s.store.SandboxIDsForOrgs(ctx, []string{orgID})
	if err != nil {
		s.log.Warn("preview connections of a suspended org not cut at once", "org", orgID, "err", err.Error())
		return
	}
	for _, id := range ids {
		s.routeChanged(id, 0)
	}
}

// orgErr turns "no such row" into a 404 for the org named in the path.
func orgErr(id string, err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return errNotFound("org " + id)
	}
	return err
}
