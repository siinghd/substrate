package cell

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

// Admin admits the operator's key. A tenant's key gets the answer of a route that
// does not exist, as from the admin routes of a node.
func (s *Server) Admin(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr := metrics.ClientKey(r, s.trusted)
		if !s.addrLimit.Allow(addr) {
			metrics.WriteRateLimited(w)
			return
		}
		if token := presentedToken(r); !s.isAdmin(token) {
			e := errUnauthorized("missing or invalid credentials")
			if strings.HasPrefix(token, "sk_") || strings.HasPrefix(token, "pk_") {
				e = errNotFound("this route")
			}
			writeErr(w, e)
			return
		}
		s.addrLimit.Refund(addr)
		next(w, r)
	})
}

func (s *Server) audit(r *http.Request, action, targetType, targetID, orgID string, detail any) *Error {
	b, err := json.Marshal(detail)
	if err == nil {
		err = s.st.AppendAudit(r.Context(), &store.AuditEntry{ID: ids.New("aud"), TS: time.Now(), Actor: "admin", Action: action,
			TargetType: targetType, TargetID: targetID, OrgID: orgID, RequestID: metrics.RequestIDFrom(r.Context()),
			RemoteIP: metrics.ClientAddr(r, s.trusted).String(), Detail: b})
	}
	if err != nil {
		return s.storeErr("audit log", err)
	}
	return nil
}

const (
	defaultTokenTTL = time.Hour
	maxTokenTTL     = 7 * 24 * time.Hour
)

// CreateEnrollToken handles POST /v1/admin/enroll-tokens.
func (s *Server) CreateEnrollToken(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OrgID   string `json:"org_id"`
		Shared  bool   `json:"shared"`
		NodeID  string `json:"node_id"`
		TTLSecs int64  `json:"ttl_secs"`
	}
	if e := readJSON(w, r, &req, maxJSONBody); e != nil {
		writeErr(w, e)
		return
	}
	switch {
	// Asked for explicitly: a customer's machine that joined the shared fleet by
	// an oversight would run other tenants' sandboxes.
	case (req.OrgID != "") == req.Shared:
		writeErr(w, errBadRequest("name either org_id or shared: true",
			"org_id makes a machine of that organisation, which runs only its sandboxes; shared adds one to your own fleet"))
		return
	case req.NodeID != "" && !ids.ValidNodeID(req.NodeID):
		writeErr(w, errBadRequest("node_id is not valid", ""))
		return
	case req.TTLSecs < 0 || req.TTLSecs > int64(maxTokenTTL/time.Second):
		writeErr(w, errBadRequest("ttl_secs must be between 1 and 604800", ""))
		return
	}
	if req.OrgID != "" {
		if _, err := s.st.GetOrg(r.Context(), req.OrgID); err != nil {
			writeErr(w, s.storeErr("org "+req.OrgID, err))
			return
		}
	}
	ttl := defaultTokenTTL
	if req.TTLSecs > 0 {
		ttl = time.Duration(req.TTLSecs) * time.Second
	}
	t, secret, err := s.reg.CreateToken(r.Context(), req.OrgID, req.NodeID, ttl)
	if err != nil {
		writeErr(w, s.storeErr("enrolment token", err))
		return
	}
	if e := s.audit(r, "enroll_token.create", "enroll_token", t.ID, t.OrgID, t); e != nil {
		// A credential nobody can trace must not leave the building.
		if err := s.reg.DeleteToken(r.Context(), t.ID); err != nil {
			s.log.Error("unaudited enrolment token not removed", "id", t.ID, "err", err.Error())
		}
		writeErr(w, e)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		*EnrollToken
		Token string `json:"token"`
	}{t, secret})
}

func (s *Server) ListEnrollTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.reg.Tokens(r.Context())
	if err != nil {
		writeErr(w, s.storeErr("enrolment tokens", err))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": append([]*EnrollToken{}, tokens...)})
}

// DeleteEnrollToken withdraws a token. A node that has already used it stays.
func (s *Server) DeleteEnrollToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.reg.DeleteToken(r.Context(), id); err != nil {
		writeErr(w, s.storeErr("enrolment token "+id, err))
		return
	}
	if e := s.audit(r, "enroll_token.delete", "enroll_token", id, "", nil); e != nil {
		writeErr(w, e)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// adminNode adds what only the operator may see.
type adminNode struct {
	*Node
	APIAddr string `json:"api_addr"`
	// Down: silent for so long that requests for its sandboxes are refused.
	Down bool `json:"down"`
	// Unclaimed are sandboxes from before an upgrade that no project has.
	Unclaimed []string `json:"unclaimed_sandboxes,omitempty"`
}

func (s *Server) AdminListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.reg.Nodes(r.Context())
	if err != nil {
		writeErr(w, s.storeErr("nodes", err))
		return
	}
	unclaimed, err := s.reg.unclaimed(r.Context())
	if err != nil {
		writeErr(w, s.storeErr("nodes", err))
		return
	}
	out := make([]adminNode, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, adminNode{n, n.APIAddr, n.Silent(time.Now(), downAfter), unclaimed[n.ID]})
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": out})
}

// DrainNode handles POST /v1/admin/nodes/{id}/drain. A draining node gets no new
// sandboxes. Those it has stay, because their disks are on it.
func (s *Server) DrainNode(w http.ResponseWriter, r *http.Request) {
	req := struct {
		Draining bool `json:"draining"`
	}{true}
	if e := readJSON(w, r, &req, maxJSONBody); e != nil {
		writeErr(w, e)
		return
	}
	id := r.PathValue("id")
	if err := s.reg.SetDraining(r.Context(), id, req.Draining); err != nil {
		writeErr(w, s.storeErr("node "+id, err))
		return
	}
	if e := s.audit(r, "node.drain", "node", id, "", req); e != nil {
		writeErr(w, e)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "draining": req.Draining})
}

// RemoveNode handles DELETE /v1/admin/nodes/{id}. Its credentials end at once. A
// node that still has sandboxes is only removed with ?force=true, which gives
// them up as lost.
func (s *Server) RemoveNode(w http.ResponseWriter, r *http.Request) {
	ctx, id := r.Context(), r.PathValue("id")
	n, err := s.reg.Node(ctx, id)
	if err == nil && n.Status == NodeRemoved {
		err = store.ErrNotFound
	}
	if err != nil {
		writeErr(w, s.storeErr("node "+id, err))
		return
	}
	force := r.URL.Query().Get("force") == "true"
	// First recorded, then done: the reverse could lose the record.
	if e := s.audit(r, "node.remove", "node", id, n.OrgID, map[string]any{"force": force}); e != nil {
		writeErr(w, e)
		return
	}
	err = s.reg.removeNode(ctx, n, force)
	if errors.Is(err, store.ErrConflict) {
		writeErr(w, &Error{Status: 409, Code: "node_in_use", Message: "the node still has sandboxes",
			Fix: "drain it and wait until they have ended, or pass force=true to give them up as lost"})
		return
	}
	if err == nil {
		err = s.announceLosses(ctx)
	}
	if err != nil {
		writeErr(w, s.storeErr("node "+id, err))
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ListNodes handles GET /v1/nodes: a tenant sees its own machines. The rest of
// the fleet is the operator's business.
func (s *Server) ListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.reg.Nodes(r.Context())
	if err != nil {
		writeErr(w, s.storeErr("nodes", err))
		return
	}
	org, region := principal(r).OrgID, r.URL.Query().Get("region")
	own := []*Node{}
	for _, n := range nodes {
		if n.OrgID != "" && n.OrgID == org && (region == "" || n.Region == region) {
			own = append(own, n)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": own})
}

// ImagesOnNodes answers the image routes, which have no meaning here.
func (s *Server) ImagesOnNodes(w http.ResponseWriter, _ *http.Request) {
	writeErr(w, &Error{Status: 501, Code: "not_on_cell", Message: "images are files on the nodes and are registered there",
		Fix: "send this request, with that node's admin key, to every node that should offer the image"})
}
