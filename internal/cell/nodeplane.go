package cell

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

// EnrollNode handles POST /v1/node/enroll: a machine shows an enrolment token
// and gets a node's identity.
func (s *Server) EnrollNode(w http.ResponseWriter, r *http.Request) {
	addr := metrics.ClientKey(r, s.trusted)
	if !s.addrLimit.Allow(addr) {
		metrics.WriteRateLimited(w)
		return
	}
	var req link.EnrollRequest
	if e := readJSON(w, r, &req, maxJSONBody); e != nil {
		writeErr(w, e)
		return
	}
	resp, e := s.enroll(r.Context(), req)
	if e != nil {
		s.log.Warn("enrolment refused", "node", req.NodeID, "from", addr, "code", e.Code, "reason", e.Message)
		writeErr(w, e)
		return
	}
	s.addrLimit.Refund(addr) // a rack of machines may share an address
	s.log.Info("node enrolled", "node", resp.NodeID, "api_addr", req.APIAddr, "epoch", resp.Epoch)
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) enroll(ctx context.Context, req link.EnrollRequest) (*link.EnrollResponse, *Error) {
	key, err := link.KeyHash(req.CSR)
	if err != nil {
		return nil, errBadRequest("csr: "+err.Error(), "")
	}
	m := Machine{NodeID: req.NodeID, Name: req.Name, Region: req.Region, Tier: req.Tier, APIAddr: req.APIAddr,
		Version: req.Version, KeyHash: key}
	switch {
	case !ids.ValidNodeID(m.NodeID):
		return nil, errBadRequest("node_id is not valid", "leave node.id empty to have one generated")
	case !validTier(m.Tier):
		return nil, errBadRequest("unknown isolation tier", "")
	case m.Region == "" || len(m.Region) > 64 || len(m.Name) > 256 || len(m.Version) > maxVersion:
		return nil, errBadRequest("region, name or version is missing or too long", "")
	}
	if err := validateNodeAddr(m.APIAddr); err != nil {
		return nil, errBadRequest("api_addr: "+err.Error(), "set node.advertise_addr to the address the cell reaches this node on")
	}
	// The token comes before the connection below: only somebody with a valid one
	// may make the cell connect anywhere.
	if err := s.reg.CheckToken(ctx, req.Token, m); err != nil {
		return nil, s.enrollErr(err)
	}
	if err := dialNode(ctx, m.APIAddr); err != nil {
		return nil, &Error{Status: 422, Code: "node_unreachable",
			Message: "the cell cannot connect to " + m.APIAddr + ": " + err.Error(),
			Fix: "the cell opens connections to its nodes; machines behind NAT or a firewall are not supported yet. " +
				"Open the port to the cell, or correct node.advertise_addr. The token has not been used up"}
	}
	node, err := s.reg.Enroll(ctx, req.Token, m)
	if err != nil {
		return nil, s.enrollErr(err)
	}
	resp := &link.EnrollResponse{NodeID: node.ID, Secret: s.nodeSecret(node), Epoch: node.Epoch}
	if s.ca != nil {
		resp.CA = string(s.ca.PEM)
		if resp.Certificate, err = s.ca.IssueNode(req.CSR, node.ID, node.Epoch, certifiedAddr(node)); err != nil {
			s.log.Error("certificate not issued", "node", node.ID, "err", err.Error())
			return nil, &Error{Status: 500, Code: "internal", Message: "the certificate could not be issued"}
		}
	}
	return resp, nil
}

// certifiedAddr is the address that goes into the node's certificate: none for a
// customer's machine, which could claim any. See link.CA.IssueNode.
func certifiedAddr(n *Node) string {
	if n.OrgID != "" {
		return ""
	}
	return n.APIAddr
}

func dialNode(ctx context.Context, addr string) error {
	c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return c.Close()
}

func (s *Server) enrollErr(err error) *Error {
	switch {
	case errors.Is(err, ErrBadToken):
		return &Error{Status: 401, Code: "enroll_token_invalid", Message: err.Error(),
			Fix: "ask the operator of the cell for a new token (POST /v1/admin/enroll-tokens)"}
	case errors.Is(err, ErrTokenNode):
		return &Error{Status: 403, Code: "enroll_token_node", Message: err.Error()}
	case errors.Is(err, ErrNodeTaken), errors.Is(err, ErrOwnerChange):
		return &Error{Status: 409, Code: "node_id_taken", Message: err.Error()}
	}
	return s.storeErr("node", err)
}

const (
	// maxNodeMessage has room for the inventory of a node with some 50,000 sandboxes.
	maxNodeMessage = 32 << 20
	// A customer's machine is under the customer's control. This is enough for
	// 5,000 sandboxes on it.
	maxOwnedNodeMessage = 4 << 20
)

func messageLimit(n *Node) int64 {
	if n.OrgID != "" {
		return maxOwnedNodeMessage
	}
	return maxNodeMessage
}

type nodeHandler func(w http.ResponseWriter, r *http.Request, n *Node)

// FromNode admits requests of an enrolled node. The token proves that it holds
// the node's secret. Where the cell terminates TLS itself, the node must show
// its certificate as well.
func (s *Server) FromNode(next nodeHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr := metrics.ClientKey(r, s.trusted)
		if !s.addrLimit.Allow(addr) {
			metrics.WriteRateLimited(w)
			return
		}
		n, e := s.authenticateNode(r)
		if e == nil || e.Status >= 500 {
			s.addrLimit.Refund(addr)
		}
		if e != nil {
			writeErr(w, e)
			return
		}
		if !s.nodeLimit.Allow(n.ID) {
			metrics.WriteRateLimited(w)
			return
		}
		next(w, r, n)
	})
}

func (s *Server) authenticateNode(r *http.Request) (*Node, *Error) {
	refuse := func(why string) (*Node, *Error) {
		return nil, &Error{Status: 401, Code: "node_unauthorized", Message: why,
			Fix: "enrol the machine again with a token issued for its node id"}
	}
	id := r.Header.Get(link.NodeHeader)
	if !ids.ValidNodeID(id) {
		return refuse("no valid node id")
	}
	n, err := s.reg.Node(r.Context(), id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, s.storeErr("node", err)
	}
	if err != nil || n.Status == NodeRemoved {
		return refuse("this node is not enrolled")
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if err := link.VerifyNodeToken(s.nodeSecret(n), n.ID, token); err != nil {
		return refuse("node credentials: " + err.Error() + "; check the clock too")
	}
	if s.ca != nil && r.TLS != nil {
		if err := link.VerifyPeer(*r.TLS, s.ca.Pool, x509.ExtKeyUsageClientAuth, link.NodeURI(n.ID, n.Epoch)); err != nil {
			return refuse("node certificate: " + err.Error())
		}
	}
	return n, nil
}

// RenewNode handles POST /v1/node/renew: a fresh certificate for the same node.
func (s *Server) RenewNode(w http.ResponseWriter, r *http.Request, n *Node) {
	var req link.RenewRequest
	if e := readJSON(w, r, &req, maxJSONBody); e != nil {
		writeErr(w, e)
		return
	}
	if s.ca == nil {
		writeErr(w, &Error{Status: 409, Code: "no_tls", Message: "this cell runs without TLS"})
		return
	}
	cert, err := s.ca.IssueNode(req.CSR, n.ID, n.Epoch, certifiedAddr(n))
	if err != nil {
		writeErr(w, errBadRequest("csr: "+err.Error(), ""))
		return
	}
	writeJSON(w, http.StatusOK, link.RenewResponse{Certificate: cert})
}

// NodeHeartbeat handles POST /v1/node/heartbeat.
func (s *Server) NodeHeartbeat(w http.ResponseWriter, r *http.Request, n *Node) {
	var hb link.Heartbeat
	if e := readJSON(w, r, &hb, messageLimit(n)); e != nil {
		writeErr(w, e)
		return
	}
	if err := validateNodeAddr(hb.APIAddr); err != nil {
		writeErr(w, errBadRequest("api_addr: "+err.Error(), "correct node.advertise_addr"))
		return
	}
	if !validTier(hb.Tier) {
		writeErr(w, errBadRequest("unknown isolation tier", ""))
		return
	}
	if cut := trimHeartbeat(&hb); cut > 0 {
		s.log.Warn("a heartbeat lists more than the cell keeps; the rest is ignored", "node", n.ID, "ignored", cut)
	}
	reply := link.HeartbeatReply{}
	// Before the node counts as active: one that comes back after having been
	// declared lost must first learn what to destroy.
	if hb.Sandboxes != nil {
		destroy, err := s.reconcile(r.Context(), n, hb.Sandboxes, time.Now())
		if err != nil {
			writeErr(w, s.storeErr("inventory", err))
			return
		}
		reply.Destroy = destroy
	}
	suspended, err := s.reg.suspendedOrgs(r.Context(), n, hb.Orgs)
	if err != nil {
		writeErr(w, s.storeErr("organisations", err))
		return
	}
	reply.Suspended = suspended
	if err := s.reg.heartbeat(r.Context(), n, hb, time.Now()); err != nil {
		writeErr(w, s.storeErr("node", err))
		return
	}
	if n.Status == NodeLost {
		s.log.Warn("a node that had been declared lost is back", "node", n.ID, "to_destroy", len(reply.Destroy))
	}
	writeJSON(w, http.StatusOK, reply)
}

func validTier(t string) bool { return t == "hv" || t == "kernel" || t == "process" }

const (
	maxVersion = 128
	// maxListed bounds the templates and images of one node, and maxListedName
	// the length of each. They are stored, and read for every create.
	maxListed     = 4096
	maxListedName = 128
	maxErrorText  = 4 << 10
)

// trimHeartbeat cuts a heartbeat down to what the cell is prepared to store, and
// returns how many list entries it left out. Refusing it instead would have a
// node with many templates declared lost.
func trimHeartbeat(hb *link.Heartbeat) (cut int) {
	trim := func(list []string) []string {
		kept := make([]string, 0, min(len(list), maxListed))
		for _, name := range list {
			if name != "" && len(name) <= maxListedName && len(kept) < maxListed {
				kept = append(kept, name)
			}
		}
		cut += len(list) - len(kept)
		return kept
	}
	hb.Templates, hb.Images = trim(hb.Templates), trim(hb.Images)
	hb.Version = cutText(hb.Version, maxVersion)
	for i := range hb.Sandboxes {
		hb.Sandboxes[i].Error = cutText(hb.Sandboxes[i].Error, maxErrorText)
	}
	return cut
}

func cutText(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}

func (r *Registry) heartbeat(ctx context.Context, n *Node, hb link.Heartbeat, now time.Time) error {
	// The epoch keeps the last words of a replaced machine out.
	return r.updateOne(ctx, `UPDATE nodes SET status = 'active', api_addr = $3, tier = $4, version = $5, mem_total_mib = $6,
 mem_alloc_mib = $7, mem_available_mib = $8, live_sandboxes = $9, snapshot_cache = $10, images = $11, last_heartbeat_ms = $12,
 usage_through = GREATEST(usage_through, $13)
WHERE id = $1 AND credential_epoch = $2 AND status <> 'removed'`,
		n.ID, n.Epoch, hb.APIAddr, hb.Tier, hb.Version, hb.MemTotalMiB, hb.MemAllocMiB, hb.MemAvailableMiB, hb.LiveSandboxes,
		jsonList(hb.Templates), jsonList(hb.Images), now.UnixMilli(), min(hb.UsageThrough, now.UnixMilli()))
}

// suspendedOrgs returns those of the organisations that are suspended, with the
// reason. A node hears only about its owner, or, in the shared fleet, about
// those that the cell has placed there.
func (r *Registry) suspendedOrgs(ctx context.Context, n *Node, among []string) (map[string]string, error) {
	type org struct{ id, reason string }
	rows, err := r.db.QueryContext(ctx, `SELECT id, suspend_reason FROM orgs WHERE suspended_at > 0
 AND CASE WHEN $1 <> '' THEN id = $1 ELSE EXISTS (SELECT 1 FROM placements p WHERE p.org_id = orgs.id AND p.node_id = $2) END`,
		n.OrgID, n.ID)
	all, err := collect(rows, err, func(row scanner) (org, error) {
		var o org
		err := row.Scan(&o.id, &o.reason)
		return o, err
	})
	if err != nil {
		return nil, err
	}
	asked := make(map[string]bool, len(among))
	for _, id := range among {
		asked[id] = true
	}
	out := map[string]string{}
	for _, o := range all {
		if asked[o.id] {
			out[o.id] = o.reason
		}
	}
	return out, nil
}
