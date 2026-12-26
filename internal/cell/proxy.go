package cell

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net/http"
	"net/http/httputil"
	"path"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/metrics"
)

const (
	maxProxyBody = 64 << 20 // the node's own limit

	// How long a node may take to start answering. Pausing a large sandbox
	// writes its memory to disk, which the node allows 10 minutes for.
	readTimeout   = 60 * time.Second
	mutateTimeout = 11 * time.Minute
)

// tokenRecheck is how often a request that goes on for long looks whether its
// sandbox token has been revoked. Tests shorten it.
var tokenRecheck = 15 * time.Second

// passedHeaders are the only ones a node sees from the client. Credentials in
// particular stop here: a node may belong to somebody else.
var passedHeaders = []string{"Accept", "Content-Type", "Last-Event-ID", "Range", "X-Request-Id"}

// Proxy passes a request about an existing sandbox, or one of its execs, to the
// node it is on. wakes marks a GET that starts a paused sandbox.
//
// The node believes whatever the cell asserts, so tenancy is decided here.
func (s *Server) Proxy(wakes bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := principal(r)
		mutates := r.Method != http.MethodGet
		if mutates || wakes {
			if e := s.requireActiveOrg(r.Context(), p.OrgID); e != nil {
				writeErr(w, e)
				return
			}
		}
		placed, e := s.ownPlacement(r, p)
		if e != nil {
			writeErr(w, e)
			return
		}
		target, ok := containedPath(r)
		if !ok {
			writeErr(w, errNotFound("this path"))
			return
		}
		if placed.State == StateLost || placed.State == StateDestroyed {
			s.answerForGone(w, r, placed)
			return
		}
		node, e := s.reachableNode(r.Context(), placed.NodeID)
		if e != nil {
			writeErr(w, e)
			return
		}
		s.forward(w, r, p, placed, node, target)
	}
}

// ownPlacement finds the sandbox of the request, if it is the caller's. Somebody
// else's gets the same answer as one that never existed.
func (s *Server) ownPlacement(r *http.Request, p *auth.Principal) (*Placement, *Error) {
	what := "sandbox " + r.PathValue("id")
	if strings.HasPrefix(r.URL.Path, "/v1/execs/") {
		what = "exec " + r.PathValue("id")
	}
	id, e := s.sandboxOfPath(r)
	if e != nil {
		return nil, e
	}
	// Ids become paths on the node. Reservations have ids of another form and
	// are not addressable.
	if !ids.ValidSandboxID(id) {
		return nil, errNotFound(what)
	}
	placed, err := s.dir.Placement(r.Context(), id)
	if err != nil {
		return nil, s.storeErr(what, err)
	}
	if !mayUse(p, placed) {
		metrics.IncCellCrossTenantDenied()
		return nil, errNotFound(what)
	}
	return placed, nil
}

// mayUse fails closed: a placement without an owner is nobody's.
func mayUse(p *auth.Principal, placed *Placement) bool {
	if p.OrgID == "" || p.OrgID != placed.OrgID {
		return false
	}
	switch p.Kind {
	case auth.KindOrg:
		return true
	case auth.KindProject:
		return p.ProjectID != "" && p.ProjectID == placed.ProjectID
	case auth.KindSandbox:
		return p.SandboxID != "" && p.SandboxID == placed.SandboxID
	}
	return false
}

// containedPath returns the path to request from the node. r.URL.Path is
// decoded, so %2e%2e%2f arrives as "../", which the mux has not seen: it cleans
// the escaped form. Without this check a caller could walk out of its sandbox
// into any route of the node, with the cell's authority.
func containedPath(r *http.Request) (string, bool) {
	kind, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/v1/"), "/")
	base := "/v1/" + kind + "/" + r.PathValue("id")
	cleaned := path.Clean(r.URL.Path)
	if cleaned != base && !strings.HasPrefix(cleaned, base+"/") {
		return "", false
	}
	// A file route must stay one: fs/../exec would be judged by the wrong scope.
	if fs := base + "/fs/"; strings.HasPrefix(r.URL.Path, fs) && !strings.HasPrefix(cleaned+"/", fs) {
		return "", false
	}
	for i := range len(cleaned) {
		if cleaned[i] < 0x20 || cleaned[i] == 0x7f {
			return "", false
		}
	}
	// The slash says that a directory is meant.
	if strings.HasSuffix(r.URL.Path, "/") {
		cleaned += "/"
	}
	return cleaned, true
}

func (s *Server) reachableNode(ctx context.Context, id string) (*Node, *Error) {
	n, err := s.dir.Node(ctx, id)
	if err != nil {
		return nil, s.storeErr("node", err)
	}
	// Waiting for a dead machine to time out would tie up client and cell.
	if n.Status != NodeActive || n.Silent(time.Now(), downAfter) {
		return nil, errNodeUnavailable()
	}
	return n, nil
}

// answerForGone answers for a sandbox that no node has any more.
func (s *Server) answerForGone(w http.ResponseWriter, r *http.Request, placed *Placement) {
	aboutSandbox := r.URL.Path == "/v1/sandboxes/"+placed.SandboxID
	switch {
	case aboutSandbox && r.Method == http.MethodGet:
		s.local.ServeHTTP(w, r) // the record says how it ended
	case aboutSandbox && r.Method == http.MethodDelete:
		writeJSON(w, http.StatusAccepted, map[string]any{"id": placed.SandboxID, "state": StateDestroyed})
	case placed.State == StateLost:
		writeErr(w, errLost(placed.SandboxID))
	default:
		writeErr(w, errDestroyed(placed.SandboxID))
	}
}

// claimsFor confines the request to its sandbox on the node, whatever the
// credential could reach otherwise.
//
// The token epoch is left at 0: tokens are revoked at the cell, which has
// checked it, and the node never learns of it.
func claimsFor(p *auth.Principal, placed *Placement) auth.CellClaims {
	c := auth.CellClaims{OrgID: placed.OrgID, ProjectID: placed.ProjectID, SandboxID: placed.SandboxID, Scopes: []string{"*"}}
	if p.Kind == auth.KindSandbox {
		c.Scopes = p.Scopes
	}
	return c
}

func (s *Server) forward(w http.ResponseWriter, r *http.Request, p *auth.Principal, placed *Placement, node *Node, target string) {
	clientKey := r.Header.Get("Idempotency-Key")
	if len(clientKey) > maxIdempotencyKey {
		writeErr(w, errBadRequest("Idempotency-Key is too long", "use at most 255 characters, such as a UUID"))
		return
	}
	if p.Kind == auth.KindSandbox && len(p.Scopes) == 0 {
		writeErr(w, errForbidden("token has no scopes"))
		return
	}
	assertion, err := s.assert(node, claimsFor(p, placed))
	if err != nil {
		s.log.Error("assertion not signed", "node", node.ID, "err", err.Error())
		writeErr(w, &Error{Status: 500, Code: "internal", Message: "internal error"})
		return
	}

	ctx, cancel := context.WithCancelCause(r.Context())
	defer cancel(nil)
	patience := readTimeout
	if r.Method != http.MethodGet {
		patience = mutateTimeout
	}
	silent := time.AfterFunc(patience, func() { cancel(errSlowNode) })
	defer silent.Stop()
	if p.Kind == auth.KindSandbox {
		go s.endOnRevocation(ctx, cancel, p)
	}

	header := http.Header{}
	for _, h := range passedHeaders {
		if v := r.Header.Get(h); v != "" {
			header.Set(h, v)
		}
	}
	header.Set(auth.CellAssertionHeader, assertion)
	if clientKey != "" {
		// Two callers may pick the same key. The node sees both as the cell.
		header.Set("Idempotency-Key", "c-"+hash(p.IdempotencyKey(), clientKey))
	}

	proxy := httputil.ReverseProxy{
		Transport:     s.transport(node),
		FlushInterval: -1, // streams must arrive as they are produced
		ErrorLog:      stdlog.New(io.Discard, "", 0),
		Rewrite: func(pr *httputil.ProxyRequest) {
			u := s.nodeURL(node, target)
			u.RawQuery = r.URL.RawQuery
			pr.Out.URL, pr.Out.Host, pr.Out.Header = u, "", header
		},
		ModifyResponse: func(resp *http.Response) error {
			silent.Stop()
			return s.afterNode(ctx, r, placed, resp)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			writeErr(w, s.proxyErr(ctx, node, err))
		},
	}
	r = r.WithContext(ctx)
	r.Body = http.MaxBytesReader(w, r.Body, maxProxyBody)
	proxy.ServeHTTP(w, r)
}

var errSlowNode = errors.New("the node did not answer in time")

func (s *Server) proxyErr(ctx context.Context, node *Node, err error) *Error {
	var own *Error
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &own):
		return own
	case errors.As(err, &tooBig):
		return &Error{Status: 413, Code: "body_too_large", Message: "request body exceeds the 64MiB limit",
			Fix: "split the write, or stream it in chunks"}
	case errors.Is(context.Cause(ctx), errSlowNode):
		err = errSlowNode
	case ctx.Err() != nil:
		return errNodeUnavailable() // the client has gone; nobody reads this
	}
	s.log.Warn("request to node failed", "node", node.ID, "err", err.Error())
	return errNodeUnavailable()
}

// afterNode looks at the node's answer before the client gets it.
func (s *Server) afterNode(ctx context.Context, r *http.Request, placed *Placement, resp *http.Response) error {
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		// The caller has been authenticated. What the node rejects is the cell.
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return fmt.Errorf("the node refuses this cell: %s", body)
	case resp.StatusCode/100 == 3:
		return fmt.Errorf("the node answered with a redirect to %q", resp.Header.Get("Location"))
	}
	resp.Header.Del("Set-Cookie") // the API has none; a node must not set any here
	ok := resp.StatusCode/100 == 2
	base := "/v1/sandboxes/" + placed.SandboxID
	switch {
	case ok && r.Method == http.MethodPost && r.URL.Path == base+"/exec":
		return s.recordExec(ctx, placed, resp)
	case ok && r.Method == http.MethodDelete && r.URL.Path == base:
		s.markDestroying(ctx, placed)
	}
	return nil
}

// recordExec makes the exec addressable before the client learns its id.
func (s *Server) recordExec(ctx context.Context, placed *Placement, resp *http.Response) error {
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return err
	}
	resp.Body.Close()
	var out struct {
		ExecID string `json:"exec_id"`
	}
	if err := json.Unmarshal(body, &out); err != nil || !ids.ValidID(out.ExecID, "ex") {
		return errors.New("the node returned no exec id")
	}
	// The command runs, so this must not depend on the client staying.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := s.dir.RecordExec(ctx, out.ExecID, placed.SandboxID); err != nil {
		// A retry with the same key gets the same exec from the node.
		return s.storeErr("exec", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return nil
}

func (s *Server) markDestroying(ctx context.Context, placed *Placement) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	err := s.dir.SetPlacementState(ctx, placed.SandboxID, StateDestroying)
	if err == nil {
		err = s.mirrorState(ctx, placed.SandboxID, StateDestroying, "")
	}
	if err != nil {
		// The next heartbeat brings it.
		s.log.Warn("destroy not recorded yet", "sandbox", placed.SandboxID, "err", err.Error())
	}
}

// endOnRevocation cuts a request short whose token has been revoked or expired.
// If that cannot be found out it is cut too: that costs only a reconnect.
func (s *Server) endOnRevocation(ctx context.Context, cancel context.CancelCauseFunc, p *auth.Principal) {
	t := time.NewTicker(tokenRecheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		sb, err := s.st.GetSandbox(ctx, p.SandboxID)
		if err != nil || sb.TokenEpoch != p.TokenEpoch || time.Now().After(p.ExpiresAt) {
			cancel(errors.New("the token is no longer valid"))
			return
		}
	}
}
