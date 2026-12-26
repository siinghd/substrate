package cell

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/connlimit"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

// directory is what routing a request needs to know. It is an interface so that
// the tenancy rules can be tested without Postgres.
type directory interface {
	Placement(ctx context.Context, sandboxID string) (*Placement, error)
	ExecSandbox(ctx context.Context, execID string) (string, error)
	RecordExec(ctx context.Context, execID, sandboxID string) error
	SetPlacementState(ctx context.Context, sandboxID, state string) error
	Node(ctx context.Context, id string) (*Node, error)
}

// Server answers tenants, nodes and the operator.
type Server struct {
	cfg *config.Config
	log *logging.Logger
	st  store.Store
	reg *Registry
	dir directory
	ca  *link.CA // nil without TLS (development)
	// local answers from the cell's own database. It is the node's API without a
	// node under it, so only routes that need none may be passed to it.
	local http.Handler

	transports transports
	pushed     pushedTemplates

	trusted   []netip.Prefix
	addrLimit *metrics.RateLimiter // failed authentication, per client address
	keyLimit  *metrics.RateLimiter // authenticated requests, per principal
	nodeLimit *metrics.RateLimiter // per node

	// openPreviews counts preview requests being served, by visitor and by sandbox.
	openPreviews connlimit.Counter

	keyUseMu sync.Mutex
	keyUse   map[string]time.Time

	background sync.WaitGroup

	// steadySince is when the lifecycle loop last had reason to distrust what the
	// heartbeat times say.
	steadySince time.Time
	lastSweep   time.Time
	lastRepair  time.Time
	withholding bool // whether the operator has been told

	reportBytes byteBudget
	unclaimed   sync.Map // sandbox ids; see warnUnclaimed
}

func NewServer(cfg *config.Config, log *logging.Logger, st store.Store, reg *Registry, ca *link.CA, local http.Handler) (*Server, error) {
	if ca == nil && !cfg.Cell.AllowPlaintextDev {
		return nil, errors.New("a node CA is required unless cell.allow_plaintext_dev is set")
	}
	if cfg.Cell.NodeSecret == "" {
		return nil, errors.New("SUBSTRATE_NODE_SECRET (or SUBSTRATE_JWT_SECRET) is required")
	}
	trusted, err := metrics.ParsePrefixes(cfg.API.TrustedProxies)
	if err != nil {
		return nil, fmt.Errorf("api.trusted_proxies: %w", err)
	}
	s := &Server{
		cfg: cfg, log: log, st: st, reg: reg, dir: reg, ca: ca, local: local, trusted: trusted,
		addrLimit: metrics.NewRateLimiter(1, 20),
		nodeLimit: metrics.NewRateLimiter(2, 20),
		keyUse:    map[string]time.Time{},
	}
	if rps := cfg.Limits.MaxRateRPS; rps > 0 {
		s.keyLimit = metrics.NewRateLimiter(float64(rps), 2*rps)
	}
	return s, nil
}

// Close waits for requests that go on without their client, and drops the
// connections to the nodes. Call it after the listeners are closed.
func (s *Server) Close(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		s.background.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		s.log.Warn("requests to nodes were still running at shutdown")
	}
	s.FlushKeyUse(ctx)
	s.transports.closeAll()
}

// ---- responses ----

// Error has the shape every error of the API has.
type Error struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Fix     string `json:"fix,omitempty"`
	// RetryAfter is in seconds; 0 means none.
	RetryAfter int `json:"-"`
}

func (e *Error) Error() string { return e.Message }

func errNotFound(what string) *Error {
	return &Error{Status: 404, Code: "not_found", Message: what + " does not exist"}
}

func errBadRequest(msg, fix string) *Error {
	return &Error{Status: 400, Code: "bad_request", Message: msg, Fix: fix}
}

func errUnauthorized(msg string) *Error {
	return &Error{Status: 401, Code: "unauthorized", Message: msg, Fix: "send Authorization: Bearer <key|token>"}
}

func errForbidden(msg string) *Error { return &Error{Status: 403, Code: "forbidden", Message: msg} }

func errNodeUnavailable() *Error {
	return &Error{Status: 503, Code: "node_unavailable", RetryAfter: 15,
		Message: "the machine this sandbox runs on is not responding",
		Fix:     "retry later; the sandbox is declared lost if the machine does not come back"}
}

func errLost(sandboxID string) *Error {
	return &Error{Status: 410, Code: "sandbox_lost",
		Message: "sandbox " + sandboxID + " was lost with the machine it ran on",
		Fix:     "create a new sandbox"}
}

func errDestroyed(sandboxID string) *Error {
	return &Error{Status: 409, Code: "sandbox_destroyed", Message: "sandbox " + sandboxID + " is being or has been destroyed"}
}

// storeErr is for failures of the cell's own database. They are never reported
// as "not found": a client would forget a sandbox that exists.
func (s *Server) storeErr(what string, err error) *Error {
	if errors.Is(err, store.ErrNotFound) {
		return errNotFound(what)
	}
	s.log.Error("database request failed", "what", what, "err", err.Error())
	return &Error{Status: 503, Code: "unavailable", Message: "storage is temporarily unavailable; retry shortly", RetryAfter: 1}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v) // the client is gone
}

func writeErr(w http.ResponseWriter, e *Error) {
	if e.RetryAfter > 0 {
		w.Header().Set("Retry-After", fmt.Sprint(e.RetryAfter))
	}
	writeJSON(w, e.Status, e)
}

const maxJSONBody = 4 << 20

// readJSON decodes a body in full or not at all.
func readJSON(w http.ResponseWriter, r *http.Request, dst any, limit int64) *Error {
	body, e := readBody(w, r, limit)
	if e != nil {
		return e
	}
	return decode(body, dst)
}

func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, *Error) {
	// Without a limit a client that sends a byte a minute holds the connection
	// for ever. Not every ResponseWriter supports it (tests).
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(time.Minute))
	defer rc.SetReadDeadline(time.Time{})
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		return nil, &Error{Status: 413, Code: "body_too_large", Message: fmt.Sprintf("JSON body exceeds %dMiB", limit>>20)}
	}
	if err != nil {
		return nil, errBadRequest("unreadable body", "")
	}
	return body, nil
}

func decode(body []byte, dst any) *Error {
	if len(body) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return errBadRequest("invalid JSON: "+err.Error(), "check the request schema in the API reference")
	}
	return nil
}

func hash(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:])
}

// ---- who is asking ----

type ctxKey struct{}

func principal(r *http.Request) *auth.Principal {
	p, _ := r.Context().Value(ctxKey{}).(*auth.Principal)
	return p
}

// What a sandbox token needs for a route. API keys always pass.
const (
	APIKeyOnly = "(api key only)"
	AnyToken   = "(any token of that sandbox)"
)

// Tenant authenticates a tenant, applies the rate limits and requires scope of
// sandbox tokens. Attempts that fail are limited per address, as the credential
// is a string the caller chose; the rest per principal.
func (s *Server) Tenant(scope string, next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr := metrics.ClientKey(r, s.trusted)
		if !s.addrLimit.Allow(addr) {
			metrics.WriteRateLimited(w)
			return
		}
		p, e := s.authenticate(r)
		if e == nil || e.Status >= 500 {
			s.addrLimit.Refund(addr)
		}
		if e != nil {
			writeErr(w, e)
			return
		}
		if s.keyLimit != nil && !s.keyLimit.Allow(p.Key()) {
			metrics.WriteRateLimited(w)
			return
		}
		if p.Kind == auth.KindSandbox && scope != AnyToken && !p.Can(scope) {
			writeErr(w, errForbidden("token lacks scope "+scope))
			return
		}
		next(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	})
}

func presentedToken(r *http.Request) string {
	if t := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "); t != "" {
		return t
	}
	return r.Header.Get("X-Sandbox-Token")
}

func (s *Server) authenticate(r *http.Request) (*auth.Principal, *Error) {
	token := presentedToken(r)
	switch {
	case token == "":
		return nil, errUnauthorized("missing or invalid credentials")
	case strings.HasPrefix(token, "ak_"):
		if !s.isAdmin(token) {
			return nil, errUnauthorized("missing or invalid credentials")
		}
		return nil, &Error{Status: 403, Code: "tenant_credential_required",
			Message: "this credential does not belong to an organisation", Fix: "use an organisation or project API key"}
	case strings.HasPrefix(token, "sk_"), strings.HasPrefix(token, "pk_"):
		return s.authenticateKey(r.Context(), token)
	default:
		return s.authenticateSandboxToken(r, token)
	}
}

func (s *Server) isAdmin(token string) bool {
	return s.cfg.API.AdminKey != "" && auth.ConstantTimeEqual(token, s.cfg.API.AdminKey)
}

func (s *Server) authenticateKey(ctx context.Context, token string) (*auth.Principal, *Error) {
	key, err := s.st.GetAPIKeyByHash(ctx, auth.HashKey(token))
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, s.storeErr("credentials", err)
	}
	now := time.Now()
	// A key without an organisation could not be confined to anything.
	if err != nil || !key.Active(now) || key.OrgID == "" {
		return nil, errUnauthorized("missing or invalid credentials")
	}
	s.keyUseMu.Lock()
	s.keyUse[key.ID] = now
	s.keyUseMu.Unlock()
	p := &auth.Principal{Kind: auth.KindOrg, OrgID: key.OrgID, ProjectID: key.ProjectID}
	if key.Kind == "project" {
		p.Kind = auth.KindProject
	}
	return p, nil
}

// FlushKeyUse records when keys were last used. Doing that per request would
// cost a write each time.
func (s *Server) FlushKeyUse(ctx context.Context) {
	s.keyUseMu.Lock()
	used := s.keyUse
	s.keyUse = map[string]time.Time{}
	s.keyUseMu.Unlock()
	if len(used) == 0 {
		return
	}
	if err := s.st.TouchAPIKeys(ctx, used); err != nil {
		s.log.Warn("last use of keys not recorded", "err", err.Error())
	}
}

// authenticateSandboxToken accepts a token only on a path about its own sandbox.
func (s *Server) authenticateSandboxToken(r *http.Request, token string) (*auth.Principal, *Error) {
	// Verified before anything is looked up, so that a forged token learns nothing.
	cl, err := auth.ParseSandboxToken(s.cfg.API.JWTSecret, token)
	if err != nil {
		return nil, errUnauthorized(err.Error())
	}
	about, e := s.sandboxOfPath(r)
	if e != nil {
		return nil, e
	}
	if about == "" {
		return nil, errForbidden("sandbox tokens are scoped to one sandbox; pass the sandbox id in the path")
	}
	if about != cl.Subject {
		return nil, errUnauthorized(auth.ErrWrongAudience.Error())
	}
	sb, err := s.st.GetSandbox(r.Context(), about)
	if err != nil {
		return nil, s.storeErr("sandbox", err)
	}
	if sb.TokenEpoch != cl.Epoch {
		return nil, errUnauthorized("this sandbox token has been revoked")
	}
	return &auth.Principal{Kind: auth.KindSandbox, OrgID: sb.OrgID, ProjectID: sb.ProjectID, SandboxID: sb.ID,
		Scopes: cl.Scopes, ExpiresAt: time.Unix(cl.ExpiresAt, 0), TokenEpoch: cl.Epoch}, nil
}

// sandboxOfPath returns the sandbox a path is about, directly or through one of
// its execs, or "".
func (s *Server) sandboxOfPath(r *http.Request) (string, *Error) {
	id := r.PathValue("id")
	switch {
	case strings.HasPrefix(r.URL.Path, "/v1/sandboxes/"):
		return id, nil
	case strings.HasPrefix(r.URL.Path, "/v1/execs/"):
		sandboxID, err := s.dir.ExecSandbox(r.Context(), id)
		if err != nil {
			return "", s.storeErr("exec "+id, err)
		}
		return sandboxID, nil
	}
	return "", nil
}

func (s *Server) requireActiveOrg(ctx context.Context, orgID string) *Error {
	org, err := s.st.GetOrg(ctx, orgID)
	if err != nil {
		return s.storeErr("organisation", err)
	}
	if org.SuspendedAt == nil {
		return nil
	}
	return errSuspended(org.SuspendReason)
}

func errSuspended(reason string) *Error {
	if reason == "" {
		reason = "contact support"
	}
	return &Error{Status: 403, Code: "org_suspended", Message: "this organisation is suspended: " + reason,
		Fix: "resolve the issue with your provider; existing sandboxes have been stopped"}
}

// ---- doing something once ----

const (
	// mutationTimeout bounds work that goes on after its client has gone. It is
	// longer than all attempts of a create together.
	mutationTimeout      = 4 * time.Minute
	idempotencyHeartbeat = 15 * time.Second
	maxIdempotencyKey    = 255
)

// result is a response that can be stored and replayed.
type result struct {
	status int
	body   []byte
}

func jsonResult(status int, v any) result {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // only plain values are passed
	}
	return result{status, b}
}

// once runs a mutation at most once per Idempotency-Key and replays its answer
// for a day. The work does not depend on the client's connection: a client that
// gives up and retries is the very case this exists for. key is the same for
// every retry, and different for every caller; hash is what was asked for.
func (s *Server) once(w http.ResponseWriter, r *http.Request, run func(ctx context.Context, body []byte, key, hash string) (result, *Error)) {
	clientKey := r.Header.Get("Idempotency-Key")
	if clientKey == "" {
		writeErr(w, &Error{Status: 400, Code: "idempotency_key_required",
			Message: "mutating requests require an Idempotency-Key header",
			Fix:     "SDKs set this automatically; generate a UUID per logical operation"})
		return
	}
	if len(clientKey) > maxIdempotencyKey {
		writeErr(w, errBadRequest("Idempotency-Key is too long", "use at most 255 characters, such as a UUID"))
		return
	}
	body, e := readBody(w, r, maxJSONBody)
	if e != nil {
		writeErr(w, e)
		return
	}
	key, reqHash := principal(r).IdempotencyKey()+":"+clientKey, hash(r.Method, r.URL.RequestURI(), string(body))
	claim, err := s.st.BeginIdempotency(r.Context(), key, r.URL.Path, reqHash)
	if err != nil {
		// Running without a claim is how one retry becomes two sandboxes.
		writeErr(w, s.storeErr("the idempotency record", err))
		return
	}
	switch claim.State {
	case store.IdempotencyClaimed:
	case store.IdempotencyReplay:
		metrics.IncIdempotencyReplay()
		w.Header().Set("Idempotent-Replayed", "true")
		writeResult(w, result{claim.Record.Status, []byte(claim.Record.Body)})
		return
	case store.IdempotencyKeyReused:
		writeErr(w, errKeyReused())
		return
	default:
		writeErr(w, errInProgress(1))
		return
	}

	s.background.Add(1)
	defer s.background.Done()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), mutationTimeout)
	defer cancel()
	go s.keepClaim(ctx, cancel, key, r.URL.Path, claim.Token)

	res, e := func() (res result, e *Error) {
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("panic in a mutation", "path", r.URL.Path, "panic", fmt.Sprint(rec))
				e = &Error{Status: 500, Code: "internal", Message: "internal error"}
			}
		}()
		return run(ctx, body, key, reqHash)
	}()

	settle, cancelSettle := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancelSettle()
	if e == nil {
		err = s.st.FinishIdempotency(settle, key, r.URL.Path, claim.Token, res.status, string(res.body))
	} else {
		err = s.st.ReleaseIdempotency(settle, key, r.URL.Path, claim.Token)
	}
	if err != nil {
		s.log.Error("idempotency record not settled", "path", r.URL.Path, "err", err.Error())
	}
	if e != nil {
		writeErr(w, e)
		return
	}
	writeResult(w, res)
}

func writeResult(w http.ResponseWriter, res result) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(res.status)
	w.Write(bytes.TrimSpace(res.body))
}

func errKeyReused() *Error {
	return &Error{Status: 422, Code: "idempotency_key_reused",
		Message: "this Idempotency-Key was already used for a different request",
		Fix:     "generate a new key per logical operation"}
}

func errInProgress(retryAfter int) *Error {
	return &Error{Status: 409, Code: "idempotency_in_progress", RetryAfter: retryAfter,
		Message: "the first request with this Idempotency-Key is still running",
		Fix:     "retry with the same key to get its result"}
}

func (s *Server) keepClaim(ctx context.Context, cancel context.CancelFunc, key, path, token string) {
	t := time.NewTicker(idempotencyHeartbeat)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := s.st.HeartbeatIdempotency(ctx, key, path, token)
		if errors.Is(err, store.ErrConflict) {
			// Somebody else is already running this request.
			s.log.Error("idempotency claim was lost; cancelling the request", "path", path)
			cancel()
			return
		}
		if err != nil && ctx.Err() == nil {
			s.log.Warn("idempotency heartbeat failed", "path", path, "err", err.Error())
		}
	}
}

// Prune forgets where sandboxes were that ended before cutoff.
func (s *Server) Prune(ctx context.Context, cutoff time.Time) (int64, error) {
	return s.reg.Prune(ctx, cutoff)
}
