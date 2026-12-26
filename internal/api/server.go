// Package api serves the public v1 REST surface (plan §6.1): REST/JSON with
// SSE for streams, mandatory Idempotency-Key on mutations for API-key
// principals, and sandbox-scoped JWT auth for end-user agents.
package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"path/filepath"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/connlimit"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/reconcile"
	"github.com/substrate-sh/substrate/internal/store"
)

type Server struct {
	cfg   *config.Config
	log   *logging.Logger
	store store.Store
	sup   *reconcile.Supervisor

	// Nil if the supervisor lacks the capability.
	snapshots snapshotter
	activity  toucher

	cellAuth *auth.CellVerifier

	trustedProxies []netip.Prefix
	addrLimit      *metrics.RateLimiter // failed authentication, per client address
	keyLimit       *metrics.RateLimiter // authenticated requests, per principal; nil = unlimited
	keyUse         keyUse

	// nodeMemMiB is the memory that may be promised to sandboxes, 0 for no limit.
	// It applies only while the supervisor has no capacity set.
	nodeMemMiB int
	fsBytes    *byteBudget
	bodies     bodySpool
	streams    connlimit.Counter // open output streams, per principal

	execMu    sync.Mutex
	execs     map[string]*liveExec
	execWaits *execWaiter
	execLogs  execLogs

	// routeChanged is never nil; see SetRouteChangeHook.
	routeChanged func(sandboxID string, port int)

	background atomic.Int64 // running goroutines started by spawn

	health healthState
}

// These are the parts of the supervisor that only some builds of it have.
type (
	snapshotter interface {
		// Snapshot leaves the sandbox running if it was, and returns
		// vmm.ErrUnsupported on tiers that cannot do that.
		Snapshot(ctx context.Context, sandboxID, snapshotID string) (ref string, err error)
	}
	toucher interface{ Touch(sandboxID string) }
)

func NewServer(cfg *config.Config, log *logging.Logger, st store.Store, sup *reconcile.Supervisor) *Server {
	s := &Server{
		cfg: cfg, log: log, store: st, sup: sup,
		cellAuth:   auth.NewCellVerifier(cfg.Node.ID),
		addrLimit:  metrics.NewRateLimiter(defaultRateRPS, 2*defaultRateRPS),
		nodeMemMiB: sandboxMemoryMiB(cfg, log),
		fsBytes:    sharedBudget(maxInflightFsBytes),
		execs:      map[string]*liveExec{},
		execWaits:  newExecWaiter(),

		routeChanged: func(string, int) {},
	}
	s.execLogs = execLogs{dir: func() string { return filepath.Join(s.dataDir(), "execs") }, minFree: minFreeDiskBytes}
	s.bodies = bodySpool{dir: func() string { return filepath.Join(s.dataDir(), "spool") }, minFree: minFreeDiskBytes,
		mem: sharedBudget(maxSpoolMemBytes), disk: sharedBudget(maxSpoolDiskBytes)}
	if rps := cfg.Limits.MaxRateRPS; rps > 0 {
		s.keyLimit = metrics.NewRateLimiter(float64(rps), 2*rps)
	}
	var err error
	if s.trustedProxies, err = metrics.ParsePrefixes(cfg.API.TrustedProxies); err != nil {
		// Trusting nobody is the safe reading. Config validation reports it too.
		log.Error("api.trusted_proxies ignored", "err", err.Error())
	}
	if sup != nil {
		s.snapshots, _ = any(sup).(snapshotter)
		s.activity, _ = any(sup).(toucher)
	}
	return s
}

const defaultRateRPS = 50

// SetRouteChangeHook has f called after a change to where a preview URL leads is
// committed: a port was exposed again or closed, or the sandbox is being
// destroyed or belongs to an organisation that was just suspended. Port 0 means
// all ports. The gateway uses it to drop cached routes and open connections. Set
// it at wiring time; f runs in the request, so it must be quick.
//
// What the supervisor does by itself, such as an idle pause, is reported by its
// own hook.
func (s *Server) SetRouteChangeHook(f func(sandboxID string, port int)) {
	if f == nil {
		f = func(string, int) {}
	}
	s.routeChanged = f
}

// SetCellAssertionSecret installs the secret this node was issued at enrolment.
// Until then every request that carries a cell assertion is refused.
func (s *Server) SetCellAssertionSecret(secret string) { s.cellAuth.SetSecret(secret) }

// MetricsHandler serves the metrics. It is not part of Routes: tenants must not
// read the node's activity.
func (s *Server) MetricsHandler() http.Handler { return promhttp.Handler() }

// spawn runs fn in the background and lets Wait see it.
func (s *Server) spawn(fn func()) {
	s.background.Add(1)
	go func() {
		defer s.background.Add(-1)
		fn()
	}()
}

// Wait blocks until background work (starts, destroys, recording how execs
// ended) is done or ctx ends, and records when API keys were last used. Call it
// at shutdown after the supervisor has stopped the machines, and before closing
// the store.
func (s *Server) Wait(ctx context.Context) error {
	s.flushKeyUse(ctx)
	t := time.NewTicker(10 * time.Millisecond)
	defer t.Stop()
	for s.background.Load() > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

// ---- errors ----

type apiError struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Fix     string `json:"fix,omitempty"`
}

func (e *apiError) Error() string { return e.Message }

func errNotFound(what string) *apiError {
	return &apiError{Status: 404, Code: "not_found", Message: what + " does not exist"}
}
func errBadRequest(msg, fix string) *apiError {
	return &apiError{Status: 400, Code: "bad_request", Message: msg, Fix: fix}
}
func errUnauthorized() *apiError {
	return &apiError{Status: 401, Code: "unauthorized", Message: "missing or invalid credentials", Fix: "send Authorization: Bearer <key|token>"}
}
func errForbidden(why string) *apiError {
	return &apiError{Status: 403, Code: "forbidden", Message: why}
}
func errQuota(msg string) *apiError {
	return &apiError{Status: 402, Code: "quota_exceeded", Message: msg}
}

func errEgressQuota() *apiError {
	return &apiError{Status: 402, Code: "egress_quota_exceeded",
		Message: "the organisation has used its egress quota for this month",
		Fix:     "wait for the next calendar month (UTC), or ask your operator to raise the quota"}
}

func errInternal(err error) *apiError {
	return &apiError{Status: 500, Code: "internal", Message: "internal error"}
}

func errUnavailable(what string) *apiError {
	return &apiError{Status: 503, Code: "unavailable", Message: what + " is temporarily unavailable; retry shortly"}
}

func errDestroyed(id string) *apiError {
	return &apiError{Status: 409, Code: "sandbox_destroyed", Message: "sandbox " + id + " is being or has been destroyed"}
}

// storeErr maps a store failure and logs the ones the caller cannot act on. A
// failing store is 503, not 500 or 404: the request may well work if retried,
// and "not found" would tell a client to forget something that exists.
func (s *Server) storeErr(r *http.Request, what string, err error) *apiError {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return errNotFound(what)
	case errors.Is(err, store.ErrDestroyed):
		return errDestroyed(r.PathValue("id"))
	}
	s.log.Error("store request failed", "path", r.URL.Path, "what", what, "err", err.Error())
	return errUnavailable("storage")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, e *apiError) {
	if e.Status == http.StatusServiceUnavailable && w.Header().Get("Retry-After") == "" {
		w.Header().Set("Retry-After", "1")
	}
	writeJSON(w, e.Status, e)
}

// maxJSONBody bounds a JSON request body. Reading exactly this many bytes and
// then parsing would silently truncate an over-large document into a confusing
// syntax error; read one byte past the limit so oversize is reported as 413.
const maxJSONBody = 4 << 20

func readJSON[T any](w http.ResponseWriter, r *http.Request, dst *T) bool {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxJSONBody+1))
	if err != nil {
		writeErr(w, errBadRequest("unreadable body", ""))
		return false
	}
	if len(body) > maxJSONBody {
		writeErr(w, &apiError{Status: 413, Code: "body_too_large",
			Message: "JSON body exceeds 4MiB",
			Fix:     "send large payloads through the fs endpoints, not the JSON body"})
		return false
	}
	if len(body) == 0 {
		return true
	}
	// Postgres cannot store NUL and SQLite would store a different string.
	if containsNUL(body) {
		writeErr(w, errBadRequest("text must not contain NUL characters", ""))
		return false
	}
	if err := json.Unmarshal(body, dst); err != nil {
		writeErr(w, errBadRequest("invalid JSON: "+err.Error(), "check the request schema in the API reference"))
		return false
	}
	return true
}

// containsNUL looks for the JSON escape of NUL. The backslash itself may be
// escaped, as in a shell command that prints one: then it is ordinary text.
func containsNUL(body []byte) bool {
	for {
		i := bytes.Index(body, []byte(`\u0000`))
		if i < 0 {
			return false
		}
		backslashes := 1
		for backslashes <= i && body[i-backslashes] == '\\' {
			backslashes++
		}
		if backslashes%2 == 1 {
			return true
		}
		body = body[i+1:]
	}
}

// ---- middleware ----

func (s *Server) recoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				if rec == http.ErrAbortHandler {
					panic(rec) // net/http's own way to drop a connection
				}
				s.log.Error("panic in handler", "path", r.URL.Path, "panic", fmt.Sprint(rec), "stack", string(debug.Stack()))
				writeErr(w, errInternal(errors.New("panic")))
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// ---- routes ----

// What a sandbox token needs for a route. API keys always pass.
const (
	apiKeyOnly = "(api key only)"
	anyToken   = "(any token of that sandbox)"
)

// tenantRoute is one tenant-facing route. Every route has to state its scope;
// TestEveryRouteRequiresItsScope lists them all.
type tenantRoute struct {
	pattern string
	scope   string // a scope name, apiKeyOnly or anyToken
	// wakes marks a GET that starts a paused sandbox. A suspended organisation
	// may read its records but not start work.
	wakes bool
	// file marks the route whose body is a file rather than JSON.
	file    bool
	handler http.HandlerFunc
}

func (s *Server) tenantRoutes() []tenantRoute {
	return []tenantRoute{
		{pattern: "POST /v1/sandboxes", scope: apiKeyOnly, handler: s.handleCreateSandbox},
		{pattern: "GET /v1/sandboxes", scope: apiKeyOnly, handler: s.handleListSandboxes},
		{pattern: "GET /v1/sandboxes/{id}", scope: anyToken, handler: s.handleGetSandbox},
		{pattern: "DELETE /v1/sandboxes/{id}", scope: "destroy", handler: s.handleDestroySandbox},

		{pattern: "POST /v1/sandboxes/{id}/exec", scope: "exec", handler: s.handleExec},
		{pattern: "POST /v1/sandboxes/{id}/pause", scope: "lifecycle", handler: s.handlePause},
		{pattern: "POST /v1/sandboxes/{id}/resume", scope: "lifecycle", handler: s.handleResume},
		{pattern: "POST /v1/sandboxes/{id}/snapshots", scope: "lifecycle", handler: s.handleSnapshot},

		{pattern: "GET /v1/execs/{id}", scope: "exec", handler: s.handleGetExec},
		{pattern: "GET /v1/execs/{id}/stream", scope: "exec", handler: s.handleExecStream},
		{pattern: "POST /v1/execs/{id}/stdin", scope: "exec", handler: s.handleExecStdin},
		{pattern: "DELETE /v1/execs/{id}", scope: "exec", handler: s.handleExecKill},

		{pattern: "GET /v1/sandboxes/{id}/fs/{path...}", scope: "fs", wakes: true, handler: s.handleFsRead},
		{pattern: "PUT /v1/sandboxes/{id}/fs/{path...}", scope: "fs", file: true, handler: s.handleFsWrite},
		{pattern: "DELETE /v1/sandboxes/{id}/fs/{path...}", scope: "fs", handler: s.handleFsDelete},

		{pattern: "POST /v1/sandboxes/{id}/ports", scope: "ports", handler: s.handleExposePort},
		{pattern: "DELETE /v1/sandboxes/{id}/ports/{port}", scope: "ports", handler: s.handleClosePort},

		// The handler lets a token grant only scopes it holds.
		{pattern: "POST /v1/sandboxes/{id}/tokens", scope: anyToken, handler: s.handleMintToken},
		{pattern: "DELETE /v1/sandboxes/{id}/tokens", scope: apiKeyOnly, handler: s.handleRevokeTokens},

		{pattern: "GET /v1/templates", scope: apiKeyOnly, handler: s.handleListTemplates},
		{pattern: "POST /v1/templates", scope: apiKeyOnly, handler: s.handlePutTemplate},
		{pattern: "DELETE /v1/templates/{id}", scope: apiKeyOnly, handler: s.handleDeleteTemplate},

		{pattern: "GET /v1/events", scope: apiKeyOnly, handler: s.handleListEvents},
		{pattern: "GET /v1/usage", scope: apiKeyOnly, handler: s.handleUsage},
		{pattern: "GET /v1/usage/invoice", scope: apiKeyOnly, handler: s.handleInvoice},
	}
}

// guard applies the checks every tenant route shares.
func (s *Server) guard(rt tenantRoute) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := principal(r)
		if p.OrgID == "" {
			// The admin key provisions tenants; it is not a way into their
			// sandboxes. It also has no org to scope a query by.
			writeErr(w, &apiError{Status: 403, Code: "tenant_credential_required",
				Message: "this credential does not belong to an organisation",
				Fix:     "use an organisation or project API key"})
			return
		}
		if p.Kind == auth.KindSandbox && rt.scope != anyToken && !p.Can(rt.scope) {
			writeErr(w, errForbidden("token lacks scope "+rt.scope))
			return
		}
		mutates := r.Method != http.MethodGet && r.Method != http.MethodHead
		if mutates || rt.wakes {
			if e := s.requireActiveOrg(r, p.OrgID); e != nil {
				writeErr(w, e)
				return
			}
		}
		if !mutates {
			rt.handler(w, r)
			return
		}
		r.Body = paceBody(w, r.Body)
		if !rt.file {
			s.idempotent(w, r, rt.handler)
			return
		}
		// Before the body: nobody may upload into a sandbox they cannot use.
		if _, ok := s.loadUsableSandbox(w, r); !ok {
			return
		}
		s.idempotentUpTo(maxRequestBody, w, r, rt.handler)
	}
}

// requireActiveOrg refuses a suspended organisation. An organisation whose state
// cannot be read is refused too: suspension is the abuse lever.
func (s *Server) requireActiveOrg(r *http.Request, orgID string) *apiError {
	org, err := s.store.GetOrg(r.Context(), orgID)
	if err != nil {
		return s.storeErr(r, "organisation", err)
	}
	if org.SuspendedAt == nil {
		return nil
	}
	return errSuspended(org.SuspendReason)
}

func errSuspended(reason string) *apiError {
	if reason == "" {
		reason = "contact support"
	}
	return &apiError{Status: 403, Code: "org_suspended",
		Message: "this organisation is suspended: " + reason,
		Fix:     "resolve the issue with your provider; existing sandboxes have been stopped"}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	s.registerHealthRoutes(mux)
	s.registerAdminRoutes(mux)

	for _, rt := range s.tenantRoutes() {
		mux.Handle(rt.pattern, s.authMiddleware(s.guard(rt)))
	}

	return s.recoverMiddleware(mux)
}
