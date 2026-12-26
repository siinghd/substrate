package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

type ctxKey string

const principalKey ctxKey = "principal"

func principal(r *http.Request) *auth.Principal {
	p, _ := r.Context().Value(principalKey).(*auth.Principal)
	return p
}

// authMiddleware identifies the caller and applies the rate limits.
//
// Before authentication the caller is only an address, and the credential is a
// string the caller chose, so attempts are limited by address. Attempts that
// succeed are refunded: tenants behind one proxy or NAT must not use up each
// other's allowance. From then on the limit is per principal.
func (s *Server) authMiddleware(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		addr := metrics.ClientKey(r, s.trustedProxies)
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
		next(w, r.WithContext(context.WithValue(r.Context(), principalKey, p)))
	})
}

func (s *Server) authenticate(r *http.Request) (*auth.Principal, *apiError) {
	if assertions := r.Header.Values(auth.CellAssertionHeader); len(assertions) > 0 {
		// Never fall back to another credential: a request that claims to come
		// from the cell must prove it.
		return s.authenticateCell(r, assertions)
	}

	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if token == "" {
		// sandbox tokens may also arrive as X-Sandbox-Token (preview URLs)
		token = r.Header.Get("X-Sandbox-Token")
	}
	switch {
	case token == "":
		return nil, errUnauthorized()
	case strings.HasPrefix(token, "ak_"):
		// The admin credential lives in configuration, never the database.
		// Empty means the admin API is OFF -- fail closed, so a node that
		// simply never set one cannot be provisioned by anybody.
		admin := s.cfg.API.AdminKey
		if admin == "" || !auth.ConstantTimeEqual(token, admin) {
			return nil, errUnauthorized()
		}
		return &auth.Principal{Kind: auth.KindAdmin}, nil
	case strings.HasPrefix(token, "sk_"), strings.HasPrefix(token, "pk_"):
		return s.authenticateKey(r, token)
	default:
		return s.authenticateSandboxToken(r, token)
	}
}

func (s *Server) authenticateKey(r *http.Request, token string) (*auth.Principal, *apiError) {
	key, err := s.store.GetAPIKeyByHash(r.Context(), auth.HashKey(token))
	if errors.Is(err, store.ErrNotFound) {
		return nil, errUnauthorized()
	}
	if err != nil {
		return nil, s.storeErr(r, "credentials", err)
	}
	now := time.Now()
	if !key.Active(now) {
		return nil, errUnauthorized()
	}
	s.noteKeyUse(key.ID, now)
	p := &auth.Principal{Kind: auth.KindOrg, OrgID: key.OrgID, ProjectID: key.ProjectID}
	if key.Kind == "project" {
		p.Kind = auth.KindProject
	}
	return p, nil
}

// authenticateSandboxToken accepts a token only for a path about its own sandbox.
func (s *Server) authenticateSandboxToken(r *http.Request, token string) (*auth.Principal, *apiError) {
	// Verified before anything is looked up, so that a forged token learns
	// nothing about which ids exist.
	cl, err := auth.ParseSandboxToken(s.cfg.API.JWTSecret, token)
	if err != nil {
		return nil, &apiError{Status: 401, Code: "unauthorized", Message: err.Error()}
	}
	sandboxID, e := s.sandboxOfPath(r)
	if e != nil {
		return nil, e
	}
	switch sandboxID {
	case "":
		return nil, errForbidden("sandbox tokens are scoped to one sandbox; pass the sandbox id in the path")
	case cl.Subject:
	default:
		return nil, &apiError{Status: 401, Code: "unauthorized", Message: auth.ErrWrongAudience.Error()}
	}
	sb, err := s.store.GetSandbox(r.Context(), sandboxID)
	if err != nil {
		return nil, s.storeErr(r, "sandbox", err)
	}
	if cl.Epoch != sb.TokenEpoch {
		return nil, errTokenRevoked()
	}
	return &auth.Principal{
		Kind: auth.KindSandbox, OrgID: sb.OrgID, ProjectID: sb.ProjectID, SandboxID: sb.ID,
		Scopes: cl.Scopes, ExpiresAt: time.Unix(cl.ExpiresAt, 0),
		TokenEpoch: cl.Epoch,
	}, nil
}

func errTokenRevoked() *apiError {
	return &apiError{Status: 401, Code: "unauthorized", Message: "this sandbox token has been revoked",
		Fix: "ask whoever issued it for a new one"}
}

// tokenRevoked reports whether the caller's sandbox token was revoked after the
// request began, for requests that go on for long. If that cannot be found out
// it says so too: ending the request early costs only a reconnect.
func (s *Server) tokenRevoked(ctx context.Context, p *auth.Principal) bool {
	if p.Kind != auth.KindSandbox {
		return false
	}
	sb, err := s.store.GetSandbox(ctx, p.SandboxID)
	return err != nil || sb.TokenEpoch != p.TokenEpoch
}

// sandboxOfPath returns the sandbox a path is about, directly or through one of
// its execs, or "".
func (s *Server) sandboxOfPath(r *http.Request) (string, *apiError) {
	switch {
	case strings.HasPrefix(r.URL.Path, "/v1/sandboxes/"):
		return r.PathValue("id"), nil
	case strings.HasPrefix(r.URL.Path, "/v1/execs/"):
		ex, err := s.store.GetExec(r.Context(), r.PathValue("id"))
		if err != nil {
			return "", s.storeErr(r, "exec", err)
		}
		return ex.SandboxID, nil
	}
	return "", nil
}

// ---- requests forwarded by the control plane ----

func (s *Server) authenticateCell(r *http.Request, assertions []string) (*auth.Principal, *apiError) {
	if len(assertions) != 1 {
		return nil, errUnauthorized()
	}
	p, err := s.cellAuth.Verify(assertions[0])
	if err != nil {
		s.log.Warn("cell assertion refused", "path", r.URL.Path, "err", err.Error())
		return nil, &apiError{Status: 401, Code: "cell_assertion_invalid", Message: err.Error()}
	}
	if p.SandboxID != "" {
		sandboxID, e := s.sandboxOfPath(r)
		if e != nil {
			return nil, e
		}
		if sandboxID != p.SandboxID {
			return nil, errForbidden("the assertion is for a different sandbox")
		}
	}
	if e := s.adoptTenant(r, p); e != nil {
		return nil, e
	}
	if p.Kind == auth.KindSandbox {
		sb, err := s.store.GetSandbox(r.Context(), p.SandboxID)
		if err != nil {
			return nil, s.storeErr(r, "sandbox", err)
		}
		if sb.TokenEpoch != p.TokenEpoch {
			return nil, errTokenRevoked()
		}
	}
	return p, nil
}

// adoptTenant makes sure the org and project the cell named have rows here:
// sandboxes, templates, usage and suspension all hang off them.
func (s *Server) adoptTenant(r *http.Request, p *auth.Principal) *apiError {
	ctx := r.Context()
	if _, err := s.store.GetOrg(ctx, p.OrgID); errors.Is(err, store.ErrNotFound) {
		err = s.store.CreateOrg(ctx, &store.Org{ID: p.OrgID, Name: p.OrgID, CreatedAt: time.Now()})
		if err != nil && !errors.Is(err, store.ErrConflict) { // a parallel request won
			return s.storeErr(r, "organisation", err)
		}
	} else if err != nil {
		return s.storeErr(r, "organisation", err)
	}
	if p.ProjectID == "" {
		return nil
	}
	proj, err := s.store.GetProject(ctx, p.ProjectID)
	if errors.Is(err, store.ErrNotFound) {
		// The row carries the node's own ceiling. The tenant's quota arrives
		// with each request, so a changed one applies at once.
		err = s.store.CreateProject(ctx, &store.Project{ID: p.ProjectID, OrgID: p.OrgID, Name: p.ProjectID,
			MaxSandboxes: s.cfg.Limits.MaxSandboxesPerProject, CreatedAt: time.Now()})
		if err != nil && !errors.Is(err, store.ErrConflict) {
			return s.storeErr(r, "project", err)
		}
		proj, err = s.store.GetProject(ctx, p.ProjectID)
	}
	if err != nil {
		return s.storeErr(r, "project", err)
	}
	if proj.OrgID != p.OrgID {
		s.log.Error("cell named a project of another organisation", "project", p.ProjectID, "org", p.OrgID)
		return errUnauthorized()
	}
	return nil
}

// ---- last use of keys ----

// keyUse collects when API keys were used, so that authentication does not cost
// a database write per request.
type keyUse struct {
	mu      sync.Mutex
	used    map[string]time.Time
	flushed time.Time
}

const keyUseFlushEvery = time.Minute

func (s *Server) noteKeyUse(id string, now time.Time) {
	s.keyUse.mu.Lock()
	defer s.keyUse.mu.Unlock()
	if s.keyUse.used == nil {
		s.keyUse.used = map[string]time.Time{}
	}
	s.keyUse.used[id] = now
	if now.Sub(s.keyUse.flushed) < keyUseFlushEvery {
		return
	}
	batch := s.keyUse.used
	s.keyUse.used, s.keyUse.flushed = nil, now
	s.spawn(func() {
		ctx, cancel := contextWithTimeout(10 * time.Second)
		defer cancel()
		s.writeKeyUse(ctx, batch)
	})
}

// flushKeyUse writes what noteKeyUse has collected since its last write.
func (s *Server) flushKeyUse(ctx context.Context) {
	s.keyUse.mu.Lock()
	batch := s.keyUse.used
	s.keyUse.used = nil
	s.keyUse.mu.Unlock()
	if len(batch) > 0 {
		s.writeKeyUse(ctx, batch)
	}
}

func (s *Server) writeKeyUse(ctx context.Context, batch map[string]time.Time) {
	if err := s.store.TouchAPIKeys(ctx, batch); err != nil {
		s.log.Warn("recording key use failed", "err", err.Error())
	}
}
