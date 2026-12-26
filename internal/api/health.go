package api

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/store"
)

// healthState is what the health endpoints know. Its zero value is ready for
// use; a check that was never configured is reported as such.
type healthState struct {
	draining atomic.Bool
	store    cachedCheck
	driver   cachedCheck
	// driverReady is nil until SetDriverReady.
	driverReady func(context.Context) error
}

const (
	// The endpoint is unauthenticated and the store check writes, so its result
	// is shared: a flood of probes costs one write per interval.
	storeCheckEvery  = 2 * time.Second
	driverCheckEvery = 15 * time.Second
	healthTimeout    = 5 * time.Second
)

// cachedCheck runs a check at most once per interval. Concurrent callers wait
// for the running one instead of starting their own.
type cachedCheck struct {
	mu  sync.Mutex
	at  time.Time
	err error
}

func (c *cachedCheck) result(every time.Duration, run func(context.Context) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.at.IsZero() || time.Since(c.at) >= every {
		// Not the request's context: one probe that hangs up early must not
		// decide the answer for everyone else.
		ctx, cancel := context.WithTimeout(context.Background(), healthTimeout)
		defer cancel()
		c.err = run(ctx)
		c.at = time.Now()
	}
	return c.err
}

// SetDriverReady names the check that decides whether the isolation driver can
// start sandboxes. Call it before serving.
func (s *Server) SetDriverReady(ready func(context.Context) error) { s.health.driverReady = ready }

// SetDraining makes /readyz fail, so that a load balancer stops sending work.
// Call it at the start of a shutdown, before closing the listener.
func (s *Server) SetDraining(draining bool) { s.health.draining.Store(draining) }

func (s *Server) registerHealthRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /livez", handleLivez)
	mux.HandleFunc("GET /healthz", handleLivez) // the older name
	mux.HandleFunc("GET /readyz", s.handleReadyz)
}

// handleLivez says only that the process answers. It looks at nothing else on
// purpose: restarting noded does not repair a full disk, but it does stop every
// sandbox.
func handleLivez(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "time": time.Now().UTC()})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	checks := map[string]string{"draining": "ok", "store": "ok", "driver": "ok"}
	ready := true
	fail := func(name, why string) { checks[name], ready = why, false }
	if s.health.draining.Load() {
		fail("draining", "shutting down")
	}
	if err := s.health.store.result(storeCheckEvery, s.checkStoreWritable); err != nil {
		fail("store", err.Error())
	}
	if s.health.driverReady == nil {
		checks["driver"] = "not configured"
	} else if err := s.health.driver.result(driverCheckEvery, s.health.driverReady); err != nil {
		fail("driver", err.Error())
	}

	status := http.StatusOK
	if !ready {
		status = http.StatusServiceUnavailable
	}
	body := map[string]any{"ready": ready}
	// Error texts name paths and hosts, so only the operator sees them.
	if key := s.cfg.API.AdminKey; key != "" && auth.ConstantTimeEqual(presentedToken(r), key) {
		body["checks"] = checks
	}
	writeJSON(w, status, body)
}

// checkStoreWritable writes a row and removes it. A read would succeed on a
// full disk or a read-only database, where every create fails.
func (s *Server) checkStoreWritable(ctx context.Context) error {
	key, path := ids.New("probe"), "/readyz"
	claim, err := s.store.BeginIdempotency(ctx, key, path, "")
	if err != nil {
		return err
	}
	if claim.State != store.IdempotencyClaimed {
		return store.ErrConflict
	}
	return s.store.ReleaseIdempotency(ctx, key, path, claim.Token)
}
