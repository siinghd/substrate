package api

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

// recheck forgets cached results, as if their interval had passed.
func (e *attackEnv) recheck() {
	for _, c := range []*cachedCheck{&e.srv.health.store, &e.srv.health.driver} {
		c.mu.Lock()
		c.at = time.Time{}
		c.mu.Unlock()
	}
}

func TestReadinessFollowsTheStore(t *testing.T) {
	e, admin := adminEnv(t)
	e.must(200, "GET", "/readyz", "", "", "")
	e.st.Close()
	e.recheck()
	out := e.must(503, "GET", "/readyz", "", "", "")
	if len(out) != 1 || out["ready"] != false {
		t.Errorf("an anonymous caller sees detail: %v", out)
	}
	if out := e.must(503, "GET", "/readyz", "", e.apiKey, ""); out["checks"] != nil {
		t.Errorf("a tenant sees detail: %v", out)
	}
	checks, _ := e.must(503, "GET", "/readyz", "", admin, "")["checks"].(map[string]any)
	if s, _ := checks["store"].(string); s == "" || s == "ok" {
		t.Errorf("the operator does not see which check failed: %v", checks)
	}
	for _, path := range []string{"/livez", "/healthz"} {
		e.must(200, "GET", path, "", "", "")
	}
}

type readOnlyStore struct{ store.Store }

func (readOnlyStore) BeginIdempotency(context.Context, string, string, string) (*store.IdempotencyClaim, error) {
	return nil, errors.New("attempt to write a readonly database")
}

// TestReadinessNeedsAWritableStore: reads alone keep working on a full disk.
func TestReadinessNeedsAWritableStore(t *testing.T) {
	e, _ := adminEnv(t)
	e.srv.store = readOnlyStore{e.st}
	e.must(503, "GET", "/readyz", "", "", "")
}

func TestReadinessFollowsTheDriverAndIsCached(t *testing.T) {
	e, _ := adminEnv(t)
	var calls atomic.Int32
	broken := errors.New("runsc: /opt/secret/path not found")
	e.srv.SetDriverReady(func(context.Context) error { calls.Add(1); return broken })
	for range 5 {
		rec := e.callDoc("GET", "/readyz", "", "", "")
		if rec.Code != 503 || strings.Contains(rec.Body.String(), "secret") {
			t.Fatalf("got %d %s", rec.Code, rec.Body)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Errorf("the driver was probed %d times", n)
	}
	broken = nil
	e.recheck()
	e.must(200, "GET", "/readyz", "", "", "")
}

func TestDrainingIsNotReadyButAlive(t *testing.T) {
	e, _ := adminEnv(t)
	e.srv.SetDraining(true)
	e.must(503, "GET", "/readyz", "", "", "")
	e.must(200, "GET", "/livez", "", "", "")
}

// TestDetailNeedsAConfiguredAdminKey: with no admin key set, an empty bearer
// token must not count as a match.
func TestDetailNeedsAConfiguredAdminKey(t *testing.T) {
	e, _ := adminEnv(t)
	e.cfg.API.AdminKey = ""
	if out := e.must(200, "GET", "/readyz", "", "", ""); out["checks"] != nil {
		t.Errorf("got %v", out)
	}
}
