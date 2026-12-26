package main

import (
	"context"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/api"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/reconcile"
	"github.com/substrate-sh/substrate/internal/store"
)

type fakeRoutes struct{ dropped []string }

func (f *fakeRoutes) Invalidate(id string, port int) {
	f.dropped = append(f.dropped, id+":"+strconv.Itoa(port))
}
func (f *fakeRoutes) InvalidateSandbox(id string) { f.dropped = append(f.dropped, id) }

// A closed port or a destroyed sandbox stayed reachable through the
// gateway's cache.
func TestRouteChangesReachTheGateway(t *testing.T) {
	routes := &fakeRoutes{}
	changed := routeChanged(routes)
	changed("sb_a", 80)
	changed("sb_b", 0)
	if want := []string{"sb_a:80", "sb_b"}; !reflect.DeepEqual(routes.dropped, want) {
		t.Fatalf("dropped %v, want %v", routes.dropped, want)
	}
}

func TestAutomaticSuspensionIsStored(t *testing.T) {
	st := testStore(t)
	seedSandboxes(t, st, map[string]store.SandboxState{"sb_running000001": store.StateRunning})
	cfg := config.Defaults()
	cfg.Gateway.BaseDomain = "preview.test"
	n := &node{cfg: cfg, log: testLog(), st: st,
		sup: reconcile.NewSupervisor(st, &fakeDriver{}, testLog(), t.TempDir())}
	if err := n.buildGateway(); err != nil {
		t.Fatal(err)
	}
	n.api = api.NewServer(cfg, testLog(), st, n.sup)
	routes := &fakeRoutes{}
	n.api.SetRouteChangeHook(routeChanged(routes))
	if err := n.suspendOrg(context.Background(), "org_1", "mining"); err != nil {
		t.Fatal(err)
	}
	org, err := st.GetOrg(context.Background(), "org_1")
	if err != nil || org.SuspendedAt == nil {
		t.Fatalf("org %+v, err %v", org, err)
	}
	if want := []string{"sb_running000001"}; !reflect.DeepEqual(routes.dropped, want) {
		t.Fatalf("open previews dropped: %v, want %v", routes.dropped, want)
	}
	if err := n.suspendOrg(context.Background(), "org_none", "x"); err == nil {
		t.Fatal("suspending an unknown organisation reported success")
	}
}

func TestBadGatewayCertificateStopsTheBoot(t *testing.T) {
	cfg := config.Defaults()
	cfg.Gateway.TLSCert, cfg.Gateway.TLSKey = "/nonexistent.pem", "/nonexistent.key"
	n := &node{cfg: cfg, log: testLog(), st: testStore(t)}
	n.sup = reconcile.NewSupervisor(n.st, &fakeDriver{}, testLog(), t.TempDir())
	if err := n.buildGateway(); err == nil {
		t.Fatal("the node would start and serve no preview")
	}
	cfg.Gateway.TLSKey = ""
	if err := n.buildGateway(); err == nil {
		t.Fatal("a certificate without a key must not mean plain HTTP")
	}
}

func TestTasksStopIsBounded(t *testing.T) {
	g, release := newTasks(), make(chan struct{})
	g.Go(func(context.Context) { <-release })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if g.Stop(ctx) {
		t.Fatal("reported a stuck task as stopped")
	}
	close(release)
	if !g.Stop(context.Background()) {
		t.Fatal("did not stop")
	}
}
