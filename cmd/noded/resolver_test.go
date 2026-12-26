package main

import (
	"context"
	"errors"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/gateway"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/store"
)

func resolverEnv(t *testing.T, tier string) (*storeResolver, store.Store, string) {
	t.Helper()
	st, err := store.OpenSQLite(t.TempDir() + "/r.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	now := time.Now()
	st.CreateOrg(ctx, &store.Org{ID: "org_1", Name: "o", CreatedAt: now})
	st.CreateProject(ctx, &store.Project{ID: "prj_1", OrgID: "org_1", Name: "p", CreatedAt: now})
	id := "sb_resolver00001"
	st.CreateSandbox(ctx, &store.Sandbox{
		ID: id, OrgID: "org_1", ProjectID: "prj_1", State: store.StateRunning,
		Desired: "running", Tier: tier, MemMiB: 512, VCPUs: 1, CreatedAt: now, UpdatedAt: now,
	})
	cfg := config.Defaults()
	return newStoreResolver(st, cfg, logging.New("error"), nil), st, id
}

// TestResolverRefusesNodeReservedPorts: a tenant could expose the node's own
// API port and reach it — including its unauthenticated /metrics — from the
// open internet, because the target was always 127.0.0.1:<tenant's port>.
func TestResolverRefusesNodeReservedPorts(t *testing.T) {
	r, st, id := resolverEnv(t, "process")
	r.cfg.Gateway.AllowProcessTierPreviews = true // even fully opted in
	ctx := context.Background()

	for _, port := range []int{8080, 8081, 9090} {
		if err := st.UpsertPort(ctx, id, store.PortMapping{Port: port, Proto: "tcp", Public: true, Token: "t"}); err != nil {
			t.Fatal(err)
		}
		if route, err := r.Resolve(ctx, id, port); !errors.Is(err, gateway.ErrNoRoute) {
			t.Fatalf("port %d resolved to %+v — the gateway would proxy the internet into the node's own listener", port, route)
		}
	}
}

// TestResolverFailsClosedForIsolatedTiers: with no per-sandbox network
// resolver wired, an hv sandbox's preview used to fall back to the node's
// loopback. No address must mean no route.
func TestResolverFailsClosedForIsolatedTiers(t *testing.T) {
	r, st, id := resolverEnv(t, "hv")
	ctx := context.Background()
	if err := st.UpsertPort(ctx, id, store.PortMapping{Port: 3000, Proto: "tcp", Public: true, Token: "t"}); err != nil {
		t.Fatal(err)
	}
	if route, err := r.Resolve(ctx, id, 3000); !errors.Is(err, gateway.ErrNoRoute) {
		t.Fatalf("hv sandbox resolved to %+v with no network resolver wired; want no route", route)
	}

	// With the hook wired, the target is the sandbox's OWN address.
	// (.6 is the guest end of a /30; this test used to say .7, the broadcast
	// address, which no sandbox is ever given.)
	r.net = func(string) (string, bool) { return "100.64.0.6", true }
	route, err := r.Resolve(ctx, id, 3000)
	if err != nil {
		t.Fatal("hv sandbox with a resolved guest IP got no route")
	}
	if route.Target != "100.64.0.6:3000" {
		t.Fatalf("target = %q, want the sandbox's own address", route.Target)
	}

	// A hook that cannot answer must not fall back to loopback.
	r.net = func(string) (string, bool) { return "", false }
	if route, err := r.Resolve(ctx, id, 3000); !errors.Is(err, gateway.ErrNoRoute) {
		t.Fatalf("unresolvable sandbox fell back to %+v", route)
	}
}

// TestResolverProcessTierPreviewsAreOptIn: process-tier ports live on the
// node's shared loopback with no per-sandbox address, so two sandboxes on the
// same port would share one target. Off unless explicitly enabled.
func TestResolverProcessTierPreviewsAreOptIn(t *testing.T) {
	r, st, id := resolverEnv(t, "process")
	ctx := context.Background()
	if err := st.UpsertPort(ctx, id, store.PortMapping{Port: 3000, Proto: "tcp", Public: true, Token: "t"}); err != nil {
		t.Fatal(err)
	}
	if config.Defaults().Gateway.AllowProcessTierPreviews {
		t.Fatal("process-tier previews default to ON; they share the node's loopback and cannot be isolated")
	}
	if route, err := r.Resolve(ctx, id, 3000); !errors.Is(err, gateway.ErrNoRoute) {
		t.Fatalf("process-tier preview resolved to %+v without opt-in", route)
	}
	r.cfg.Gateway.AllowProcessTierPreviews = true
	route, err := r.Resolve(ctx, id, 3000)
	if err != nil || route.Target != "127.0.0.1:3000" {
		t.Fatalf("opted-in process preview: err=%v route=%+v", err, route)
	}
}

// TestResolverUnexposedPortHasNoRoute keeps the original contract intact.
func TestResolverUnexposedPortHasNoRoute(t *testing.T) {
	r, _, id := resolverEnv(t, "process")
	r.cfg.Gateway.AllowProcessTierPreviews = true
	if _, err := r.Resolve(context.Background(), id, 9999); !errors.Is(err, gateway.ErrNoRoute) {
		t.Fatal("a port that was never exposed produced a route")
	}
}

func guestAt(ip string) func(string) (string, bool) {
	return func(string) (string, bool) { return ip, ip != "" }
}

// TestResolverNodePortsAreFineOnIsolatedTiers: 8080 is the most common dev
// server port and the one in our own docs. On a guest's own address it cannot
// collide with the node's listeners.
func TestResolverNodePortsAreFineOnIsolatedTiers(t *testing.T) {
	for _, tier := range []string{"kernel", "hv"} {
		r, st, id := resolverEnv(t, tier)
		r.net = guestAt("100.64.0.6")
		ctx := context.Background()
		for _, port := range []int{8080, 8081} {
			if err := st.UpsertPort(ctx, id, store.PortMapping{Port: port, Proto: "tcp", Public: true, Token: "t"}); err != nil {
				t.Fatal(err)
			}
			route, err := r.Resolve(ctx, id, port)
			if err != nil {
				t.Fatalf("%s: port %d: %v", tier, port, err)
			}
			if want := net.JoinHostPort("100.64.0.6", strconv.Itoa(port)); route.Target != want {
				t.Fatalf("%s: target %q, want %q", tier, route.Target, want)
			}
		}
	}
}

// TestResolverOnlyTargetsGuestAddresses: whatever the network layer returns, the
// gateway must not proxy to the host's end of a link or outside the node block.
func TestResolverOnlyTargetsGuestAddresses(t *testing.T) {
	r, st, id := resolverEnv(t, "kernel")
	ctx := context.Background()
	if err := st.UpsertPort(ctx, id, store.PortMapping{Port: 8080, Proto: "tcp", Public: true, Token: "t"}); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"", "127.0.0.1", "169.254.169.254", "10.0.0.6", "100.64.0.5", "100.64.0.4", "100.64.0.7", "100.64.32.2", "::1", "junk"} {
		r.net = guestAt(ip)
		if route, err := r.Resolve(ctx, id, 8080); !errors.Is(err, gateway.ErrNoRoute) {
			t.Errorf("address %q gave route %+v, err %v", ip, route, err)
		}
	}
}

// TestResolverStates: gone or suspended means no route, authoritatively. Paused
// still has a route, without an address, so that it can be resumed.
func TestResolverStates(t *testing.T) {
	r, st, id := resolverEnv(t, "kernel")
	r.net = guestAt("100.64.0.6")
	ctx := context.Background()
	if err := st.UpsertPort(ctx, id, store.PortMapping{Port: 3000, Proto: "tcp", Public: true, Token: "t"}); err != nil {
		t.Fatal(err)
	}

	if err := st.SetOrgSuspended(ctx, "org_1", true, "abuse"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Resolve(ctx, id, 3000); !errors.Is(err, gateway.ErrNoRoute) {
		t.Fatalf("a suspended org's preview still resolves: %v", err)
	}
	if err := st.SetOrgSuspended(ctx, "org_1", false, ""); err != nil {
		t.Fatal(err)
	}

	setState := func(desired string, state store.SandboxState) {
		t.Helper()
		sb, err := st.GetSandbox(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		sb.Desired, sb.State = desired, state
		if err := st.UpdateSandbox(ctx, sb); err != nil {
			t.Fatal(err)
		}
	}
	setState("running", store.StatePaused)
	route, err := r.Resolve(ctx, id, 3000)
	if err != nil || route.State != "paused" || route.Target != "" {
		t.Fatalf("paused: route %+v, err %v", route, err)
	}
	for _, state := range []store.SandboxState{store.StateDestroying, store.StateDestroyed} {
		setState(store.DesiredDestroyed, state)
		if _, err := r.Resolve(ctx, id, 3000); !errors.Is(err, gateway.ErrNoRoute) {
			t.Fatalf("%s: err = %v, want ErrNoRoute", state, err)
		}
	}
	if _, err := r.Resolve(ctx, "sb_neverexisted1", 3000); !errors.Is(err, gateway.ErrNoRoute) {
		t.Fatalf("unknown sandbox: err = %v, want ErrNoRoute", err)
	}
}

// TestResolverOutageIsNotNoRoute: the gateway answers 404 and drops its cache on
// ErrNoRoute, so a store that is down must not look like a closed port.
func TestResolverOutageIsNotNoRoute(t *testing.T) {
	r, st, id := resolverEnv(t, "kernel")
	st.Close()
	if _, err := r.Resolve(context.Background(), id, 3000); err == nil || errors.Is(err, gateway.ErrNoRoute) {
		t.Fatalf("err = %v, want an error other than ErrNoRoute", err)
	}
}

func TestResolverStillAssigned(t *testing.T) {
	r, _, id := resolverEnv(t, "kernel")
	owners := map[string]string{id: "100.64.0.6"}
	r.net = func(sb string) (string, bool) { ip, ok := owners[sb]; return ip, ok }

	if !r.StillAssigned(id, "100.64.0.6:3000") {
		t.Fatal("current address rejected")
	}
	// Destroyed, and the address given to someone else.
	owners = map[string]string{"sb_other00000001": "100.64.0.6"}
	if r.StillAssigned(id, "100.64.0.6:3000") {
		t.Fatal("an address that moved to another sandbox is still accepted")
	}

	r.net = nil
	if r.StillAssigned(id, "127.0.0.1:3000") {
		t.Fatal("process-tier loopback accepted without the opt-in")
	}
	r.cfg.Gateway.AllowProcessTierPreviews = true
	if !r.StillAssigned(id, "127.0.0.1:3000") || r.StillAssigned(id, "10.0.0.1:3000") {
		t.Fatal("process-tier previews must reach loopback and nothing else")
	}
}
