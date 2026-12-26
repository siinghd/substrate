package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/gateway"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/store"
)

// storeResolver turns a preview hostname into a proxy target.
//
// SECURITY: the target must be an address THE PLATFORM assigned to that
// sandbox — never one derived from a tenant-supplied port number alone. The
// previous version returned "127.0.0.1:<tenant's port>" for every tier, so a
// customer could expose port 8080 and reach the node's OWN API (and its
// unauthenticated /metrics, and any other service bound on the node) from the
// open internet. It also gave two sandboxes on the same port the same target.
type storeResolver struct {
	st  store.Store
	cfg *config.Config
	log *logging.Logger

	// net resolves a sandbox's own guest address. Required for the isolated
	// tiers; when it cannot answer, there is NO route — falling back to the
	// node's loopback is the bug this whole type exists to prevent.
	net func(sandboxID string) (string, bool)

	// reservedPorts are the node's own listeners. They matter on the process
	// tier, whose previews are proxied to the host's loopback.
	reservedPorts map[int]struct{}
}

func newStoreResolver(st store.Store, cfg *config.Config, log *logging.Logger,
	guestIP func(string) (string, bool)) *storeResolver {
	return &storeResolver{st: st, cfg: cfg, log: log, net: guestIP,
		reservedPorts: nodeReservedPorts(cfg)}
}

// nodeReservedPorts collects the ports this process listens on. A preview
// target pointing at one of them is an SSRF into our own control surface.
func nodeReservedPorts(cfg *config.Config) map[int]struct{} {
	out := map[int]struct{}{}
	for _, addr := range []string{cfg.API.Listen, cfg.API.MetricsListen, cfg.API.ConsoleListen, cfg.Gateway.Listen, cfg.Cell.ListenHTTP, cfg.Cell.ListenNodes} {
		if p, ok := portOf(addr); ok {
			out[p] = struct{}{}
		}
	}
	return out
}

func portOf(addr string) (int, bool) {
	if addr == "" {
		return 0, false
	}
	if !strings.Contains(addr, ":") {
		return 0, false
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return 0, false
	}
	return p, true
}

// Resolve returns gateway.ErrNoRoute only when the store answered and there is
// nothing to serve. A store that cannot answer is a different error, because
// the gateway may then fall back to a cached route.
func (r *storeResolver) Resolve(ctx context.Context, sandboxID string, port int) (*gateway.Route, error) {
	sb, err := r.st.GetSandbox(ctx, sandboxID)
	if err != nil {
		return nil, noRouteIfMissing(err)
	}
	if sb.Desired == store.DesiredDestroyed || sb.State == store.StateDestroying || sb.State == store.StateDestroyed {
		return nil, gateway.ErrNoRoute
	}
	mapping, err := r.exposedPort(ctx, sandboxID, port)
	if err != nil {
		return nil, err
	}
	// Suspending an org has to take its sites down now, not when the
	// reconciler gets round to its sandboxes.
	if sb.OrgID != "" {
		org, err := r.st.GetOrg(ctx, sb.OrgID)
		if err != nil {
			return nil, noRouteIfMissing(err)
		}
		if org.SuspendedAt != nil {
			return nil, gateway.ErrNoRoute
		}
	}
	route := &gateway.Route{
		SandboxID: sandboxID, Port: port,
		Public: mapping.Public, Token: mapping.Token, Tier: sb.Tier, State: string(sb.State),
	}
	// Only a running sandbox has an address. A paused one still has a route, so
	// that the gateway can authorize the visitor and then resume it.
	if sb.State == store.StateRunning {
		target, ok := r.targetFor(sb, port)
		if !ok {
			return nil, gateway.ErrNoRoute
		}
		route.Target = target
	}
	return route, nil
}

func noRouteIfMissing(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return gateway.ErrNoRoute
	}
	return err
}

func (r *storeResolver) exposedPort(ctx context.Context, sandboxID string, port int) (store.PortMapping, error) {
	ports, err := r.st.ListPorts(ctx, sandboxID)
	if err != nil {
		return store.PortMapping{}, err
	}
	for _, p := range ports {
		if p.Port == port && p.Proto == "tcp" {
			return p, nil
		}
	}
	return store.PortMapping{}, gateway.ErrNoRoute
}

// StillAssigned implements gateway.Resolver. It asks the network layer, which
// is in memory, and so works while the store is down.
func (r *storeResolver) StillAssigned(sandboxID, target string) bool {
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return false
	}
	if r.net == nil {
		// Process tier: every sandbox shares the node's loopback, so there is no
		// assignment to check. That is why its previews are opt-in.
		return r.cfg.Gateway.AllowProcessTierPreviews && host == "127.0.0.1"
	}
	ip, ok := r.net(sandboxID)
	return ok && ip == host
}

// targetFor resolves the address to proxy to, failing closed.
func (r *storeResolver) targetFor(sb *store.Sandbox, port int) (string, bool) {
	switch sb.Tier {
	case "hv", "kernel":
		// Isolated tiers have their own address. No address, no route: the
		// old loopback fallback pointed every hv preview at the host.
		if r.net == nil {
			r.log.Warn("no per-sandbox network resolver; refusing preview for isolated tier",
				"sandbox", sb.ID, "tier", sb.Tier)
			return "", false
		}
		ip, ok := r.net(sb.ID)
		if !ok {
			return "", false
		}
		// Every port on a guest's own address is the guest's, including ones
		// noded uses on the host. What must hold is that it IS a guest address.
		if !isGuestAddr(r.cfg.Network.NodeBlockCIDR, ip) {
			r.log.Error("refused preview: address is not a sandbox's", "sandbox", sb.ID, "addr", ip)
			return "", false
		}
		return net.JoinHostPort(ip, strconv.Itoa(port)), true

	default:
		// Process tier: the "guest" is a host process, so its listening
		// socket really is on host loopback and there is no per-sandbox
		// address to target. That means preview URLs cannot be isolated
		// between process-tier sandboxes, so they are opt-in.
		if !r.cfg.Gateway.AllowProcessTierPreviews {
			r.log.Warn("process-tier previews are disabled; refusing",
				"sandbox", sb.ID, "port", port)
			return "", false
		}
		// A tenant asked us to proxy the internet into one of our own
		// listeners.
		if _, reserved := r.reservedPorts[port]; reserved {
			r.log.Warn("refused preview to a node-reserved port", "sandbox", sb.ID, "port", port)
			return "", false
		}
		return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), true
	}
}

// isGuestAddr reports whether ip is the sandbox's end of a link in the node's
// block. internal/netns gives each sandbox a /30: network, host, guest,
// broadcast. The host end would reach noded itself.
func isGuestAddr(block, ip string) bool {
	prefix, err := netip.ParsePrefix(block)
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(ip)
	return err == nil && addr.Is4() && prefix.Contains(addr) && addr.As4()[3]%4 == 2
}
