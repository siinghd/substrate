package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/netns"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// netnsProvider adapts internal/netns to reconcile.Network.
//
// This adapter is the piece that never existed. `internal/netns` was written,
// tested against a real kernel, and then wired to nothing: every call site
// passed a nil *vmm.NetInfo, so every sandbox on every tier ran with no
// network AND with none of the egress policy that package programs -- no IMDS
// drop, no peer isolation, no rate limit. The policy was real and inert.
type netnsProvider struct {
	mgr     *netns.Manager
	nsDir   string
	withTap bool
	log     *logging.Logger
	// lock is held, by keeping the file open, for the life of the process.
	lock *os.File
}

// netnsLockPath is host-wide, not per data directory: the nftables table and
// the interface names are too, so two node agents on one host would sweep and
// overwrite each other's sandboxes even with separate data directories.
const netnsLockPath = "/run/substrate-netns.lock"

func acquireNetnsLock(path string) (*os.File, error) {
	f, err := lockFile(path)
	if errors.Is(err, errLocked) {
		return nil, fmt.Errorf("another noded is managing sandbox networks on this host: %w", err)
	}
	return f, err
}

// netnsOptions maps the configuration to the manager's options.
func netnsOptions(cfg *config.Config) netns.Options {
	allow := make([]netns.AllowRule, 0, len(cfg.Network.EgressAllow))
	for _, r := range cfg.Network.EgressAllow {
		allow = append(allow, netns.AllowRule{CIDR: r.CIDR, Proto: r.Proto, Port: r.Port})
	}
	return netns.Options{
		// Only the hv tier wants a tap: a Firecracker guest attaches its
		// virtio-net device to one. gVisor attaches netstack straight to the
		// veth, and a second interface in the namespace makes its choice
		// ambiguous.
		WithTap:       cfg.Driver.Name == "firecracker",
		MTU:           cfg.Network.MTU,
		Uplink:        cfg.Network.UplinkInterface,
		Policy:        cfg.Network.EgressPolicy,
		Allow:         allow,
		DNS:           cfg.Network.DNSServers,
		BandwidthMbit: cfg.Network.BandwidthMbit,
	}
}

// newNetnsProvider builds the provider for a driver tier, or returns nil when
// networking is disabled. keep names the sandboxes whose machines were taken
// over from the previous process; every other leftover network is removed.
func newNetnsProvider(ctx context.Context, cfg *config.Config, log *logging.Logger, keep map[string]bool) (*netnsProvider, error) {
	// The process tier is not an isolation boundary -- guest code runs as the
	// node agent's own user on the host, sharing its network stack. A
	// per-sandbox namespace there isolates nothing that is not already shared,
	// and programming one needs root, which dev boxes and CI do not have. So
	// this tier gets no networking and says so, rather than refusing to boot.
	if cfg.Driver.Name == "process" {
		log.Info("process tier: sandboxes share the host network (dev only, not an isolation boundary)")
		return nil, nil
	}
	if !cfg.Network.Enabled || cfg.Network.NodeBlockCIDR == "" {
		// Explicit opt-out. Loud, because a sandbox with no network cannot
		// install a package or call an API, and that is very hard to diagnose
		// from inside one.
		log.Warn("sandbox networking is DISABLED by config; sandboxes will have NO network",
			"driver", cfg.Driver.Name)
		return nil, nil
	}
	if os.Geteuid() != 0 {
		return nil, fmt.Errorf(
			"sandbox networking needs root to create namespaces and program nftables (running as uid %d); "+
				"run noded as root, or set network.enabled=false to run sandboxes with no network",
			os.Geteuid())
	}
	opts := netnsOptions(cfg)
	mgr, err := netns.NewManagerWithOptions(cfg.Network.NodeBlockCIDR, opts)
	if err != nil {
		return nil, err
	}
	if opts.Policy == netns.PolicyAllowlist && len(opts.Allow) == 0 {
		log.Warn("egress policy is allowlist with no allowed destinations; sandboxes can reach nothing")
	}
	lock, err := acquireNetnsLock(netnsLockPath)
	if err != nil {
		return nil, err
	}
	if err := programNode(ctx, mgr, keep); err != nil {
		lock.Close()
		return nil, err
	}
	capacity, err := netns.BlockCapacity(cfg.Network.NodeBlockCIDR)
	if err != nil {
		lock.Close()
		return nil, err
	}
	log.Info("sandbox networking programmed",
		"block", cfg.Network.NodeBlockCIDR, "capacity_sandboxes", capacity, "tap", opts.WithTap,
		"egress_policy", opts.Policy, "bandwidth_mbit", opts.BandwidthMbit)
	return &netnsProvider{mgr: mgr, nsDir: netnsDir, withTap: opts.WithTap, log: log, lock: lock}, nil
}

// programNode prepares the host once, before the first sandbox. The order is
// deliberate: leftovers of a previous process are removed before anything can
// be given their addresses, and forwarding is enabled last, when the policy
// that restricts it is in place.
func programNode(ctx context.Context, mgr *netns.Manager, keep map[string]bool) error {
	if err := mgr.Preflight(ctx); err != nil {
		return err
	}
	// Sweep also programs the base ruleset.
	if err := mgr.Sweep(ctx, keep); err != nil {
		return fmt.Errorf("remove leftover sandbox networks: %w", err)
	}
	if err := mgr.CheckBlock(ctx); err != nil {
		return err
	}
	if err := mgr.EnsureNodeEgress(); err != nil {
		return fmt.Errorf("program node egress: %w", err)
	}
	return nil
}

func (p *netnsProvider) Setup(sandboxID string) (*vmm.NetInfo, error) {
	n, err := p.mgr.Setup(sandboxID)
	if err != nil {
		return nil, err
	}
	return &vmm.NetInfo{
		NSName: n.NSName,
		// The path is what a driver that JOINS the namespace needs; the name
		// alone is only useful to `ip netns exec`.
		NSPath:    filepath.Join(p.nsDir, n.NSName),
		TapName:   n.TapName,
		GuestIP:   n.GuestIP.String(),
		GatewayIP: n.GatewayIP.String(),
	}, nil
}

func (p *netnsProvider) Teardown(sandboxID string) error { return p.mgr.Teardown(sandboxID) }

// Counters reports traffic totals by sandbox id, for usage metering.
func (p *netnsProvider) Counters(ctx context.Context) (map[string]netns.Counters, error) {
	return p.mgr.Counters(ctx)
}

// PacketsSent reports packet totals by sandbox id, for abuse detection.
func (p *netnsProvider) PacketsSent(ctx context.Context) (map[string]uint64, error) {
	return p.mgr.PacketsSent(ctx)
}

// SetBlocked replaces the set of sandboxes cut off from the network.
func (p *netnsProvider) SetBlocked(ctx context.Context, ids map[string]bool) error {
	return p.mgr.SetBlocked(ctx, ids)
}

// GuestIP resolves a live sandbox's own address, for the preview gateway.
//
// Without this the gateway has no way to reach an isolated sandbox: its
// resolver refuses to route rather than falling back to host loopback (which
// would point every tenant's preview URL at the node itself). So previews were
// refused for the hv and kernel tiers -- you could run a web server in a
// sandbox and nothing could ever reach it.
func (p *netnsProvider) GuestIP(sandboxID string) (string, bool) {
	n, ok := p.mgr.Get(sandboxID)
	if !ok || n.GuestIP == nil {
		return "", false
	}
	return n.GuestIP.String(), true
}
