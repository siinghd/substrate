package netns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"

	"github.com/substrate-sh/substrate/internal/ids"
)

var ourVeth = regexp.MustCompile(`^` + vethPrefix + `[0-9a-z]{11}$`)

// Sweep removes the namespaces, veths and firewall rules a previous process
// left behind, except for the sandboxes in keep. Call it at boot, before the
// first Setup: a new process has no record of the addresses old links carry
// and would hand them to other tenants.
//
// A kept sandbox is adopted with its existing address and a freshly programmed
// policy; its bandwidth limit stays as it was created. If its link is
// incomplete or its address is outside the node block, there is nothing usable
// to keep and the remains are removed; the next Setup builds a new one.
//
// Sandboxes this Manager set up itself are never touched. Only names the
// platform generates are, so other programs' objects are safe.
func (m *Manager) Sweep(ctx context.Context, keep map[string]bool) error {
	var spaces []struct {
		Name string `json:"name"`
	}
	if err := m.listJSON(ctx, &spaces, "ip", "-j", "netns", "list"); err != nil {
		return fmt.Errorf("list namespaces: %w", err)
	}
	var errs []error
	for _, ns := range spaces {
		id, ok := strings.CutPrefix(ns.Name, nsPrefix)
		if !ok || !ids.ValidSandboxID(id) {
			continue
		}
		if err := m.sweepOne(ctx, id, keep[id]); err != nil {
			errs = append(errs, fmt.Errorf("sweep sandbox %s: %w", id, err))
		}
	}

	// A crash can leave a veth whose namespace is already gone.
	var links []struct {
		Name string `json:"ifname"`
	}
	if err := m.listJSON(ctx, &links, "ip", "-j", "link", "show", "type", "veth"); err != nil {
		return errors.Join(append(errs, fmt.Errorf("list interfaces: %w", err))...)
	}
	inUse := m.leasedVeths()
	for _, l := range links {
		if !ourVeth.MatchString(l.Name) || inUse[l.Name] {
			continue
		}
		if _, err := m.run.Run(ctx, "", "ip", "link", "del", l.Name); err != nil && !isNotFound(err) {
			errs = append(errs, err)
		}
	}
	// Rebuilt even after a failure, so whatever is left has no way out.
	if err := m.rebuildTable(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func (m *Manager) sweepOne(ctx context.Context, id string, keep bool) error {
	defer m.ops.lock(id)()
	m.mu.RLock()
	_, ours := m.leases[id]
	m.mu.RUnlock()
	if ours {
		return nil
	}
	if keep {
		adopted, err := m.adopt(ctx, id)
		if adopted || err != nil {
			return err
		}
	}
	for _, c := range [][]string{
		{"ip", "link", "del", vethHost(id)},
		// The name used before vethPrefix, for the first boot after an
		// upgrade. Safe because it is derived from a namespace that is ours.
		{"ip", "link", "del", "vb" + shortID(id)},
		{"ip", "netns", "del", nsPrefix + id},
	} {
		if _, err := m.run.Run(ctx, "", c[0], c[1:]...); err != nil && !isNotFound(err) {
			return err
		}
	}
	return nil
}

// adopt takes over a surviving sandbox's link. It reports false when there is
// no usable link to take over.
func (m *Manager) adopt(ctx context.Context, id string) (bool, error) {
	var links []struct {
		Addrs []struct {
			Family string `json:"family"`
			Local  string `json:"local"`
			Bits   int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	err := m.listJSON(ctx, &links, "ip", "-j", "addr", "show", "dev", vethHost(id))
	if isNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, l := range links {
		for _, a := range l.Addrs {
			ip := net.ParseIP(a.Local)
			if a.Family != "inet" || a.Bits != 30 || !m.alloc.InBlock(ip) {
				continue
			}
			sub, err := m.alloc.Reserve(ip)
			if err != nil {
				return false, err
			}
			n := m.describe(id, sub)
			m.mu.Lock()
			m.leases[id], m.sandboxes[id] = sub, n
			m.mu.Unlock()
			// The rules follow with the table rebuild at the end of Sweep.
			m.fwMu.Lock()
			m.policies[id] = n
			m.fwMu.Unlock()
			return true, nil
		}
	}
	return false, nil
}

func (m *Manager) leasedVeths() map[string]bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	names := make(map[string]bool, len(m.leases))
	for id := range m.leases {
		names[vethHost(id)] = true
	}
	return names
}

// listJSON decodes a command's JSON output. iproute2 prints nothing at all for
// some empty lists.
func (m *Manager) listJSON(ctx context.Context, into any, name string, args ...string) error {
	out, err := m.run.Run(ctx, "", name, args...)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(out)) == 0 {
		return nil
	}
	if err := json.Unmarshal(out, into); err != nil {
		return fmt.Errorf("parse output of %s %s: %w", name, strings.Join(args, " "), err)
	}
	return nil
}

// Preflight checks at boot that the tools and kernel features Setup needs are
// there, so a node fails to start with a clear reason instead of failing every
// create.
func (m *Manager) Preflight(ctx context.Context) error {
	if m.dryRun {
		return nil
	}
	tools := []string{"ip", "nft", "iptables", "sysctl"}
	if m.bandwidth > 0 {
		tools = append(tools, "tc")
	}
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			return fmt.Errorf("sandbox networking needs %q: %w", tool, err)
		}
	}
	return m.probeShaping(ctx)
}

// probeShaping applies the bandwidth limit to a scratch interface. The kernel
// modules it needs load on demand, so trying is the only reliable check.
func (m *Manager) probeShaping(ctx context.Context) (err error) {
	if m.bandwidth <= 0 {
		return nil
	}
	const probe = vethPrefix + "probe"
	del := func() error {
		if _, err := m.run.Run(ctx, "", "ip", "link", "del", probe); err != nil && !isNotFound(err) {
			return err
		}
		return nil
	}
	if err := del(); err != nil { // left by a crash during an earlier probe
		return err
	}
	if _, err := m.run.Run(ctx, "", "ip", "link", "add", probe, "type", "veth", "peer", "name", probe+"p"); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, del()) }()
	for _, c := range shapeCommands(probe, m.bandwidth) {
		if _, err := m.run.Run(ctx, "", c[0], c[1:]...); err != nil {
			return fmt.Errorf("a bandwidth limit of %d Mbit/s is configured but this kernel cannot enforce it "+
				"(needs sch_tbf, sch_ingress, cls_matchall and act_police): %w", m.bandwidth, err)
		}
	}
	return nil
}

// CheckBlock fails if another interface already routes part of the node block:
// a VPN or tailnet in the same range would swallow sandbox traffic, or lose its
// own. Call it after Sweep, so leftovers do not count as foreign.
func (m *Manager) CheckBlock(ctx context.Context) error {
	var routes []struct {
		Dst   string `json:"dst"`
		Dev   string `json:"dev"`
		Table string `json:"table"`
	}
	if err := m.listJSON(ctx, &routes, "ip", "-j", "-4", "route", "show", "table", "all"); err != nil {
		return fmt.Errorf("list routes: %w", err)
	}
	block, err := netip.ParsePrefix(m.blockCIDR)
	if err != nil {
		return err
	}
	for _, r := range routes {
		if r.Dst == "default" || strings.HasPrefix(r.Dev, vethPrefix) {
			continue
		}
		dst, err := netip.ParsePrefix(r.Dst)
		if err != nil {
			addr, aerr := netip.ParseAddr(r.Dst)
			if aerr != nil {
				return fmt.Errorf("parse route destination %q: %w", r.Dst, err)
			}
			dst = netip.PrefixFrom(addr, addr.BitLen())
		}
		// VPNs split the default route into halves; the sandbox /30s are more
		// specific, so those are no more of a conflict than a default route.
		if dst.Bits() <= 1 || !dst.Overlaps(block) {
			continue
		}
		return fmt.Errorf("network.node_block_cidr %s overlaps the route %s on interface %q; "+
			"choose a block nothing else on this host uses", m.blockCIDR, r.Dst, r.Dev)
	}
	return nil
}
