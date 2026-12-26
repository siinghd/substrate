// Package netns implements per-sandbox networking (plan §4): one network
// namespace per sandbox on a point-to-point /30 allocated from the node's
// RFC6598 block; no shared L2 bridge. The metadata endpoint drop is the first
// rule programmed, always (§4.2).
package netns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/substrate-sh/substrate/internal/ids"
)

// Allocator hands out point-to-point /30 SUBNETS from the node's block.
//
// It used to hand out single /32 addresses, on the assumption that a routed
// /32 with proxy_arp is enough. It is not, on the tier this node actually
// runs: gVisor's netstack cannot source-select from a /32, so a sandbox with
// one gets ICMP but answers "Network unreachable" to every TCP connect and UDP
// send. Verified on a live sandbox before this was changed.
//
// A /30 spends four addresses per sandbox (network, host, guest, broadcast),
// so a block must be sized N*4. See BlockCapacity.
type Allocator struct {
	mu    sync.Mutex
	cidr  string // canonical form of the block
	base  net.IP
	slots int // number of /30s in the block
	used  []bool
	next  int
}

// Subnet is one sandbox's point-to-point link.
type Subnet struct {
	Network net.IP // .0 -- the /30 itself
	HostIP  net.IP // .1 -- host end of the veth, the guest's default gateway
	GuestIP net.IP // .2 -- inside the netns
}

// CIDR renders the /30 for NAT and firewall rules.
func (s Subnet) CIDR() string { return s.Network.String() + "/30" }

func NewAllocator(cidr string) (*Allocator, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("node block: %w", err)
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 {
		return nil, fmt.Errorf("only IPv4 blocks supported")
	}
	size := 1 << (bits - ones)
	if size < 16 {
		return nil, fmt.Errorf("block too small: %s", cidr)
	}
	// One /30 per sandbox. The first is skipped so the block's own network
	// address is never handed to a tenant.
	slots := size / 4
	return &Allocator{cidr: ipnet.String(), base: ipnet.IP, slots: slots, used: make([]bool, slots)}, nil
}

// BlockCapacity reports how many sandboxes a block can address, which is a
// quarter of its addresses. The default /22 holds 255 -- far short of the
// plan's 2,000-resident target, which needs a /19. Surfaced as a number rather
// than left for an operator to discover at allocation #256.
func BlockCapacity(cidr string) (int, error) {
	a, err := NewAllocator(cidr)
	if err != nil {
		return 0, err
	}
	return a.slots - 1, nil
}

// Allocate returns the next free /30. Slot 0 is reserved so the block's own
// network address is never issued.
func (a *Allocator) Allocate() (Subnet, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := 0; i < a.slots; i++ {
		idx := (a.next + i) % a.slots
		if idx == 0 || a.used[idx] {
			continue
		}
		a.used[idx] = true
		a.next = (idx + 1) % a.slots
		return a.subnet(idx), nil
	}
	return Subnet{}, fmt.Errorf("address pool exhausted (%d sandboxes); size the node block at 4 addresses per sandbox", a.slots-1)
}

func ipToU32(ip net.IP) uint32 { return binary.BigEndian.Uint32(ip.To4()) }
func u32ToIP(v uint32) net.IP {
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, v)
	return ip
}

// Release frees the /30 containing ip. Takes any address in the subnet so a
// caller holding either end can hand it back.
func (a *Allocator) Release(ip net.IP) {
	a.mu.Lock()
	defer a.mu.Unlock()
	v4 := ip.To4()
	if v4 == nil {
		return
	}
	idx := int(ipToU32(v4)-ipToU32(a.base)) / 4
	if idx > 0 && idx < a.slots {
		a.used[idx] = false
	}
}

func (a *Allocator) InBlock(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	v := int(ipToU32(v4))
	base := int(ipToU32(a.base))
	return v >= base && v < base+a.slots*4
}

func (a *Allocator) Used() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, u := range a.used {
		if u {
			n++
		}
	}
	return n
}

// Reserve marks the /30 containing ip as in use, for a link that survived a
// restart. It fails if the address is outside the block or already taken.
func (a *Allocator) Reserve(ip net.IP) (Subnet, error) {
	if !a.InBlock(ip) {
		return Subnet{}, fmt.Errorf("address %s is outside the node block", ip)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	idx := int(ipToU32(ip)-ipToU32(a.base)) / 4
	if idx == 0 || a.used[idx] {
		return Subnet{}, fmt.Errorf("address %s is reserved or already in use", ip)
	}
	a.used[idx] = true
	return a.subnet(idx), nil
}

func (a *Allocator) subnet(idx int) Subnet {
	// Full 32-bit add: a per-octet carry truncates for blocks wider than
	// /16 -- and the plan's block is 100.64/10 -- so allocation #65536
	// silently collided with #1.
	net0 := ipToU32(a.base) + uint32(idx)*4
	return Subnet{Network: u32ToIP(net0), HostIP: u32ToIP(net0 + 1), GuestIP: u32ToIP(net0 + 2)}
}

// Manager programs sandbox networks.
type Manager struct {
	run       Runner
	alloc     *Allocator
	blockCIDR string
	dryRun    bool
	withTap   bool
	mtu       int
	bandwidth int      // Mbit/s per sandbox and direction, 0 = unlimited
	newRules  []string // rendered policy for new connections

	// ops serializes work on one sandbox. No other lock is held while
	// commands that belong to a single sandbox run, so a slow or hung command
	// delays that sandbox only.
	ops keyedMutex

	// mu guards in-memory state and is never held across a command: the
	// gateway takes it for every preview request.
	mu        sync.RWMutex
	uplink    string
	natReady  bool
	sandboxes map[string]*SandboxNet // complete and routable
	// leases holds every /30 whose link may still exist. It outlives the
	// entry in sandboxes when a teardown fails: reissuing the address of a
	// veth that is still there would route one tenant's traffic to another.
	leases map[string]Subnet

	// fwMu serializes changes to the table with the record of what is in it.
	fwMu     sync.Mutex
	policies map[string]*SandboxNet // sandboxes whose rules are in the table
	blocked  []string
	metered  bool // Counters is in use, so final readings are worth taking
	// banked is what earlier incarnations of a sandbox's kernel counters held.
	banked map[string]Counters
	// final is the last reading taken before a teardown that has not succeeded
	// yet. It is kept apart from banked because the counters may still exist:
	// adding it there would bill the same bytes on every retry.
	final map[string]Counters
}

type SandboxNet struct {
	ID        string
	Subnet    Subnet
	GuestIP   net.IP
	TapName   string
	NSName    string
	VethHost  string
	VethPeer  string
	GatewayIP net.IP
}

// Options configure a Manager. Zero values are sane for the kernel tier.
type Options struct {
	// WithTap creates a tap inside each namespace. Required by the hv
	// (Firecracker) tier, wrong for the kernel tier -- runsc attaches netstack
	// to whatever it finds in the namespace and two interfaces is ambiguous.
	WithTap bool
	// MTU for both ends of the veth. 0 means 1500.
	MTU int
	// Uplink is the host interface egress is masqueraded out of. Empty means
	// "discover the default route's interface".
	Uplink string
	// Policy for new connections: PolicyOpen (also the empty value) or
	// PolicyAllowlist. deniedCIDRs are unreachable under either.
	Policy string
	// Allow lists the destinations PolicyAllowlist opens.
	Allow []AllowRule
	// DNS lists the external resolvers sandboxes use. PolicyAllowlist opens
	// port 53 to them. Nothing on the host answers DNS for a sandbox.
	DNS []string
	// BandwidthMbit limits each sandbox in each direction. 0 means unlimited.
	BandwidthMbit int
	DryRun        bool
}

func NewManager(blockCIDR string, dryRun bool) (*Manager, error) {
	return NewManagerWithOptions(blockCIDR, Options{DryRun: dryRun, WithTap: true})
}

func NewManagerWithOptions(blockCIDR string, o Options) (*Manager, error) {
	alloc, err := NewAllocator(blockCIDR)
	if err != nil {
		return nil, err
	}
	newRules, err := newConnectionRules(o)
	if err != nil {
		return nil, err
	}
	if o.BandwidthMbit < 0 {
		return nil, fmt.Errorf("bandwidth limit must not be negative, got %d", o.BandwidthMbit)
	}
	if o.Uplink != "" && !validIface(o.Uplink) {
		return nil, fmt.Errorf("invalid uplink interface name %q", o.Uplink)
	}
	var r Runner = execRunner{timeout: commandTimeout}
	if o.DryRun {
		r = NewRecorder()
	}
	if o.MTU <= 0 {
		o.MTU = 1500
	}
	return &Manager{
		run:       r,
		alloc:     alloc,
		blockCIDR: alloc.cidr,
		dryRun:    o.DryRun,
		withTap:   o.WithTap,
		mtu:       o.MTU,
		bandwidth: o.BandwidthMbit,
		newRules:  newRules,
		uplink:    o.Uplink,
		sandboxes: map[string]*SandboxNet{},
		leases:    map[string]Subnet{},
		policies:  map[string]*SandboxNet{},
		banked:    map[string]Counters{},
		final:     map[string]Counters{},
	}, nil
}

// EnsureNodeEgress programs the parts of the egress path that cannot live in
// our own table. NAT does, see BaseRuleset. The other two are:
//
//  1. ip_forward. Off by default on most hosts; without it the veth is a
//     dead end.
//  2. A FORWARD accept. On any host running ufw or Docker the filter FORWARD
//     policy is DROP, and our own table cannot override it: every base chain
//     on a hook runs, so one table's accept does not undo another's drop. The
//     accept has to be in the chain that is dropping. This is the one place
//     the package adds rules outside its table; they match only our
//     interfaces and never replace or remove anything.
//
// Call it after EnsureBaseRuleset, so forwarding is never on without a policy.
func (m *Manager) EnsureNodeEgress() error {
	m.mu.RLock()
	ready := m.natReady
	m.mu.RUnlock()
	if ready {
		return nil
	}
	ctx := context.Background()
	uplink, err := m.resolveUplink(ctx)
	if err != nil {
		return err
	}
	if _, err := m.run.Run(ctx, "", "sysctl", "-qw", "net.ipv4.ip_forward=1"); err != nil {
		return fmt.Errorf("enable ip_forward: %w", err)
	}
	ifaces := vethPrefix + "+" // iptables spells the wildcard "+"
	accepts := [][]string{
		{"-i", ifaces, "-s", m.blockCIDR, "-o", uplink, "-j", "ACCEPT"},
		{"-i", uplink, "-d", m.blockCIDR, "-o", ifaces, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"},
	}
	for _, match := range accepts {
		// -C succeeds when the rule is already there, which keeps this from
		// stacking a duplicate on every boot. -w waits for the xtables lock,
		// which Docker holds while it starts.
		check := append([]string{"-w", "5", "-C", "FORWARD"}, match...)
		if _, err := m.run.Run(ctx, "", "iptables", check...); err == nil {
			continue
		}
		insert := append([]string{"-w", "5", "-I", "FORWARD", "1"}, match...)
		if _, err := m.run.Run(ctx, "", "iptables", insert...); err != nil {
			return fmt.Errorf("accept sandbox forwarding: %w", err)
		}
	}
	m.mu.Lock()
	m.natReady = true
	m.mu.Unlock()
	return nil
}

// EnsureBaseRuleset replaces the node-wide nftables table in one transaction,
// keeping the policies of the sandboxes this Manager set up. Idempotent.
func (m *Manager) EnsureBaseRuleset() error {
	return m.rebuildTable(context.Background())
}

func (m *Manager) rebuildTable(ctx context.Context) error {
	uplink, err := m.resolveUplink(ctx)
	if err != nil {
		return err
	}
	m.fwMu.Lock()
	defer m.fwMu.Unlock()
	// Replacing the table resets its counters, so carry the totals over. A
	// missing table has none to lose and is the case this must repair.
	var totals map[string]Counters
	if m.metered && len(m.policies) > 0 {
		if totals, err = m.readCounters(ctx); err != nil && !isNotFound(err) {
			return fmt.Errorf("save counters: %w", err)
		}
	}
	lines := BaseRuleset(nodePolicy{block: m.blockCIDR, uplink: uplink, newRules: m.newRules})
	for _, id := range sortedKeys(m.policies) {
		lines = append(lines, EgressRules(id, m.policies[id].GuestIP.String(), m.blockCIDR, uplink)...)
	}
	lines = append(lines, blockedRules(m.blocked)...)
	if err := m.applyNFT(ctx, lines); err != nil {
		return fmt.Errorf("program base ruleset: %w", err)
	}
	for id := range m.policies {
		m.bank(id, totals[id])
	}
	return nil
}

// applyNFT runs lines as one transaction: all of them take effect or none do.
func (m *Manager) applyNFT(ctx context.Context, lines []string) error {
	_, err := m.run.Run(ctx, strings.Join(lines, "\n")+"\n", "nft", "-f", "-")
	return err
}

// resolveUplink reports the configured uplink, or the default route's interface.
func (m *Manager) resolveUplink(ctx context.Context) (string, error) {
	m.mu.RLock()
	uplink := m.uplink
	m.mu.RUnlock()
	if uplink != "" {
		return uplink, nil
	}
	uplink, err := m.defaultUplink(ctx)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.uplink = uplink
	return uplink, nil
}

func (m *Manager) defaultUplink(ctx context.Context) (string, error) {
	out, err := m.run.Run(ctx, "", "ip", "route", "show", "default")
	if err != nil {
		return "", fmt.Errorf("find uplink: %w", err)
	}
	f := strings.Fields(string(out))
	for i := 0; i < len(f)-1; i++ {
		if f[i] == "dev" {
			return f[i+1], nil
		}
	}
	if m.dryRun {
		return "eth0", nil
	}
	return "", fmt.Errorf("no default route: set network.uplink_interface")
}

// The tap link inside an hv sandbox's namespace. The addresses are the same in
// every sandbox so that they stay valid when a snapshot is restored; NAT in the
// namespace maps them to the sandbox's own address. The guest must configure
// TapGuestIP/30 with TapGatewayIP as its default route.
const (
	TapGatewayIP = "169.254.0.1"
	TapGuestIP   = "169.254.0.2"
)

func (m *Manager) describe(sandboxID string, sub Subnet) *SandboxNet {
	return &SandboxNet{
		ID:        sandboxID,
		Subnet:    sub,
		GuestIP:   sub.GuestIP,
		TapName:   tapName(sandboxID),
		NSName:    nsPrefix + sandboxID,
		VethHost:  vethHost(sandboxID),
		VethPeer:  "vp" + shortID(sandboxID),
		GatewayIP: sub.HostIP,
	}
}

// Setup creates a fresh netns, veth, optional tap, bandwidth limit and firewall
// policy for one sandbox.
//
// Anything left under this sandbox's names is removed first, including a
// network this Manager set up earlier. Reusing one does not work: runsc takes
// the address off the interface when it starts, so a second start in the same
// namespace comes up with no network. Callers must therefore only call Setup
// when no machine is running for the sandbox.
func (m *Manager) Setup(sandboxID string) (_ *SandboxNet, err error) {
	if !ids.ValidSandboxID(sandboxID) {
		return nil, fmt.Errorf("refusing hostile sandbox id %q", sandboxID)
	}
	defer m.ops.lock(sandboxID)()
	ctx := context.Background()
	uplink, err := m.resolveUplink(ctx)
	if err != nil {
		return nil, err
	}
	if err := m.remove(ctx, sandboxID); err != nil {
		return nil, fmt.Errorf("clear leftover network: %w", err)
	}
	sub, err := m.alloc.Allocate()
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	m.leases[sandboxID] = sub
	m.mu.Unlock()
	n := m.describe(sandboxID, sub)

	// Everything created below is torn down together if ANY step fails.
	defer func() {
		if err == nil {
			return
		}
		if cerr := m.remove(ctx, sandboxID); cerr != nil {
			err = fmt.Errorf("%w; rollback: %w", err, cerr)
		}
	}()

	// The policy comes first: it matches by interface name, so it is in force
	// from the first packet the interface carries.
	if err := m.addPolicy(ctx, n, uplink); err != nil {
		return nil, fmt.Errorf("program sandbox policy: %w", err)
	}

	// The point-to-point link. A /30 per sandbox, NOT a routed /32.
	//
	// The /32 form is more frugal and does not work: gVisor's netstack cannot
	// source-select from a /32, so the sandbox gets ICMP but answers "Network
	// unreachable" to every TCP connect and UDP send. Confirmed on a live
	// sandbox. A /30 gives netstack a real subnet to bind against.
	steps := [][]string{
		{"ip", "netns", "add", n.NSName},
		{"ip", "link", "add", n.VethHost, "type", "veth", "peer", "name", n.VethPeer},
		{"ip", "link", "set", n.VethPeer, "netns", n.NSName},
		{"ip", "addr", "add", sub.HostIP.String() + "/30", "dev", n.VethHost},
		{"ip", "link", "set", n.VethHost, "mtu", strconv.Itoa(m.mtu)},
	}
	// Before the link comes up, so there is no unlimited moment.
	steps = append(steps, shapeCommands(n.VethHost, m.bandwidth)...)
	steps = append(steps,
		[]string{"ip", "link", "set", n.VethHost, "up"},
		[]string{"ip", "-n", n.NSName, "link", "set", "lo", "up"},
		[]string{"ip", "-n", n.NSName, "addr", "add", sub.GuestIP.String() + "/30", "dev", n.VethPeer},
		[]string{"ip", "-n", n.NSName, "link", "set", n.VethPeer, "mtu", strconv.Itoa(m.mtu)},
		[]string{"ip", "-n", n.NSName, "link", "set", n.VethPeer, "up"},
		[]string{"ip", "-n", n.NSName, "route", "add", "default", "via", sub.HostIP.String()},
	)
	for _, c := range steps {
		if _, err := m.run.Run(ctx, "", c[0], c[1:]...); err != nil {
			return nil, err
		}
	}
	// The tap is only for the hv tier: a Firecracker guest needs a tap to
	// attach its virtio-net device to. The kernel (gVisor) tier attaches
	// netstack straight to the veth and must NOT get one -- runsc would find
	// two interfaces and pick unpredictably.
	if m.withTap {
		if err := m.addTap(ctx, n); err != nil {
			return nil, fmt.Errorf("connect tap: %w", err)
		}
	}

	m.mu.Lock()
	m.sandboxes[sandboxID] = n
	m.mu.Unlock()
	return n, nil
}

// addTap creates the VM's tap and connects it to the veth. Forwarding alone is
// not enough: the VM's address differs from the sandbox's, so without NAT its
// packets are dropped as spoofed and previews reach the namespace, not the VM.
func (m *Manager) addTap(ctx context.Context, n *SandboxNet) error {
	nat := strings.Join(tapNATRules(n.VethPeer, n.GuestIP.String()), "\n") + "\n"
	if _, err := m.run.Run(ctx, nat, "ip", "netns", "exec", n.NSName, "nft", "-f", "-"); err != nil {
		return err
	}
	for _, c := range [][]string{
		// `ip link add <name> type tap` is NOT valid -- iproute2 answers
		// "Unknown device type". Taps are created with `ip tuntap`.
		{"ip", "-n", n.NSName, "tuntap", "add", "dev", n.TapName, "mode", "tap"},
		{"ip", "-n", n.NSName, "link", "set", n.TapName, "mtu", strconv.Itoa(m.mtu)},
		{"ip", "-n", n.NSName, "addr", "add", TapGatewayIP + "/30", "dev", n.TapName},
		{"ip", "-n", n.NSName, "link", "set", n.TapName, "up"},
		{"ip", "netns", "exec", n.NSName, "sysctl", "-qw", "net.ipv4.ip_forward=1"},
	} {
		if _, err := m.run.Run(ctx, "", c[0], c[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// shapeCommands limits both directions on the host side of the veth, where the
// guest cannot change it. The qdiscs die with the interface.
func shapeCommands(dev string, mbit int) [][]string {
	if mbit <= 0 {
		return nil
	}
	rate := strconv.Itoa(mbit) + "mbit"
	// A bucket must cover at least one timer tick (up to 10ms) of traffic or
	// the configured rate cannot be reached.
	burst := func(floor int) string { return strconv.Itoa(max(floor, mbit*1250)) }
	return [][]string{
		{"tc", "qdisc", "add", "dev", dev, "root", "tbf", "rate", rate, "burst", burst(256 << 10), "latency", "50ms"},
		{"tc", "qdisc", "add", "dev", dev, "handle", "ffff:", "ingress"},
		// The mtu is not the link's: a veth hands over unsegmented packets of
		// up to 64 KiB, and the policer drops anything above its default 2 KiB.
		{"tc", "filter", "add", "dev", dev, "parent", "ffff:", "protocol", "all", "prio", "1", "matchall",
			"action", "police", "rate", rate, "burst", burst(1 << 20), "mtu", "128kb", "conform-exceed", "drop/ok"},
	}
}

func (m *Manager) addPolicy(ctx context.Context, n *SandboxNet, uplink string) error {
	m.fwMu.Lock()
	defer m.fwMu.Unlock()
	if err := m.applyNFT(ctx, EgressRules(n.ID, n.GuestIP.String(), m.blockCIDR, uplink)); err != nil {
		return err
	}
	m.policies[n.ID] = n
	return nil
}

func (m *Manager) removePolicy(ctx context.Context, sandboxID string) error {
	m.fwMu.Lock()
	defer m.fwMu.Unlock()
	if m.metered && m.policies[sandboxID] != nil {
		// Keep the traffic since the last sample. If this read fails it is
		// lost: under-billing one interval beats leaving the network behind.
		if live, err := m.readCounters(ctx); err == nil {
			m.final[sandboxID] = m.final[sandboxID].atLeast(live[sandboxID])
		}
	}
	// TeardownRules creates whatever is missing, so "not found" can only mean
	// the whole table is gone, and the policy with it.
	if err := m.applyNFT(ctx, TeardownRules(sandboxID)); err != nil && !isNotFound(err) {
		return err
	}
	// Only now are the kernel's counters certain to be gone.
	m.bank(sandboxID, Counters{})
	delete(m.policies, sandboxID)
	return nil
}

// bank carries a sandbox's traffic over once its kernel counters are gone. live
// is their last reading. A teardown that reported a failure may have removed
// them all the same, and then only final still knows what they held.
func (m *Manager) bank(sandboxID string, live Counters) {
	if total := m.final[sandboxID].atLeast(live); total != (Counters{}) {
		m.banked[sandboxID] = m.banked[sandboxID].add(total)
	}
	delete(m.final, sandboxID)
}

// remove deletes everything that can exist under a sandbox's names, known to
// this Manager or not. The caller holds the sandbox's ops lock.
//
// The address is released only when everything is gone. On failure the lease
// stays, and calling Teardown or Setup again retries.
func (m *Manager) remove(ctx context.Context, sandboxID string) error {
	m.mu.Lock()
	delete(m.sandboxes, sandboxID) // stop routing previews first
	m.mu.Unlock()

	var errs []error
	// Deleting the namespace only drops its name while a process is still in
	// it, so the host end of the veth is deleted explicitly.
	for _, c := range [][]string{
		{"ip", "link", "del", vethHost(sandboxID)},
		{"ip", "netns", "del", nsPrefix + sandboxID},
	} {
		if _, err := m.run.Run(ctx, "", c[0], c[1:]...); err != nil && !isNotFound(err) {
			errs = append(errs, err)
		}
	}
	// Last, so the interface never exists without its policy.
	if err := m.removePolicy(ctx, sandboxID); err != nil {
		errs = append(errs, fmt.Errorf("remove sandbox policy: %w", err))
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if sub, ok := m.leases[sandboxID]; ok {
		m.alloc.Release(sub.GuestIP)
		delete(m.leases, sandboxID)
	}
	return nil
}

// Teardown removes a sandbox's network. It succeeds when nothing is left,
// whether or not this Manager created it.
func (m *Manager) Teardown(sandboxID string) error {
	if !ids.ValidSandboxID(sandboxID) {
		return fmt.Errorf("refusing hostile sandbox id %q", sandboxID)
	}
	defer m.ops.lock(sandboxID)()
	return m.remove(context.Background(), sandboxID)
}

func (m *Manager) Get(sandboxID string) (*SandboxNet, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, ok := m.sandboxes[sandboxID]
	return n, ok
}

const nsPrefix = "sb-"

func tapName(id string) string { return "tap" + shortID(id) }

func shortID(id string) string {
	if len(id) > 8 {
		id = id[len(id)-8:]
	}
	return id
}

// validIface accepts what the kernel does, minus characters that would need
// escaping in a ruleset.
func validIface(name string) bool {
	if name == "" || len(name) > 15 {
		return false
	}
	return !strings.ContainsFunc(name, func(r rune) bool {
		return r <= ' ' || r > '~' || strings.ContainsRune(`"\/*+`, r)
	})
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}

// keyedMutex is one mutex per key, kept only while someone uses it.
type keyedMutex struct {
	mu    sync.Mutex
	locks map[string]*keyLock
}

type keyLock struct {
	mu   sync.Mutex
	refs int
}

// lock blocks until the key is free and returns the unlock function.
func (k *keyedMutex) lock(key string) func() {
	k.mu.Lock()
	if k.locks == nil {
		k.locks = map[string]*keyLock{}
	}
	l := k.locks[key]
	if l == nil {
		l = &keyLock{}
		k.locks[key] = l
	}
	l.refs++
	k.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		k.mu.Lock()
		defer k.mu.Unlock()
		if l.refs--; l.refs == 0 {
			delete(k.locks, key)
		}
	}
}
