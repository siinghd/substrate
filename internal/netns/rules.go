package netns

import (
	"fmt"
	"net/netip"
	"strings"
)

const (
	// Table is the only nftables table this package creates, changes or
	// deletes. Other firewalls own the rest of the ruleset.
	Table = "substrate"

	// vethPrefix marks host-side interfaces as ours. It is deliberately
	// distinctive: the node-wide rules match it as a wildcard, so a prefix
	// another program might use would filter that program's traffic.
	vethPrefix = "sbv-"
	ourIfaces  = `"` + vethPrefix + `*"`

	// The maps are keyed by host-side interface name. That name is derived
	// from the sandbox id, so a policy can be removed without knowing the
	// address the sandbox had, for example after a restart.
	forwardMap = "sbmap"          // interface -> chain for forwarded packets
	inputMap   = "inmap"          // interface -> chain for packets to the host
	txMap      = "tx_ctr"         // interface -> counter, bytes sent by the sandbox
	rxMap      = "rx_ctr"         // interface -> counter, bytes received by it
	blockedSet = "egress_blocked" // interfaces cut off for exceeding a quota
	deniedSet  = "denied4"
	newConns   = "egress_new" // node policy for new connections

	txPrefix = "tx_"
	rxPrefix = "rx_"
)

// deniedCIDRs are never reachable from a sandbox, whatever the policy says:
// private, link-local (cloud metadata), CGNAT (which includes tailnets and
// Alibaba's 100.100.100.200 metadata service), multicast and reserved ranges.
var deniedCIDRs = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.168.0.0/16",
	"198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
}

// AllowRule opens one destination in the allowlist policy.
type AllowRule struct {
	CIDR  string
	Proto string // "tcp", "udp", "icmp", or empty for any
	Port  int    // 0 means any; needs tcp, udp or an empty Proto (both)
}

const (
	PolicyOpen      = "open"
	PolicyAllowlist = "allowlist"
)

// SandboxChain is the per-sandbox chain for forwarded packets.
func SandboxChain(sandboxID string) string { return "fw_" + sandboxID }

// inputChain is the per-sandbox chain for packets addressed to the host.
func inputChain(sandboxID string) string { return "in_" + sandboxID }

func vethHost(sandboxID string) string {
	// Linux limits interface names to 15 characters.
	return vethPrefix + sandboxID[len(sandboxID)-(15-len(vethPrefix)):]
}

// nodePolicy is what the node-wide ruleset depends on.
type nodePolicy struct {
	block  string
	uplink string
	// newRules are the lines of the egress_new chain, without the chain name.
	newRules []string
}

// BaseRuleset renders the node-wide table as one `nft -f` transaction. It
// replaces the whole table, so a restart cannot stack duplicate rules and an
// upgrade cannot leave an older rule ahead of a newer one. The caller appends
// the policies of sandboxes that must survive the rebuild.
//
// Every rule is scoped to the platform's own interfaces: this table sees all
// traffic on the host, and none of the rest is ours to filter.
//
// The security-relevant drops carry a `counter`. A silent drop is
// indistinguishable from a rule that never matches, which is precisely how a
// policy attached to an interface the host cannot see went unnoticed.
func BaseRuleset(p nodePolicy) []string {
	obj := func(kind, name, body string) string {
		return fmt.Sprintf("add %s inet %s %s %s", kind, Table, name, body)
	}
	rule := func(chain, body string) string {
		return fmt.Sprintf("add rule inet %s %s %s", Table, chain, body)
	}
	from, to := "iifname "+ourIfaces+" ", "oifname "+ourIfaces+" "

	lines := []string{
		// `delete` fails on a missing table; adding it first makes that a no-op.
		"add table inet " + Table,
		"delete table inet " + Table,
		"add table inet " + Table,

		obj("map", forwardMap, "{ type ifname : verdict ; }"),
		obj("map", inputMap, "{ type ifname : verdict ; }"),
		obj("map", txMap, "{ type ifname : counter ; }"),
		obj("map", rxMap, "{ type ifname : counter ; }"),
		obj("set", blockedSet, "{ type ifname ; }"),
		obj("set", deniedSet, "{ type ipv4_addr ; flags interval ; elements = { "+strings.Join(deniedCIDRs, ", ")+" } ; }"),

		obj("chain", "forward", "{ type filter hook forward priority 0 ; policy accept ; }"),
		obj("chain", "input", "{ type filter hook input priority -10 ; policy accept ; }"),
		obj("chain", "postrouting", "{ type nat hook postrouting priority 100 ; policy accept ; }"),
		// Accounting runs after every filter chain so dropped packets are not
		// billed. A packet crosses either forward or input/output, never both,
		// so nothing is counted twice.
		obj("chain", "acct_forward", "{ type filter hook forward priority 10 ; policy accept ; }"),
		obj("chain", "acct_input", "{ type filter hook input priority 10 ; policy accept ; }"),
		obj("chain", "acct_output", "{ type filter hook output priority 10 ; policy accept ; }"),
		"add chain inet " + Table + " " + newConns,

		// Rule #1 and #2: the metadata endpoint, for BOTH families.
		rule("forward", from+"ip daddr 169.254.0.0/16 counter drop"),
		rule("forward", from+"ip6 daddr fe80::/10 drop"),
		rule("forward", from+"ip6 daddr fd00:ec2::/64 drop"),
		rule("forward", from+"tcp dport 25 counter drop"),
		rule("forward", "iifname vmap @"+forwardMap),
		// A sandbox interface with no policy of its own must not fall through
		// to the chain's accept.
		rule("forward", from+"counter drop"),
		// Into a sandbox: only replies. Previews come from the gateway on this
		// host and never cross forward, so anything else here is a neighbour
		// bypassing the gateway's authorization.
		rule("forward", to+"ct state established,related accept"),
		rule("forward", to+"counter drop"),

		// Packets to any address the host owns arrive here, not in forward.
		rule("input", "iifname vmap @"+inputMap),
		rule("input", from+"counter drop"),

		// Sandbox addresses are not routable on the internet.
		rule("postrouting", fmt.Sprintf("ip saddr %s oifname %q masquerade", p.block, p.uplink)),

		rule("acct_forward", from+"counter name iifname map @"+txMap),
		rule("acct_forward", to+"counter name oifname map @"+rxMap),
		rule("acct_input", from+"counter name iifname map @"+txMap),
		rule("acct_output", to+"counter name oifname map @"+rxMap),
	}
	for _, r := range p.newRules {
		lines = append(lines, rule(newConns, r))
	}
	return lines
}

// EgressRules returns the per-sandbox chains, counters and dispatch entries.
//
// They match the HOST-SIDE veth end. The tap lives inside the sandbox's netns,
// so matching it in the host's chains could never fire.
//
// blockCIDR is the node's sandbox address block, used for peer isolation.
func EgressRules(sandboxID, guestIP, blockCIDR, uplink string) []string {
	fw, in, veth := SandboxChain(sandboxID), inputChain(sandboxID), vethHost(sandboxID)
	add := func(chain, body string) string {
		return fmt.Sprintf("add rule inet %s %s %s", Table, chain, body)
	}
	lines := []string{
		fmt.Sprintf("add chain inet %s %s", Table, fw),
		// ANTI-SPOOF FIRST: everything below reasons about addresses.
		add(fw, "ip saddr != "+guestIP+" counter drop"),
		// The filters below are IPv4 only, so v6 must not reach them.
		add(fw, "meta nfproto ipv6 counter drop"),
		add(fw, "iifname @"+blockedSet+" counter drop"),
		// PEER ISOLATION, then the special ranges.
		add(fw, "ip daddr "+blockCIDR+" counter drop"),
		add(fw, "ip daddr @"+deniedSet+" counter drop"),
		// Only the internet: not a bridge, VPN or tailnet the host is also on.
		add(fw, fmt.Sprintf("oifname != %q counter drop", uplink)),
		// The drops above precede this on purpose, so blocking a sandbox also
		// cuts its open connections. Their bandwidth is limited by tc.
		add(fw, "ct state established,related accept"),
		// Connection-rate limit, against scanning and SYN floods. The unit
		// after burst is required; without it nft rejects the rule.
		add(fw, "limit rate over 500/second burst 500 packets counter drop"),
		add(fw, "jump "+newConns),
		add(fw, "counter drop"),

		fmt.Sprintf("add chain inet %s %s", Table, in),
		// Also needed here: a forged source could otherwise match another
		// sandbox's established connection to the gateway.
		add(in, "ip saddr != "+guestIP+" counter drop"),
		add(in, "meta nfproto ipv6 counter drop"),
		add(in, "iifname @"+blockedSet+" counter drop"),
		// Replies to connections the host opened: the preview gateway.
		add(in, "ct state established,related accept"),
		add(in, "counter drop"),
	}
	return append(lines, hookRules(sandboxID, fw, in, veth)...)
}

// hookRules creates the named objects and the map elements pointing at them.
func hookRules(sandboxID, fw, in, veth string) []string {
	tx, rx := txPrefix+sandboxID, rxPrefix+sandboxID
	return []string{
		fmt.Sprintf("add counter inet %s %s", Table, tx),
		fmt.Sprintf("add counter inet %s %s", Table, rx),
		fmt.Sprintf("add element inet %s %s { %q : %q }", Table, txMap, veth, tx),
		fmt.Sprintf("add element inet %s %s { %q : %q }", Table, rxMap, veth, rx),
		fmt.Sprintf("add element inet %s %s { %q : jump %s }", Table, forwardMap, veth, fw),
		fmt.Sprintf("add element inet %s %s { %q : jump %s }", Table, inputMap, veth, in),
	}
}

// TeardownRules removes a sandbox's policy, whether all, some or none of it is
// there. `delete` fails on a missing object and would abort the transaction,
// so each object is first added, which is a no-op when it already exists.
func TeardownRules(sandboxID string) []string {
	fw, in, veth := SandboxChain(sandboxID), inputChain(sandboxID), vethHost(sandboxID)
	lines := []string{
		fmt.Sprintf("add chain inet %s %s", Table, fw),
		fmt.Sprintf("add chain inet %s %s", Table, in),
	}
	lines = append(lines, hookRules(sandboxID, fw, in, veth)...)
	// References go before the objects they point at.
	for _, m := range []string{forwardMap, inputMap, txMap, rxMap} {
		lines = append(lines, fmt.Sprintf("delete element inet %s %s { %q }", Table, m, veth))
	}
	for _, chain := range []string{fw, in} {
		lines = append(lines,
			fmt.Sprintf("flush chain inet %s %s", Table, chain),
			fmt.Sprintf("delete chain inet %s %s", Table, chain))
	}
	return append(lines,
		fmt.Sprintf("delete counter inet %s %s", Table, txPrefix+sandboxID),
		fmt.Sprintf("delete counter inet %s %s", Table, rxPrefix+sandboxID))
}

// blockedRules replaces the set of blocked interfaces.
func blockedRules(sandboxIDs []string) []string {
	lines := []string{fmt.Sprintf("flush set inet %s %s", Table, blockedSet)}
	if len(sandboxIDs) == 0 {
		return lines
	}
	names := make([]string, len(sandboxIDs))
	for i, id := range sandboxIDs {
		names[i] = fmt.Sprintf("%q", vethHost(id))
	}
	return append(lines, fmt.Sprintf("add element inet %s %s { %s }", Table, blockedSet, strings.Join(names, ", ")))
}

// newConnectionRules renders the node's policy for new connections.
func newConnectionRules(o Options) ([]string, error) {
	switch o.Policy {
	case "", PolicyOpen, PolicyAllowlist:
	default:
		return nil, fmt.Errorf("network egress policy must be %s or %s, got %q", PolicyOpen, PolicyAllowlist, o.Policy)
	}
	var rules []string
	for _, server := range o.DNS {
		addr, err := netip.ParseAddr(server)
		if err != nil || !addr.Is4() {
			return nil, fmt.Errorf("dns server %q is not an IPv4 address", server)
		}
		if d, ok := deniedBy(netip.PrefixFrom(addr, 32)); ok {
			return nil, fmt.Errorf("dns server %s is in %s, which sandboxes can never reach; use a public resolver", server, d)
		}
		rules = append(rules, "ip daddr "+addr.String()+" meta l4proto { tcp, udp } th dport 53 accept")
	}
	for _, a := range o.Allow {
		r, err := a.render()
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	if o.Policy != PolicyAllowlist {
		return []string{"accept"}, nil
	}
	return rules, nil
}

func (a AllowRule) render() (string, error) {
	prefix, err := netip.ParsePrefix(a.CIDR)
	if err != nil {
		addr, aerr := netip.ParseAddr(a.CIDR)
		if aerr != nil {
			return "", fmt.Errorf("egress allow entry %q: %w", a.CIDR, err)
		}
		prefix = netip.PrefixFrom(addr, addr.BitLen())
	}
	if !prefix.Addr().Is4() {
		return "", fmt.Errorf("egress allow entry %q: only IPv4 is supported", a.CIDR)
	}
	prefix = prefix.Masked()
	// The denies come first, so such an entry would silently do nothing.
	if d, ok := deniedBy(prefix); ok {
		return "", fmt.Errorf("egress allow entry %q is inside %s, which sandboxes can never reach", a.CIDR, d)
	}
	if a.Port < 0 || a.Port > 65535 {
		return "", fmt.Errorf("egress allow entry %q: port %d out of range", a.CIDR, a.Port)
	}
	match := "ip daddr " + prefix.String()
	switch {
	case a.Proto == "" && a.Port == 0:
	case a.Proto == "":
		match += fmt.Sprintf(" meta l4proto { tcp, udp } th dport %d", a.Port)
	case a.Proto == "icmp" && a.Port == 0:
		match += " meta l4proto icmp"
	case (a.Proto == "tcp" || a.Proto == "udp") && a.Port == 0:
		match += " meta l4proto " + a.Proto
	case a.Proto == "tcp" || a.Proto == "udp":
		match += fmt.Sprintf(" %s dport %d", a.Proto, a.Port)
	default:
		return "", fmt.Errorf("egress allow entry %q: unsupported proto %q with port %d", a.CIDR, a.Proto, a.Port)
	}
	return match + " accept", nil
}

// deniedBy returns the denied range that wholly contains p, if any.
func deniedBy(p netip.Prefix) (string, bool) {
	for _, c := range deniedCIDRs {
		d := netip.MustParsePrefix(c)
		if d.Bits() <= p.Bits() && d.Contains(p.Addr()) {
			return c, true
		}
	}
	return "", false
}

// tapNATRules links a microVM's fixed tap address to the sandbox's routable
// one, inside the sandbox's own namespace. The VM always believes it is
// tapGuestIP, which is what lets a snapshot be restored under any address.
func tapNATRules(vethPeer, guestIP string) []string {
	const t = "ip substrate_vm"
	return []string{
		"add table " + t,
		"add chain " + t + " prerouting { type nat hook prerouting priority -100 ; policy accept ; }",
		"add chain " + t + " postrouting { type nat hook postrouting priority 100 ; policy accept ; }",
		fmt.Sprintf("add rule %s prerouting iifname %q ip daddr %s dnat to %s", t, vethPeer, guestIP, TapGuestIP),
		// Only the VM's own address: a forged one stays unmapped and is
		// dropped by the host's anti-spoof rule.
		fmt.Sprintf("add rule %s postrouting oifname %q ip saddr %s snat to %s", t, vethPeer, TapGuestIP, guestIP),
	}
}
