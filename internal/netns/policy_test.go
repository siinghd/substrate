package netns

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// F58: packets to an address the host owns go through input, not forward.
func TestHostIsUnreachableFromSandboxes(t *testing.T) {
	base := testBase(t, Options{})
	if !strings.Contains(strings.Join(base, "\n"), "type filter hook input") {
		t.Fatal("no input hook: every service on the host is reachable from a sandbox")
	}
	input := chainBody(base, "input")
	if last := input[len(input)-1]; last != `iifname "sbv-*" counter drop` {
		t.Errorf("a sandbox without a policy falls through to accept: %q", last)
	}
	own := chainBody(testEgress(), inputChain(testID))
	inOrder(t, strings.Join(own, "\n"), "saddr != 100.64.0.7 counter drop", "nfproto ipv6 counter drop", "established,related accept", "counter drop")
	for _, r := range own {
		if strings.HasSuffix(r, "accept") && r != "ct state established,related accept" {
			t.Errorf("sandbox may open connections to the host: %q", r)
		}
	}
}

// The hooks see every packet on the host. A rule that does not name our
// interfaces, or addresses only we use, filters somebody else's traffic.
func TestBaseRulesOnlyMatchOurInterfaces(t *testing.T) {
	for _, chain := range []string{"forward", "input", "acct_forward", "acct_input", "acct_output", "postrouting"} {
		rules := chainBody(testBase(t, Options{Policy: PolicyAllowlist}), chain)
		if len(rules) == 0 {
			t.Errorf("chain %s is empty", chain)
		}
		for _, r := range rules {
			scoped := false
			for _, p := range []string{`iifname "sbv-*" `, `oifname "sbv-*" `, "iifname vmap @", "ip saddr 100.64.0.0/22 "} {
				scoped = scoped || strings.HasPrefix(r, p)
			}
			if !scoped {
				t.Errorf("%s: unscoped rule %q", chain, r)
			}
		}
	}
	for _, line := range append(append(testBase(t, Options{}), testEgress()...), TeardownRules(testID)...) {
		if f := strings.Fields(line); f[2] != "inet" || f[3] != Table {
			t.Errorf("touches another table: %q", line)
		}
		if strings.Contains(line, "flush ruleset") {
			t.Errorf("flushes other firewalls: %q", line)
		}
	}
}

// F68, F69: every drop has to come before the accept of open connections.
func TestEstablishedTrafficIsStillFiltered(t *testing.T) {
	rules := strings.Join(chainBody(testEgress(), SandboxChain(testID)), "\n")
	for _, drop := range []string{"saddr != ", "@" + blockedSet, "daddr @" + deniedSet, `oifname != "eth0"`} {
		inOrder(t, rules, drop, "established,related accept")
	}
	forward := strings.Join(chainBody(testBase(t, Options{}), "forward"), "\n")
	inOrder(t, forward, "iifname vmap @"+forwardMap, "established,related accept")
	if strings.HasPrefix(forward, "ct state") || strings.Contains(forward, "\nct state") {
		t.Error("the node-wide chain accepts open connections before the sandbox's own policy")
	}
}

func TestSpecialRangesAreDenied(t *testing.T) {
	base := strings.Join(testBase(t, Options{}), "\n")
	for _, r := range []string{"100.64.0.0/10", "169.254.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
		"0.0.0.0/8", "127.0.0.0/8", "192.0.0.0/24", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4"} {
		_, set, _ := strings.Cut(base, "add set inet substrate "+deniedSet)
		set, _, _ = strings.Cut(set, "\n")
		if !strings.Contains(set, r) {
			t.Errorf("%s is not denied", r)
		}
	}
}

func TestAllowlist(t *testing.T) {
	open := chainBody(testBase(t, Options{}), newConns)
	if len(open) != 1 || open[0] != "accept" {
		t.Errorf("open policy: %q", open)
	}
	got := chainBody(testBase(t, Options{
		Policy: PolicyAllowlist,
		DNS:    []string{"1.1.1.1"},
		Allow: []AllowRule{
			{CIDR: "203.0.113.7/24", Proto: "tcp", Port: 443},
			{CIDR: "198.51.100.9", Proto: "udp"},
			{CIDR: "192.0.2.0/24", Port: 80},
			{CIDR: "192.0.2.0/24", Proto: "icmp"},
			{CIDR: "0.0.0.0/0", Proto: "tcp", Port: 22},
			{CIDR: "8.8.8.0/24"},
		},
	}), newConns)
	want := []string{
		"ip daddr 1.1.1.1 meta l4proto { tcp, udp } th dport 53 accept",
		"ip daddr 203.0.113.0/24 tcp dport 443 accept",
		"ip daddr 198.51.100.9/32 meta l4proto udp accept",
		"ip daddr 192.0.2.0/24 meta l4proto { tcp, udp } th dport 80 accept",
		"ip daddr 192.0.2.0/24 meta l4proto icmp accept",
		"ip daddr 0.0.0.0/0 tcp dport 22 accept",
		"ip daddr 8.8.8.0/24 accept",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if empty := chainBody(testBase(t, Options{Policy: PolicyAllowlist}), newConns); len(empty) != 0 {
		t.Errorf("an empty allowlist accepts %q", empty)
	}
	// Whatever the allowlist does not accept meets the final drop, and an
	// entry cannot open a denied range because the denies come first.
	inOrder(t, strings.Join(chainBody(testEgress(), SandboxChain(testID)), "\n"), "@"+deniedSet, "jump "+newConns, "counter drop")
}

func TestOptionsAreValidated(t *testing.T) {
	for name, o := range map[string]Options{
		"unknown policy":      {Policy: "allow-list"},
		"negative bandwidth":  {BandwidthMbit: -1},
		"hostile uplink":      {Uplink: `eth0" accept`},
		"metadata allowed":    {Policy: PolicyAllowlist, Allow: []AllowRule{{CIDR: "169.254.169.254"}}},
		"private allowed":     {Policy: PolicyAllowlist, Allow: []AllowRule{{CIDR: "10.1.0.0/16", Proto: "tcp", Port: 443}}},
		"not a cidr":          {Policy: PolicyAllowlist, Allow: []AllowRule{{CIDR: "example.com"}}},
		"ipv6":                {Policy: PolicyAllowlist, Allow: []AllowRule{{CIDR: "2001:db8::/32"}}},
		"unknown proto":       {Policy: PolicyAllowlist, Allow: []AllowRule{{CIDR: "192.0.2.1", Proto: "sctp"}}},
		"icmp with port":      {Policy: PolicyAllowlist, Allow: []AllowRule{{CIDR: "192.0.2.1", Proto: "icmp", Port: 1}}},
		"port out of range":   {Policy: PolicyAllowlist, Allow: []AllowRule{{CIDR: "192.0.2.1", Proto: "tcp", Port: 70000}}},
		"bad entry when open": {Allow: []AllowRule{{CIDR: "nonsense"}}},
		"private resolver":    {DNS: []string{"10.0.0.2"}},
		"resolver name":       {DNS: []string{"dns.example"}},
	} {
		if _, err := NewManagerWithOptions("100.64.0.0/22", o); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// G22
func TestBandwidthLimitIsAppliedBeforeTheLinkIsUp(t *testing.T) {
	rec := NewRecorder()
	n := mustSetup(t, testManager(t, rec, Options{BandwidthMbit: 100}), testID)
	inOrder(t, strings.Join(rec.Commands(), "\n"),
		"ip link add "+n.VethHost,
		"tc qdisc add dev "+n.VethHost+" root tbf rate 100mbit burst 262144 latency 50ms",
		"tc qdisc add dev "+n.VethHost+" handle ffff: ingress",
		"tc filter add dev "+n.VethHost+" parent ffff: protocol all prio 1 matchall action police rate 100mbit burst 1048576 mtu 128kb conform-exceed drop/ok",
		"ip link set "+n.VethHost+" up")

	rec = NewRecorder()
	mustSetup(t, testManager(t, rec, Options{}), testID)
	if joined := strings.Join(rec.Commands(), "\n"); strings.Contains(joined, "tc ") {
		t.Errorf("0 means unlimited, but:\n%s", joined)
	}
}

func TestProbeShapingCleansUp(t *testing.T) {
	h := newFakeHost()
	h.fail = func(cmd string) error {
		if strings.HasPrefix(cmd, "tc filter") {
			return errors.New("Unknown filter \"matchall\"")
		}
		return nil
	}
	err := testManager(t, h, Options{BandwidthMbit: 10}).probeShaping(context.Background())
	if err == nil || !strings.Contains(err.Error(), "act_police") || !strings.Contains(err.Error(), "matchall") {
		t.Errorf("unhelpful error: %v", err)
	}
	if len(h.links) != 0 {
		t.Errorf("probe interface left behind: %v", h.links)
	}
}

// F72, F92: without NAT the VM's packets are dropped as spoofed and previews
// reach the namespace instead of the VM.
func TestTapIsConnectedToTheVeth(t *testing.T) {
	rec := NewRecorder()
	n := mustSetup(t, testManager(t, rec, Options{WithTap: true}), testID)
	joined := strings.Join(rec.Commands(), "\n")
	inOrder(t, joined,
		"ip netns exec "+n.NSName+" nft -f -",
		`prerouting iifname "`+n.VethPeer+`" ip daddr `+n.GuestIP.String()+" dnat to 169.254.0.2",
		`postrouting oifname "`+n.VethPeer+`" ip saddr 169.254.0.2 snat to `+n.GuestIP.String(),
		"addr add 169.254.0.1/30 dev "+n.TapName,
		"ip netns exec "+n.NSName+" sysctl -qw net.ipv4.ip_forward=1")

	rec = NewRecorder()
	mustSetup(t, testManager(t, rec, Options{}), testID)
	if joined := strings.Join(rec.Commands(), "\n"); strings.Contains(joined, "nat to") || strings.Contains(joined, "tuntap") {
		t.Errorf("the kernel tier got a tap:\n%s", joined)
	}
}

// F77: iptables must wait for the lock Docker holds at boot, and the accepts it
// adds to the host's chain must match nothing but sandbox interfaces.
func TestNodeEgressRulesWaitAndAreScoped(t *testing.T) {
	var cmds []string
	r := runnerFunc(func(_ context.Context, _, name string, args ...string) ([]byte, error) {
		cmd := name + " " + strings.Join(args, " ")
		cmds = append(cmds, cmd)
		if strings.Contains(cmd, " -C ") {
			return nil, errors.New("exit status 1")
		}
		return nil, nil
	})
	m := testManager(t, r, Options{})
	for range 2 {
		if err := m.EnsureNodeEgress(); err != nil {
			t.Fatal(err)
		}
	}
	inserts := 0
	for _, c := range cmds {
		if !strings.HasPrefix(c, "iptables ") {
			continue
		}
		if !strings.HasPrefix(c, "iptables -w 5 ") {
			t.Errorf("does not wait for the xtables lock: %s", c)
		}
		if !strings.Contains(c, "-i sbv-+ ") && !strings.Contains(c, "-o sbv-+ ") {
			t.Errorf("not limited to sandbox interfaces: %s", c)
		}
		if strings.Contains(c, " -I ") {
			inserts++
		}
	}
	if inserts != 2 {
		t.Errorf("%d rules inserted, want 2:\n%s", inserts, strings.Join(cmds, "\n"))
	}
}

func TestExecRunnerReportsStderrAndTimesOut(t *testing.T) {
	ctx := context.Background()
	r := execRunner{timeout: 10 * time.Second}
	out, err := r.Run(ctx, "from stdin", "cat")
	if err != nil || string(out) != "from stdin" {
		t.Fatalf("stdin: %q, %v", out, err)
	}
	_, err = r.Run(ctx, "", "sh", "-c", "echo the reason >&2; exit 3")
	if err == nil || !strings.Contains(err.Error(), "the reason") || isNotFound(err) {
		t.Errorf("stderr lost: %v", err)
	}
	if _, err = r.Run(ctx, "", "sh", "-c", "echo 'Cannot find device x' >&2; exit 1"); !isNotFound(err) {
		t.Errorf("not recognised as missing: %v", err)
	}
	if _, err = r.Run(ctx, "", "/no/such/binary"); err == nil || isNotFound(err) {
		t.Errorf("a missing tool must not look like a finished teardown: %v", err)
	}

	start := time.Now()
	_, err = execRunner{timeout: 100 * time.Millisecond}.Run(ctx, "", "sh", "-c", "sleep 5; true")
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 4*time.Second {
		t.Errorf("hung command: %v after %v", err, time.Since(start))
	}
}

// nft parses its input before it needs any privilege, so syntax can be checked
// without root. Whether the kernel accepts the result is for the live tests.
func TestRulesetsParse(t *testing.T) {
	nft, err := exec.LookPath("nft")
	if err != nil {
		t.Skip("nft not installed")
	}
	syntaxError := func(lines []string) string {
		cmd := exec.Command(nft, "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(strings.Join(lines, "\n") + "\n")
		out, _ := cmd.CombinedOutput() // fails without root even when valid
		if strings.Contains(string(out), "syntax error") {
			return string(out)
		}
		return ""
	}
	if syntaxError([]string{"add rule inet t c limit rate 500/second burst 500 accept"}) == "" {
		t.Skip("this nft does not report syntax errors without privileges")
	}
	allowlist := Options{Policy: PolicyAllowlist, DNS: []string{"1.1.1.1"}, Allow: []AllowRule{
		{CIDR: "203.0.113.0/24", Proto: "tcp", Port: 443}, {CIDR: "192.0.2.1"}, {CIDR: "192.0.2.2", Port: 80},
		{CIDR: "192.0.2.3", Proto: "udp"}, {CIDR: "192.0.2.4", Proto: "icmp"},
	}}
	for name, lines := range map[string][]string{
		"base":      testBase(t, Options{}),
		"allowlist": testBase(t, allowlist),
		"sandbox":   testEgress(),
		"teardown":  TeardownRules(testID),
		"block":     blockedRules([]string{idA, idB}),
		"unblock":   blockedRules(nil),
		"tap nat":   tapNATRules("vpcdef1234", "100.64.0.6"),
	} {
		if msg := syntaxError(lines); msg != "" {
			t.Errorf("%s: %s", name, msg)
		}
	}
}
