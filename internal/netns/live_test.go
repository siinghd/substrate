//go:build linux

package netns

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// These tests program REAL network namespaces and REAL nftables rules, and send
// real packets through them. The unit tests only show what commands we intend
// to run; a policy that matched an interface invisible to the host namespace
// once passed every one of them.
//
// They need root and are skipped otherwise:
//
//	sudo -E env PATH="$PATH" go test ./internal/netns -run Live -count=1 -v
//
// Each test runs in a child process with its own network and mount namespace,
// which stands in for the host. Nothing reaches the real host's interfaces,
// routes, sysctls or firewall, and the kernel discards everything when the
// child exits, even if it crashes or is killed. So they are safe next to a
// running noded.

const (
	liveChildEnv = "SUBSTRATE_NETNS_LIVE_CHILD"
	liveBlock    = "100.64.0.0/22"

	// The simulated internet: a namespace behind the host's uplink that also
	// answers on addresses no sandbox may reach.
	liveHostIP   = "203.0.113.1"
	liveRouterIP = "203.0.113.2"
	livePublicIP = "198.51.100.10"
)

var liveForbidden = []string{"169.254.169.254", "10.0.0.1", "100.100.100.200", "192.168.1.1"}

// livePrivateHost reports whether the caller is in the private host and should
// run its body. Otherwise it has run the test in a child, or skipped it.
func livePrivateHost(t *testing.T) bool {
	t.Helper()
	if os.Getenv(liveChildEnv) == "1" {
		buildLiveHost(t)
		return true
	}
	if os.Geteuid() != 0 {
		t.Skip("live netns tests need root: run with sudo -E go test ./internal/netns -run Live")
	}
	for _, bin := range []string{"ip", "nft", "iptables", "sysctl", "tc"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not available", bin)
		}
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run", "^"+t.Name()+"$", "-test.v", "-test.count=1")
	cmd.Env = append(os.Environ(), liveChildEnv+"=1")
	// Unsharing the mount namespace here also makes its mounts private.
	cmd.SysProcAttr = &syscall.SysProcAttr{Unshareflags: syscall.CLONE_NEWNET | syscall.CLONE_NEWNS}
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("in the private host: %v", err)
	}
	return false
}

func sh(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v: %s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func buildLiveHost(t *testing.T) {
	t.Helper()
	// A private /run/netns, so namespace names cannot clash with the host's.
	if err := os.MkdirAll("/run/netns", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("tmpfs", "/run/netns", "tmpfs", 0, ""); err != nil {
		t.Fatalf("mount private /run/netns: %v", err)
	}
	for _, c := range []string{
		"ip link set lo up",
		"ip netns add inet",
		"ip link add up0 type veth peer name in0",
		"ip link set in0 netns inet",
		"ip addr add " + liveHostIP + "/24 dev up0",
		"ip link set up0 up",
		"ip route add default via " + liveRouterIP,
		"ip -n inet link set lo up",
		"ip -n inet addr add " + liveRouterIP + "/24 dev in0",
		"ip -n inet addr add " + livePublicIP + "/32 dev lo",
		"ip -n inet link set in0 up",
		// What ufw and Docker leave behind.
		"iptables -P FORWARD DROP",
	} {
		sh(t, strings.Fields(c)...)
	}
	for _, ip := range liveForbidden {
		sh(t, "ip", "-n", "inet", "addr", "add", ip+"/32", "dev", "lo")
	}
}

// liveManager prepares the host the way noded does at boot.
func liveManager(t *testing.T, o Options) *Manager {
	t.Helper()
	m, err := NewManagerWithOptions(liveBlock, o)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := m.Preflight(ctx); err != nil {
		t.Fatalf("Preflight: %v", err)
	}
	if err := m.Sweep(ctx, nil); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	if err := m.CheckBlock(ctx); err != nil {
		t.Fatalf("CheckBlock: %v", err)
	}
	if err := m.EnsureNodeEgress(); err != nil {
		t.Fatalf("EnsureNodeEgress: %v", err)
	}
	return m
}

func nftDump(t *testing.T) string {
	t.Helper()
	return sh(t, "nft", "list", "table", "inet", Table)
}

// inNS runs f on a thread that has joined a named namespace; empty means the
// private host. Sockets f creates stay in that namespace.
func inNS(ns string, f func() error) error {
	if ns == "" {
		return f()
	}
	done := make(chan error, 1)
	go func() {
		// Never unlocked: Go then discards the thread instead of reusing one
		// that is in the wrong namespace.
		runtime.LockOSThread()
		h, err := os.Open("/run/netns/" + ns)
		if err != nil {
			done <- err
			return
		}
		defer h.Close()
		if err := unix.Setns(int(h.Fd()), unix.CLONE_NEWNET); err != nil {
			done <- fmt.Errorf("join %s: %w", ns, err)
			return
		}
		done <- f()
	}()
	return <-done
}

// serve handles TCP connections to a port in a namespace.
func serve(t *testing.T, ns string, port int, handle func(net.Conn)) {
	t.Helper()
	var ln net.Listener
	err := inNS(ns, func() (err error) {
		ln, err = net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", port))
		return err
	})
	if err != nil {
		t.Fatalf("listen in %q: %v", ns, err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handle(c)
			}()
		}
	}()
}

func echo(c net.Conn) { io.Copy(c, c) }

func dial(ns, ip string, port int) (net.Conn, error) {
	var c net.Conn
	err := inNS(ns, func() (err error) {
		c, err = net.DialTimeout("tcp4", fmt.Sprintf("%s:%d", ip, port), 1500*time.Millisecond)
		return err
	})
	return c, err
}

func reaches(ns, ip string, port int) bool {
	c, err := dial(ns, ip, port)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func wantReach(t *testing.T, want bool, ns, ip string, port int, why string) {
	t.Helper()
	if got := reaches(ns, ip, port); got != want {
		t.Errorf("%s: %q -> %s:%d reachable = %v, want %v\n%s", why, ns, ip, port, got, want, nftDump(t))
	}
}

// openChain replaces a chain with a plain accept. Every "this is blocked"
// assertion needs such a control: without one, a failed connection could have
// any unrelated cause.
func openChain(t *testing.T, chain string) {
	t.Helper()
	sh(t, "nft", "flush", "chain", "inet", Table, chain)
	sh(t, "nft", "add", "rule", "inet", Table, chain, "accept")
}

// TestLiveSetupProgramsTheKernel: the commands the manager emits must actually
// be accepted by the kernel, and produce the topology and policy we claim.
func TestLiveSetupProgramsTheKernel(t *testing.T) {
	if !livePrivateHost(t) {
		return
	}
	const id = "sb_live000000001"
	mgr := liveManager(t, Options{WithTap: true, BandwidthMbit: 100})
	n := mustSetup(t, mgr, id)

	// The namespace, the tap inside it, and the host-side veth must all exist.
	if out := sh(t, "ip", "netns", "list"); !strings.Contains(out, n.NSName) {
		t.Fatalf("namespace %s not created: %s", n.NSName, out)
	}
	sh(t, "ip", "-n", n.NSName, "link", "show", n.TapName)
	sh(t, "ip", "link", "show", n.VethHost)
	if out := sh(t, "ip", "netns", "exec", n.NSName, "nft", "list", "ruleset"); !strings.Contains(out, "dnat to "+TapGuestIP) {
		t.Errorf("tap is not connected to the veth:\n%s", out)
	}
	if out := sh(t, "tc", "qdisc", "show", "dev", n.VethHost); !strings.Contains(out, "tbf") || !strings.Contains(out, "ingress") {
		t.Errorf("bandwidth limit not in place: %s", out)
	}

	// The policy must be live in the kernel, dispatched from the HOST-SIDE
	// interface, and the kernel must have accepted every rule.
	dump := nftDump(t)
	chains := []string{SandboxChain(id), inputChain(id)}
	for _, chain := range chains {
		if !strings.Contains(dump, "chain "+chain) {
			t.Fatalf("per-sandbox chain %s not in the kernel ruleset:\n%s", chain, dump)
		}
	}
	if !strings.Contains(dump, n.VethHost) {
		t.Fatalf("dispatch for %s not present; the policy is unreachable:\n%s", n.VethHost, dump)
	}
	if strings.Contains(dump, n.TapName) {
		t.Fatalf("policy references the tap, which the host namespace cannot match on:\n%s", dump)
	}
	for _, want := range []string{"169.254.0.0/16", liveBlock, n.GuestIP.String()} {
		if !strings.Contains(dump, want) {
			t.Errorf("kernel ruleset is missing %q:\n%s", want, dump)
		}
	}

	// Teardown must remove BOTH the namespace and the policy.
	if err := mgr.Teardown(id); err != nil {
		t.Fatalf("live Teardown: %v", err)
	}
	if out := sh(t, "ip", "netns", "list"); strings.Contains(out, n.NSName) {
		t.Errorf("namespace survived teardown: %s", out)
	}
	after := nftDump(t)
	for _, gone := range append(chains, n.VethHost, txPrefix+id, rxPrefix+id) {
		if strings.Contains(after, gone) {
			t.Errorf("%s survived teardown; policy outlives the sandbox:\n%s", gone, after)
		}
	}
	// Repeating it is harmless, also with the whole table missing.
	if err := mgr.Teardown(id); err != nil {
		t.Errorf("second teardown: %v", err)
	}
	sh(t, "nft", "delete", "table", "inet", Table)
	if err := mgr.Teardown(id); err != nil {
		t.Errorf("teardown without a table: %v", err)
	}
}

// TestLiveRulesetSurvivesManySandboxes: teardown must be complete, or the
// table grows for the life of the node.
func TestLiveRulesetSurvivesManySandboxes(t *testing.T) {
	if !livePrivateHost(t) {
		return
	}
	ids := []string{"sb_livemany00001", "sb_livemany00002", "sb_livemany00003"}
	mgr := liveManager(t, Options{WithTap: true})

	baseline := len(strings.Split(nftDump(t), "\n"))
	for cycle := 0; cycle < 3; cycle++ {
		for _, id := range ids {
			if _, err := mgr.Setup(id); err != nil {
				t.Fatalf("cycle %d setup %s: %v", cycle, id, err)
			}
		}
		for _, id := range ids {
			if err := mgr.Teardown(id); err != nil {
				t.Fatalf("cycle %d teardown %s: %v", cycle, id, err)
			}
		}
	}
	// After equal numbers of setups and teardowns the ruleset must be back to
	// its baseline size, not three cycles larger.
	if final := len(strings.Split(nftDump(t), "\n")); final != baseline {
		t.Fatalf("ruleset went from %d to %d lines across 3 create/destroy cycles:\n%s",
			baseline, final, nftDump(t))
	}
}

// TestLiveIPAllocatorReleasesAddresses: addresses must be reusable across
// cycles, or a node exhausts its block.
func TestLiveIPAllocatorReleasesAddresses(t *testing.T) {
	if !livePrivateHost(t) {
		return
	}
	const id = "sb_livealloc0001"
	mgr := liveManager(t, Options{WithTap: true})
	for i := 0; i < 5; i++ {
		if _, err := mgr.Setup(id); err != nil {
			t.Fatalf("iteration %d: %v", i, err)
		}
		if err := mgr.Teardown(id); err != nil {
			t.Fatalf("iteration %d teardown: %v", i, err)
		}
	}
	if used := mgr.alloc.Used(); used != 0 {
		t.Fatalf("%d addresses still marked in use after balanced setup/teardown", used)
	}
}

// TestLiveBaseRulesetIsIdempotent: F76, and other tables must stay as they are.
func TestLiveBaseRulesetIsIdempotent(t *testing.T) {
	if !livePrivateHost(t) {
		return
	}
	sh(t, "nft", "add table inet other; add chain inet other c { type filter hook input priority 0 ; policy accept ; }; add rule inet other c tcp dport 9 drop")
	other := sh(t, "nft", "list", "table", "inet", "other")
	mgr := liveManager(t, Options{Policy: PolicyAllowlist, Allow: []AllowRule{{CIDR: "0.0.0.0/0", Port: 443}}})
	mustSetup(t, mgr, idA)
	// Stateless: packet counts differ from one listing to the next.
	rules := func() string { return sh(t, "nft", "-s", "list", "table", "inet", Table) }
	want := rules()
	for range 2 {
		mustBase(t, mgr)
	}
	if got := rules(); got != want {
		t.Errorf("ruleset changed when programmed again:\n%s\nwas\n%s", got, want)
	}
	if got := sh(t, "nft", "list", "table", "inet", "other"); got != other {
		t.Errorf("another program's table changed:\n%s", got)
	}
}

// TestLivePacketLevelIsolation sends REAL PACKETS between two sandboxes and
// asserts the kernel drops them.
func TestLivePacketLevelIsolation(t *testing.T) {
	if !livePrivateHost(t) {
		return
	}
	mgr := liveManager(t, Options{})
	na, nb := mustSetup(t, mgr, "sb_livepkt000001"), mustSetup(t, mgr, "sb_livepkt000002")
	serve(t, nb.NSName, 8080, echo)

	// Only our own policy is under test, not the simulated Docker one.
	sh(t, "iptables", "-P", "FORWARD", "ACCEPT")
	openChain(t, SandboxChain(na.ID))
	openChain(t, SandboxChain(nb.ID))
	if !reaches(na.NSName, nb.GuestIP.String(), 8080) {
		t.Fatalf("control failed: %s cannot reach %s even with the policy removed", na.ID, nb.ID)
	}
	mustBase(t, mgr) // restores both policies
	wantReach(t, false, na.NSName, nb.GuestIP.String(), 8080, "peer isolation")

	// A forged source must be dropped by OUR rule. The reverse-path filter
	// would do it first and hide a broken rule, so it is switched off. Asserted
	// on the counter: no reply is expected either way.
	for _, k := range []string{"all", na.VethHost} {
		sh(t, "sysctl", "-qw", "net.ipv4.conf."+k+".rp_filter=0")
	}
	sh(t, "ip", "-n", na.NSName, "addr", "add", nb.GuestIP.String()+"/32", "dev", na.VethPeer)
	before := antiSpoofCount(t, SandboxChain(na.ID), na.GuestIP.String())
	err := inNS(na.NSName, func() error {
		c, err := net.DialUDP("udp4", &net.UDPAddr{IP: nb.GuestIP}, &net.UDPAddr{IP: net.ParseIP(livePublicIP), Port: 9})
		if err != nil {
			return err
		}
		defer c.Close()
		_, err = c.Write([]byte("forged"))
		return err
	})
	if err != nil {
		t.Fatalf("send forged packet: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if after := antiSpoofCount(t, SandboxChain(na.ID), na.GuestIP.String()); before < 0 || after <= before {
		t.Errorf("ANTI-SPOOF DID NOT FIRE: counter %d -> %d\n%s", before, after, nftDump(t))
	}
}

// antiSpoofCount reads the packet counter on a sandbox chain's anti-spoof rule.
func antiSpoofCount(t *testing.T, chain, guestIP string) int {
	t.Helper()
	for _, line := range strings.Split(sh(t, "nft", "list", "chain", "inet", Table, chain), "\n") {
		if !strings.Contains(line, "saddr != "+guestIP) || !strings.Contains(line, "counter") {
			continue
		}
		fields := strings.Fields(line)
		for i, f := range fields {
			if f == "packets" && i+1 < len(fields) {
				n := 0
				fmt.Sscanf(fields[i+1], "%d", &n)
				return n
			}
		}
	}
	return -1
}

// TestLiveHostIsUnreachable: F58. Nothing on the host answers a sandbox, while
// the gateway still reaches the sandbox and other traffic is unaffected.
func TestLiveHostIsUnreachable(t *testing.T) {
	if !livePrivateHost(t) {
		return
	}
	mgr := liveManager(t, Options{})
	n := mustSetup(t, mgr, idA)
	serve(t, "", 8080, echo)
	serve(t, n.NSName, 3000, echo)
	hostAddrs := []string{n.GatewayIP.String(), liveHostIP}

	for _, ip := range hostAddrs {
		wantReach(t, false, n.NSName, ip, 8080, "sandbox to host")
	}
	wantReach(t, true, "", n.GuestIP.String(), 3000, "gateway to sandbox")
	wantReach(t, true, "inet", liveHostIP, 8080, "unrelated client to host")

	// A neighbour that routes to the block must not bypass the gateway.
	sh(t, "ip", "-n", "inet", "route", "add", liveBlock, "via", liveHostIP)
	sh(t, "iptables", "-P", "FORWARD", "ACCEPT")
	wantReach(t, false, "inet", n.GuestIP.String(), 3000, "neighbour to sandbox")

	openChain(t, inputChain(idA))
	for _, ip := range hostAddrs {
		wantReach(t, true, n.NSName, ip, 8080, "control with the policy removed")
	}
}

// TestLiveEgress: the internet works, special ranges and SMTP do not (F69).
func TestLiveEgress(t *testing.T) {
	if !livePrivateHost(t) {
		return
	}
	mgr := liveManager(t, Options{})
	n := mustSetup(t, mgr, idA)
	serve(t, "inet", 80, echo)
	serve(t, "inet", 25, echo)

	wantReach(t, true, n.NSName, livePublicIP, 80, "internet")
	for _, ip := range liveForbidden {
		wantReach(t, false, n.NSName, ip, 80, "special range")
	}
	wantReach(t, false, n.NSName, livePublicIP, 25, "smtp")

	// Control: without our table (and its NAT, hence the route back) the same
	// destinations answer.
	sh(t, "nft", "delete", "table", "inet", Table)
	sh(t, "ip", "-n", "inet", "route", "add", liveBlock, "via", liveHostIP)
	for _, ip := range liveForbidden {
		if !reaches(n.NSName, ip, 80) {
			t.Errorf("control failed: %s does not answer even without the policy", ip)
		}
	}
	if !reaches(n.NSName, livePublicIP, 25) {
		t.Error("control failed: port 25 does not answer even without the policy")
	}
}

// TestLiveAllowlist: G21.
func TestLiveAllowlist(t *testing.T) {
	if !livePrivateHost(t) {
		return
	}
	mgr := liveManager(t, Options{
		Policy: PolicyAllowlist,
		DNS:    []string{liveRouterIP},
		Allow:  []AllowRule{{CIDR: livePublicIP + "/32", Proto: "tcp", Port: 443}, {CIDR: "0.0.0.0/0", Port: 81}},
	})
	n := mustSetup(t, mgr, idA)
	for _, p := range []int{53, 80, 81, 443} {
		serve(t, "inet", p, echo)
	}
	wantReach(t, true, n.NSName, livePublicIP, 443, "allowed")
	wantReach(t, true, n.NSName, livePublicIP, 81, "allowed by the wide entry")
	wantReach(t, true, n.NSName, liveRouterIP, 53, "configured resolver")
	wantReach(t, false, n.NSName, livePublicIP, 80, "other port")
	wantReach(t, false, n.NSName, liveRouterIP, 443, "other host")
	wantReach(t, false, n.NSName, livePublicIP, 53, "other resolver")
	for _, ip := range liveForbidden {
		wantReach(t, false, n.NSName, ip, 81, "a wide entry must not open special ranges")
	}
	openChain(t, newConns)
	wantReach(t, true, n.NSName, livePublicIP, 80, "control with the allowlist removed")
}

// push sends size bytes from one namespace to another and waits until all of
// them arrived. The receiver must run drain on the port.
func push(t *testing.T, ns, ip string, port, size int) {
	t.Helper()
	c, err := dial(ns, ip, port)
	if err != nil {
		t.Fatalf("connect %q -> %s:%d: %v", ns, ip, port, err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(60 * time.Second))
	if _, err := c.Write(make([]byte, size)); err != nil {
		t.Fatalf("send: %v", err)
	}
	c.(*net.TCPConn).CloseWrite()
	if _, err := io.ReadAll(c); err != nil {
		t.Fatalf("wait for receiver: %v", err)
	}
}

func drain(c net.Conn) { io.Copy(io.Discard, c) }

// TestLiveCounters: G2. Counted bytes match what was sent, on both paths.
func TestLiveCounters(t *testing.T) {
	if !livePrivateHost(t) {
		return
	}
	mgr := liveManager(t, Options{})
	n := mustSetup(t, mgr, idA)
	mustSetup(t, mgr, idB)
	serve(t, "inet", 80, drain)
	serve(t, "", 80, drain)
	serve(t, n.NSName, 80, drain)
	const size = 10 << 20
	read := func() map[string]Counters {
		t.Helper()
		got, err := mgr.Counters(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	near := func(what string, got uint64) {
		t.Helper()
		if got < size || float64(got) > size*1.05 {
			t.Errorf("%s: counted %d bytes for %d sent", what, got, size)
		}
	}
	read()
	push(t, n.NSName, livePublicIP, 80, size)
	first := read()
	near("to the internet", first[idA].TxBytes)
	// The host itself sends some multicast on every new link.
	if other := first[idB]; other.TxBytes != 0 || other.RxBytes > 64<<10 {
		t.Errorf("traffic counted for the wrong sandbox: %+v", other)
	}
	push(t, "", n.GuestIP.String(), 80, size)
	second := read()
	near("from the gateway", second[idA].RxBytes-first[idA].RxBytes)

	// Dropped traffic is not billed. First let the closed connections settle.
	time.Sleep(500 * time.Millisecond)
	settled := read()[idA].TxBytes
	reaches(n.NSName, "10.0.0.1", 80)
	if got := read()[idA].TxBytes; got != settled {
		t.Errorf("dropped packets were counted: %d -> %d", settled, got)
	}
	if err := mgr.Teardown(idA); err != nil {
		t.Fatal(err)
	}
	if got := read()[idA]; got.TxBytes < second[idA].TxBytes {
		t.Errorf("final reading lost: %+v", got)
	}
}

// TestLiveBlockedSandboxIsCutOff: G2. Open connections stop too.
func TestLiveBlockedSandboxIsCutOff(t *testing.T) {
	if !livePrivateHost(t) {
		return
	}
	ctx := context.Background()
	mgr := liveManager(t, Options{})
	n := mustSetup(t, mgr, idA)
	serve(t, "inet", 80, echo)
	c, err := dial(n.NSName, livePublicIP, 80)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	roundTrip := func(timeout time.Duration) error {
		c.SetDeadline(time.Now().Add(timeout))
		if _, err := c.Write([]byte("x")); err != nil {
			return err
		}
		_, err := io.ReadFull(c, make([]byte, 1))
		return err
	}
	if err := roundTrip(5 * time.Second); err != nil {
		t.Fatalf("control: %v", err)
	}
	if err := mgr.SetBlocked(ctx, map[string]bool{idA: true}); err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(1500 * time.Millisecond); err == nil {
		t.Error("an open connection still works while blocked")
	}
	wantReach(t, false, n.NSName, livePublicIP, 80, "new connection while blocked")
	if err := mgr.SetBlocked(ctx, nil); err != nil {
		t.Fatal(err)
	}
	wantReach(t, true, n.NSName, livePublicIP, 80, "after unblocking")
}

// TestLiveBandwidth: G22.
func TestLiveBandwidth(t *testing.T) {
	if !livePrivateHost(t) {
		return
	}
	const mbit = 10
	mgr := liveManager(t, Options{BandwidthMbit: mbit})
	n := mustSetup(t, mgr, idA)
	mbits := func(from, ip, to string) float64 {
		t.Helper()
		const skip, size = 2 << 20, 7 << 20 // the bucket lets the first 1 MiB through at once
		rate := make(chan float64, 1)
		port := 8000 + len(from)*2 + len(to) // distinct for each direction
		if mgr.bandwidth == 0 {
			port += 100
		}
		serve(t, to, port, func(c net.Conn) {
			io.CopyN(io.Discard, c, skip)
			start := time.Now()
			got, _ := io.Copy(io.Discard, c)
			rate <- float64(got) * 8 / 1e6 / time.Since(start).Seconds()
		})
		push(t, from, ip, port, size)
		return <-rate
	}
	up := mbits(n.NSName, livePublicIP, "inet")
	down := mbits("", n.GuestIP.String(), n.NSName)
	t.Logf("limited to %d Mbit/s: up %.1f, down %.1f", mbit, up, down)
	// Policing drops instead of queueing, so TCP may settle well below the
	// limit on the way up. Exceeding it is the failure that matters.
	if up > mbit*1.25 || up < mbit*0.3 {
		t.Errorf("upload ran at %.1f Mbit/s", up)
	}
	if down > mbit*1.25 || down < mbit*0.75 {
		t.Errorf("download ran at %.1f Mbit/s", down)
	}

	mgr.bandwidth = 0
	n = mustSetup(t, mgr, idA)
	up, down = mbits(n.NSName, livePublicIP, "inet"), mbits("", n.GuestIP.String(), n.NSName)
	t.Logf("control without a limit: up %.1f, down %.1f", up, down)
	if up < mbit*3 || down < mbit*3 {
		t.Errorf("control failed: slow even without a limit (up %.1f, down %.1f)", up, down)
	}
}

// TestLiveTapNAT: F72, F92. A veth pair with the tap's name and address stands
// in for the microVM, which needs KVM; the NAT under test is the same.
func TestLiveTapNAT(t *testing.T) {
	if !livePrivateHost(t) {
		return
	}
	mgr := liveManager(t, Options{WithTap: true})
	n := mustSetup(t, mgr, idA)
	for _, c := range []string{
		"ip netns add vm",
		"ip -n " + n.NSName + " link del " + n.TapName,
		"ip -n " + n.NSName + " link add " + n.TapName + " type veth peer name eth0 netns vm",
		"ip -n " + n.NSName + " addr add " + TapGatewayIP + "/30 dev " + n.TapName,
		"ip -n " + n.NSName + " link set " + n.TapName + " up",
		"ip -n vm addr add " + TapGuestIP + "/30 dev eth0",
		"ip -n vm link set eth0 up",
		"ip -n vm route add default via " + TapGatewayIP,
	} {
		sh(t, strings.Fields(c)...)
	}
	serve(t, "inet", 80, echo)
	serve(t, "vm", 3000, echo)
	wantReach(t, true, "vm", livePublicIP, 80, "VM to the internet")
	wantReach(t, true, "", n.GuestIP.String(), 3000, "gateway to the VM")
	for _, ip := range liveForbidden {
		wantReach(t, false, "vm", ip, 80, "VM to a special range")
	}
}

// TestLiveSweepAfterRestart: F60, F93, G20.
func TestLiveSweepAfterRestart(t *testing.T) {
	if !livePrivateHost(t) {
		return
	}
	serve(t, "inet", 80, echo)
	old := liveManager(t, Options{})
	kept := mustSetup(t, old, idA)
	mustSetup(t, old, idB)
	sh(t, "ip", "netns", "add", "sb-foreign")
	sh(t, "ip", "link", "add", "vbforeign0", "type", "veth", "peer", "name", "vbforeign1")

	m, err := NewManagerWithOptions(liveBlock, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Sweep(context.Background(), map[string]bool{idA: true}); err != nil {
		t.Fatal(err)
	}
	if err := m.CheckBlock(context.Background()); err != nil {
		t.Errorf("our own links count as foreign: %v", err)
	}
	spaces, links := sh(t, "ip", "netns", "list"), sh(t, "ip", "link", "show")
	if strings.Contains(spaces, idB) || strings.Contains(links, vethHost(idB)) || strings.Contains(nftDump(t), idB) {
		t.Errorf("leftovers of %s survived:\n%s\n%s", idB, spaces, links)
	}
	if !strings.Contains(spaces, "sb-foreign") || !strings.Contains(links, "vbforeign0") {
		t.Errorf("sweep removed objects that are not ours:\n%s\n%s", spaces, links)
	}
	wantReach(t, true, kept.NSName, livePublicIP, 80, "kept sandbox")
	if c := mustSetup(t, m, idC); c.GuestIP.Equal(kept.GuestIP) {
		t.Errorf("address %s of a live sandbox was issued again", c.GuestIP)
	}
	if err := m.Teardown(idA); err != nil {
		t.Errorf("teardown of an adopted sandbox: %v", err)
	}
}

// TestLiveRestartInPlaceHasNetwork: F61. runsc takes the address off the
// interface at start, so a second start must get a new namespace.
func TestLiveRestartInPlaceHasNetwork(t *testing.T) {
	if !livePrivateHost(t) {
		return
	}
	serve(t, "inet", 80, echo)
	mgr := liveManager(t, Options{})
	n := mustSetup(t, mgr, idA)
	sh(t, "ip", "-n", n.NSName, "addr", "flush", "dev", n.VethPeer)
	if reaches(n.NSName, livePublicIP, 80) {
		t.Fatal("control failed: the namespace works without its address")
	}
	n = mustSetup(t, mgr, idA)
	wantReach(t, true, n.NSName, livePublicIP, 80, "after a restart in place")
}
