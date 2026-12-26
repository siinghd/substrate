package netns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeHost is a Runner that models the kernel objects this package creates:
// namespaces, veths and the nftables table. Unlike the Recorder it refuses what
// a kernel would, such as creating a namespace twice, and it outlives a Manager,
// so restarts can be tested without root.
type fakeHost struct {
	mu     sync.Mutex
	spaces map[string]bool
	links  map[string]string // host interface -> address
	nft    fakeTable
	routes string
	fail   func(cmd string) error
	log    []string
}

type fakeTable struct {
	exists   bool
	chains   map[string][]string
	elements map[string]map[string]string // map or set -> key -> value
	counters map[string]uint64
}

func newFakeHost() *fakeHost {
	return &fakeHost{spaces: map[string]bool{}, links: map[string]string{}, routes: "[]"}
}

func notFound(cmd string) error {
	return &commandError{command: cmd, stderr: "Error: No such file or directory", err: errors.New("exit status 1")}
}

func (h *fakeHost) Run(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	cmd := name + " " + strings.Join(args, " ")
	h.log = append(h.log, cmd)
	if h.fail != nil {
		if err := h.fail(cmd); err != nil {
			return nil, err
		}
	}
	asJSON := func(key string, names []string) ([]byte, error) {
		items := []map[string]string{}
		for _, n := range names {
			items = append(items, map[string]string{key: n})
		}
		return json.Marshal(items)
	}
	switch {
	case cmd == "nft -f -":
		return nil, h.nft.apply(stdin)
	case cmd == "nft -j list counters table inet substrate":
		if !h.nft.exists {
			return nil, notFound(cmd)
		}
		var items []string
		for n, b := range h.nft.counters {
			items = append(items, fmt.Sprintf(`{"counter":{"family":"inet","table":"substrate","name":%q,"handle":1,"packets":1,"bytes":%d}}`, n, b))
		}
		return []byte(`{"nftables":[{"metainfo":{"version":"1.0.9"}},` + strings.Join(append(items, "{}"), ",") + "]}"), nil
	case cmd == "ip -j netns list":
		if len(h.spaces) == 0 {
			return nil, nil // what iproute2 prints
		}
		return asJSON("name", slices.Collect(maps.Keys(h.spaces)))
	case cmd == "ip -j link show type veth":
		return asJSON("ifname", slices.Collect(maps.Keys(h.links)))
	case cmd == "ip -j -4 route show table all":
		return []byte(h.routes), nil
	case strings.HasPrefix(cmd, "ip -j addr show dev "):
		addr, ok := h.links[args[4]]
		if !ok {
			return nil, notFound(cmd)
		}
		ip, _, _ := strings.Cut(addr, "/")
		return []byte(fmt.Sprintf(`[{"addr_info":[{"family":"inet","local":%q,"prefixlen":30}]}]`, ip)), nil
	case strings.HasPrefix(cmd, "ip netns add "):
		if h.spaces[args[2]] {
			return nil, fmt.Errorf("namespace %s: File exists", args[2])
		}
		h.spaces[args[2]] = true
	case strings.HasPrefix(cmd, "ip netns del "):
		if !h.spaces[args[2]] {
			return nil, notFound(cmd)
		}
		delete(h.spaces, args[2])
	case strings.HasPrefix(cmd, "ip link add "):
		if _, ok := h.links[args[2]]; ok {
			return nil, fmt.Errorf("link %s: File exists", args[2])
		}
		h.links[args[2]] = ""
	case strings.HasPrefix(cmd, "ip link del "):
		if _, ok := h.links[args[2]]; !ok {
			return nil, notFound(cmd)
		}
		delete(h.links, args[2])
	case strings.HasPrefix(cmd, "ip addr add "):
		h.links[args[4]] = args[2]
	}
	return nil, nil
}

// apply runs a script as one transaction.
func (tb *fakeTable) apply(script string) error {
	next := fakeTable{exists: tb.exists, chains: map[string][]string{}, elements: map[string]map[string]string{}, counters: maps.Clone(tb.counters)}
	for k, v := range tb.chains {
		next.chains[k] = slices.Clone(v)
	}
	for k, v := range tb.elements {
		next.elements[k] = maps.Clone(v)
	}
	for _, line := range strings.Split(strings.TrimSpace(script), "\n") {
		if err := next.exec(line); err != nil {
			return &commandError{command: line, stderr: err.Error(), err: errors.New("exit status 1")}
		}
	}
	*tb = next
	return nil
}

func (tb *fakeTable) exec(line string) error {
	missing := errors.New("Could not process rule: No such file or directory")
	f := strings.Fields(line)
	verb := f[0] + " " + f[1]
	if f[3] != Table || f[2] != "inet" {
		return fmt.Errorf("touches a foreign table: %s", line)
	}
	if verb == "add table" {
		if !tb.exists {
			*tb = fakeTable{exists: true, chains: map[string][]string{}, elements: map[string]map[string]string{}, counters: map[string]uint64{}}
		}
		return nil
	}
	if !tb.exists {
		return missing
	}
	if verb == "delete table" {
		*tb = fakeTable{}
		return nil
	}
	obj := f[4]
	_, chain := tb.chains[obj]
	switch verb {
	case "add map", "add set":
		if tb.elements[obj] == nil {
			tb.elements[obj] = map[string]string{}
		}
	case "add chain":
		if !chain {
			tb.chains[obj] = nil
		}
	case "add counter":
		if _, ok := tb.counters[obj]; !ok {
			tb.counters[obj] = 0
		}
	case "add rule":
		if !chain {
			return missing
		}
		tb.chains[obj] = append(tb.chains[obj], strings.Join(f[5:], " "))
	case "flush chain":
		if !chain {
			return missing
		}
		tb.chains[obj] = nil
	case "flush set":
		if tb.elements[obj] == nil {
			return missing
		}
		tb.elements[obj] = map[string]string{}
	case "add element", "delete element":
		set := tb.elements[obj]
		if set == nil {
			return missing
		}
		body := strings.Trim(strings.Join(f[5:], " "), "{} ")
		for _, item := range strings.Split(body, ", ") {
			key, value, _ := strings.Cut(item, " : ")
			key = strings.Trim(key, `"`)
			if verb == "delete element" {
				if _, ok := set[key]; !ok {
					return missing
				}
				delete(set, key)
				continue
			}
			if target, ok := strings.CutPrefix(value, "jump "); ok {
				if _, ok := tb.chains[target]; !ok {
					return missing
				}
			} else if value != "" {
				if _, ok := tb.counters[strings.Trim(value, `"`)]; !ok {
					return missing
				}
			}
			set[key] = value
		}
	case "delete chain", "delete counter":
		for _, set := range tb.elements {
			for _, v := range set {
				if v == "jump "+obj || strings.Trim(v, `"`) == obj {
					return errors.New("Device or resource busy")
				}
			}
		}
		if verb == "delete chain" {
			if !chain {
				return missing
			}
			delete(tb.chains, obj)
			return nil
		}
		if _, ok := tb.counters[obj]; !ok {
			return missing
		}
		delete(tb.counters, obj)
	default:
		return fmt.Errorf("unmodelled command: %s", line)
	}
	return nil
}

const (
	idA = "sb_aaaaaaaaaaaa1"
	idB = "sb_bbbbbbbbbbbb2"
	idC = "sb_cccccccccccc3"
)

func mustSetup(t *testing.T, m *Manager, id string) *SandboxNet {
	t.Helper()
	n, err := m.Setup(id)
	if err != nil {
		t.Fatalf("Setup(%s): %v", id, err)
	}
	return n
}

func mustBase(t *testing.T, m *Manager) {
	t.Helper()
	if err := m.EnsureBaseRuleset(); err != nil {
		t.Fatal(err)
	}
}

// F60: a teardown after a restart used to do nothing at all.
func TestTeardownRemovesSandboxesOfAPreviousProcess(t *testing.T) {
	h := newFakeHost()
	old := testManager(t, h, Options{})
	mustBase(t, old)
	mustSetup(t, old, idA)

	restarted := testManager(t, h, Options{})
	if err := restarted.Teardown(idA); err != nil {
		t.Fatal(err)
	}
	if len(h.spaces) != 0 || len(h.links) != 0 || h.nft.chains[SandboxChain(idA)] != nil {
		t.Fatalf("left behind: namespaces %v links %v chains %v", h.spaces, h.links, h.nft.chains)
	}
	if err := restarted.Teardown(idA); err != nil {
		t.Fatalf("second teardown: %v", err)
	}
}

// F60, F93, G20: leftovers go, everything that is not ours stays.
func TestSweepRemovesOnlyPlatformLeftovers(t *testing.T) {
	h := newFakeHost()
	old := testManager(t, h, Options{})
	mustBase(t, old)
	mustSetup(t, old, idA)
	mustSetup(t, old, idB)
	orphan := vethHost(idC) // its namespace is already gone
	h.links[orphan] = "100.64.0.13/30"
	legacy := "sb_legacy0000001" // named by the version before vethPrefix
	h.spaces[nsPrefix+legacy], h.links["vb"+shortID(legacy)] = true, "100.64.0.17/30"
	foreignNS := []string{"sb-", "sb-other", "sb-sb_short", "cni-1234", "sb-sb_UPPERCASE0000"}
	foreignLinks := []string{"veth335649f", "vbox0", "vb12345678", "sbv-", "sbv-short", "sbvx0000000000"}
	for _, n := range foreignNS {
		h.spaces[n] = true
	}
	for _, n := range foreignLinks {
		h.links[n] = "192.0.2.1/24"
	}

	m := testManager(t, h, Options{})
	if err := m.Sweep(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if len(h.spaces) != len(foreignNS) || len(h.links) != len(foreignLinks) {
		t.Fatalf("after sweep: namespaces %v links %v", h.spaces, h.links)
	}
	for _, n := range append(foreignNS, foreignLinks...) {
		if _, link := h.links[n]; !link && !h.spaces[n] {
			t.Errorf("sweep removed %q, which the platform did not create", n)
		}
	}
	if len(h.nft.elements[forwardMap]) != 0 || len(h.nft.counters) != 0 {
		t.Errorf("sweep left policies behind: %v", h.nft.elements)
	}
	mustSetup(t, m, idC) // no conflict with what was there
}

// A sandbox that survived keeps its address, and nobody else is given it.
func TestSweepAdoptsKeptSandboxes(t *testing.T) {
	h := newFakeHost()
	old := testManager(t, h, Options{})
	mustBase(t, old)
	kept := mustSetup(t, old, idA)
	mustSetup(t, old, idB)

	m := testManager(t, h, Options{})
	if err := m.Sweep(context.Background(), map[string]bool{idA: true, idB: false, idC: true}); err != nil {
		t.Fatal(err)
	}
	got, ok := m.Get(idA)
	if !ok || !got.GuestIP.Equal(kept.GuestIP) || !h.spaces[got.NSName] {
		t.Fatalf("kept sandbox not adopted: %+v", got)
	}
	if h.nft.elements[forwardMap][got.VethHost] == "" || h.nft.elements[inputMap][got.VethHost] == "" {
		t.Error("adopted sandbox has no policy")
	}
	if _, ok := m.Get(idB); ok || h.spaces[nsPrefix+idB] {
		t.Error("a sandbox mapped to false was kept")
	}
	if c := mustSetup(t, m, idC); c.GuestIP.Equal(kept.GuestIP) {
		t.Fatalf("address %s of a live sandbox was issued again", c.GuestIP)
	}
	// A later sweep must not remove what this process is running.
	if err := m.Sweep(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !h.spaces[nsPrefix+idA] || !h.spaces[nsPrefix+idC] {
		t.Error("sweep removed this manager's own sandboxes")
	}
}

func TestSweepReportsWhatItCannotRemove(t *testing.T) {
	h := newFakeHost()
	old := testManager(t, h, Options{})
	mustBase(t, old)
	mustSetup(t, old, idA)
	h.fail = failOn("ip link del "+vethHost(idA), "Operation not permitted")
	err := testManager(t, h, Options{}).Sweep(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "Operation not permitted") {
		t.Fatalf("sweep hid a failure: %v", err)
	}
	if h.nft.elements[forwardMap][vethHost(idA)] != "" {
		t.Error("the leftover interface still has a policy that lets it out")
	}
}

func failOn(cmd, stderr string) func(string) error {
	return func(c string) error {
		if c == cmd {
			return &commandError{command: c, stderr: stderr, err: errors.New("exit status 1")}
		}
		return nil
	}
}

// F61, F93: runsc strips the address from the namespace it joins, so a second
// start needs a new one, and leftovers must not make it fail.
func TestSetupAlwaysBuildsAFreshNamespace(t *testing.T) {
	h := newFakeHost()
	m := testManager(t, h, Options{})
	mustBase(t, m)
	first := mustSetup(t, m, idA)
	h.links[first.VethHost] = "" // the address is gone

	again := mustSetup(t, m, idA)
	if h.links[again.VethHost] != again.Subnet.HostIP.String()+"/30" {
		t.Fatalf("restarted sandbox has no address: %q", h.links[again.VethHost])
	}
	if used := m.alloc.Used(); used != 1 {
		t.Errorf("%d addresses in use for one sandbox", used)
	}
	restarted := testManager(t, h, Options{})
	if _, err := restarted.Setup(idA); err != nil {
		t.Errorf("first start after a restart fails on the leftover namespace: %v", err)
	}
}

// Reissuing the address of a link that still exists would cross tenants.
func TestFailedTeardownKeepsTheAddress(t *testing.T) {
	h := newFakeHost()
	m := testManager(t, h, Options{})
	mustBase(t, m)
	n := mustSetup(t, m, idA)

	h.fail = failOn("ip link del "+n.VethHost, "Device or resource busy")
	if err := m.Teardown(idA); err == nil || !strings.Contains(err.Error(), "Device or resource busy") {
		t.Fatalf("teardown error lost: %v", err)
	}
	if _, ok := m.Get(idA); ok {
		t.Error("previews are still routed to a sandbox being torn down")
	}
	if m.alloc.Used() != 1 {
		t.Fatal("address released while its link still exists")
	}
	h.fail = nil
	if err := m.Teardown(idA); err != nil {
		t.Fatal(err)
	}
	if m.alloc.Used() != 0 {
		t.Error("retry did not release the address")
	}
}

// Every step of Setup can fail; none may leave anything behind.
func TestSetupRollsBackFromEveryStep(t *testing.T) {
	probe := newFakeHost()
	pm := testManager(t, probe, Options{WithTap: true, BandwidthMbit: 10})
	mustBase(t, pm)
	probe.log = nil
	mustSetup(t, pm, idA)
	steps := len(probe.log)

	// The first three commands clear leftovers.
	for i := 3; i < steps; i++ {
		h := newFakeHost()
		m := testManager(t, h, Options{WithTap: true, BandwidthMbit: 10})
		mustBase(t, m)
		n, failed := 0, ""
		h.fail = func(cmd string) error {
			if n++; n == i+1 {
				failed = cmd
				return errors.New("injected")
			}
			return nil
		}
		if _, err := m.Setup(idA); err == nil {
			t.Fatalf("step %d (%s): failure not reported", i, failed)
		}
		if len(h.spaces) != 0 || len(h.links) != 0 || m.alloc.Used() != 0 || len(h.nft.counters) != 0 ||
			h.nft.elements[forwardMap][vethHost(idA)] != "" {
			t.Errorf("failure at %q left: ns %v links %v addresses %d nft %v", failed, h.spaces, h.links, m.alloc.Used(), h.nft.elements)
		}
	}
}

// F76: rules used to be appended again on every boot.
func TestBaseRulesetIsIdempotentAndKeepsSandboxes(t *testing.T) {
	h := newFakeHost()
	m := testManager(t, h, Options{})
	mustBase(t, m)
	mustSetup(t, m, idA)
	want := fmt.Sprint(h.nft)
	mustBase(t, m)
	if got := fmt.Sprint(h.nft); got != want {
		t.Fatalf("table changed on the second run:\n%s\nwas\n%s", got, want)
	}
	// Whatever an older version left in our table goes.
	h.nft.chains["forward"] = append([]string{"accept"}, h.nft.chains["forward"]...)
	mustBase(t, testManager(t, h, Options{}))
	if h.nft.chains["forward"][0] == "accept" {
		t.Error("an old rule stays ahead of the new ones")
	}
}

func (h *fakeHost) addTraffic(id string, tx, rx uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.nft.counters[txPrefix+id] += tx
	h.nft.counters[rxPrefix+id] += rx
}

func TestCounters(t *testing.T) {
	ctx := context.Background()
	h := newFakeHost()
	m := testManager(t, h, Options{})
	mustBase(t, m)
	mustSetup(t, m, idA)
	mustSetup(t, m, idB)
	read := func() map[string]Counters {
		t.Helper()
		h.log = nil
		got, err := m.Counters(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(h.log) != 1 {
			t.Errorf("reading took %d commands: %v", len(h.log), h.log)
		}
		return got
	}
	h.addTraffic(idA, 100, 7)
	if got := read(); got[idA] != (Counters{RxBytes: 7, TxBytes: 100}) || len(got) != 2 {
		t.Fatalf("got %v", got)
	}

	// Neither a table rebuild nor a restart in place loses or repeats bytes.
	mustBase(t, m)
	h.addTraffic(idA, 10, 0)
	mustSetup(t, m, idA)
	h.addTraffic(idA, 1, 0)
	if got := read()[idA].TxBytes; got != 111 {
		t.Errorf("total after rebuild and restart = %d, want 111", got)
	}

	// Traffic between the last sample and teardown is reported once more.
	h.addTraffic(idB, 50, 0)
	if err := m.Teardown(idB); err != nil {
		t.Fatal(err)
	}
	if got := read(); got[idB].TxBytes != 50 {
		t.Errorf("final reading lost: %v", got)
	}
	if got := read(); len(got) != 1 {
		t.Errorf("a removed sandbox is reported forever: %v", got)
	}

	h.nft = fakeTable{}
	if _, err := m.Counters(ctx); err == nil {
		t.Error("a missing table reads as no traffic")
	}
}

// TestFailedTeardownBillsTrafficOnce: every failed attempt used to add the
// sandbox's whole traffic to its bill again.
func TestFailedTeardownBillsTrafficOnce(t *testing.T) {
	for name, committed := range map[string]bool{"refused": false, "committed but reported as failed": true} {
		for _, rebuild := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, rebuild=%v", name, rebuild), func(t *testing.T) {
				h := newFakeHost()
				m := testManager(t, h, Options{})
				mustBase(t, m)
				mustSetup(t, m, idA)
				total := func(step string, want uint64) {
					t.Helper()
					got, err := m.Counters(context.Background())
					if err != nil || got[idA] != (Counters{RxBytes: want / 10, TxBytes: want}) {
						t.Errorf("%s: %+v (%v), want %d bytes sent", step, got[idA], err, want)
					}
				}
				total("before any traffic", 0)
				h.addTraffic(idA, 1000, 100)

				h.fail = func(cmd string) error {
					if cmd != "nft -f -" {
						return nil
					}
					if committed {
						if err := h.nft.apply(strings.Join(TeardownRules(idA), "\n")); err != nil {
							return err
						}
					}
					return errors.New("signal: killed")
				}
				for range 3 {
					if err := m.Teardown(idA); err == nil {
						t.Fatal("the injected failure did not happen")
					}
					total("after a failed teardown", 1000)
				}
				h.fail = nil
				if rebuild { // replaces the counters while the teardown is pending
					mustBase(t, m)
					total("after a rebuild", 1000)
				}
				if err := m.Teardown(idA); err != nil {
					t.Fatal(err)
				}
				total("final reading", 1000)
				if got, err := m.Counters(context.Background()); err != nil || len(got) != 0 {
					t.Errorf("still reported: %v (%v)", got, err)
				}
			})
		}
	}
}

func TestParseCountersRejectsGarbage(t *testing.T) {
	if _, err := parseCounters([]byte(`{"nftables":[`)); err == nil {
		t.Error("truncated output accepted")
	}
	got, err := parseCounters([]byte(`{"nftables":[{"counter":{"name":"tx_other","bytes":1}},{"counter":{"name":"foo","bytes":1}}]}`))
	if err != nil || len(got) != 0 {
		t.Errorf("got %v, %v", got, err)
	}
}

func TestSetBlocked(t *testing.T) {
	ctx := context.Background()
	h := newFakeHost()
	m := testManager(t, h, Options{})
	mustBase(t, m)
	mustSetup(t, m, idA)
	blocked := func(id string) bool { _, ok := h.nft.elements[blockedSet][vethHost(id)]; return ok }

	if err := m.SetBlocked(ctx, map[string]bool{idA: true, idB: false, idC: true}); err != nil {
		t.Fatal(err)
	}
	if !blocked(idA) || blocked(idB) || !blocked(idC) {
		t.Fatalf("blocked set: %v", h.nft.elements[blockedSet])
	}
	mustSetup(t, m, idA)
	mustBase(t, m)
	if !blocked(idA) || !blocked(idC) {
		t.Error("a restart or table rebuild lifted the block")
	}
	if err := m.SetBlocked(ctx, map[string]bool{`sb_" accept #`: true}); err == nil {
		t.Error("hostile id accepted")
	}
	if !blocked(idA) {
		t.Error("a refused call changed the set")
	}
	if err := m.SetBlocked(ctx, nil); err != nil || blocked(idA) {
		t.Errorf("unblock: %v, %v", err, h.nft.elements[blockedSet])
	}
	// The drop has to come before the accept of open connections.
	for _, chain := range []string{SandboxChain(idA), inputChain(idA)} {
		inOrder(t, strings.Join(h.nft.chains[chain], "\n"), "iifname @"+blockedSet+" counter drop", "established,related accept")
	}
}

// F77: a slow command for one sandbox must not stop previews or other creates.
func TestSlowSetupDoesNotBlockOthers(t *testing.T) {
	h := newFakeHost()
	entered, release := make(chan struct{}), make(chan struct{})
	r := runnerFunc(func(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
		if strings.Join(args, " ") == "netns add "+nsPrefix+idA {
			close(entered)
			<-release
		}
		return h.Run(ctx, stdin, name, args...)
	})
	m := testManager(t, r, Options{})
	mustBase(t, m)
	done := make(chan error, 1)
	go func() { _, err := m.Setup(idA); done <- err }()
	<-entered

	if _, ok := m.Get(idA); ok {
		t.Error("a half-built network is routable")
	}
	mustSetup(t, m, idB) // deadlocks the test if a shared lock is held
	if _, ok := m.Get(idB); !ok {
		t.Error("sandbox B not registered")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

type runnerFunc func(ctx context.Context, stdin, name string, args ...string) ([]byte, error)

func (f runnerFunc) Run(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	return f(ctx, stdin, name, args...)
}

func TestConcurrentUse(t *testing.T) {
	h := newFakeHost()
	m := testManager(t, h, Options{})
	mustBase(t, m)
	var wg sync.WaitGroup
	for i := range 24 {
		id := fmt.Sprintf("sb_%013d", i%8) // collide on purpose
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := m.Setup(id); err != nil {
				t.Error(err)
			}
			m.Get(id)
			if _, err := m.Counters(context.Background()); err != nil {
				t.Error(err)
			}
			if i%5 == 0 {
				if err := m.EnsureBaseRuleset(); err != nil {
					t.Error(err)
				}
			}
			if err := m.Teardown(id); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if m.alloc.Used() != 0 || len(h.spaces) != 0 || len(h.links) != 0 || len(m.ops.locks) != 0 {
		t.Errorf("left: %d addresses, %v, %v, %d locks", m.alloc.Used(), h.spaces, h.links, len(m.ops.locks))
	}
}

// F69: a VPN in the same range breaks routing without any error.
func TestCheckBlock(t *testing.T) {
	for _, tc := range []struct {
		name, routes string
		ok           bool
	}{
		{"none", ``, true},
		{"unrelated", `{"dst":"default","dev":"eth0"},{"dst":"172.17.0.0/16","dev":"docker0"},{"dst":"100.100.100.100","dev":"tailscale0"}`, true},
		{"our own", `{"dst":"100.64.0.4/30","dev":"` + vethHost(idA) + `"}`, true},
		{"vpn default halves", `{"dst":"0.0.0.0/1","dev":"wg0"}`, true},
		{"peer inside", `{"dst":"100.64.1.9","dev":"tailscale0","table":"52"}`, false},
		{"range around", `{"dst":"100.64.0.0/10","dev":"tailscale0"}`, false},
	} {
		h := newFakeHost()
		h.routes = "[" + tc.routes + "]"
		err := testManager(t, h, Options{}).CheckBlock(context.Background())
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
		if !tc.ok && err != nil && !strings.Contains(err.Error(), "tailscale0") {
			t.Errorf("%s: error does not name the interface: %v", tc.name, err)
		}
	}
}
