package cell

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	dto "github.com/prometheus/client_model/go"

	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/store"
)

func (f *fleet) report(n *Node, rep link.Report) link.ReportReply {
	f.t.Helper()
	body, err := json.Marshal(rep)
	f.must(err)
	w := httptest.NewRecorder()
	f.srv.NodeReport(w, httptest.NewRequest("POST", "/", bytes.NewReader(body)), n)
	var reply link.ReportReply
	f.must(json.Unmarshal(w.Body.Bytes(), &reply))
	if w.Code != 200 {
		f.t.Fatalf("report: %d %s", w.Code, w.Body)
	}
	return reply
}

func (f *fleet) heartbeat(n *Node, hb link.Heartbeat) (int, link.HeartbeatReply) {
	f.t.Helper()
	if hb.APIAddr == "" {
		hb.APIAddr = "127.0.0.1:1"
	}
	if hb.Tier == "" {
		hb.Tier = "process"
	}
	hb.MemTotalMiB, hb.MemAvailableMiB = 4096, -1
	body, err := json.Marshal(hb)
	f.must(err)
	w := httptest.NewRecorder()
	f.srv.NodeHeartbeat(w, httptest.NewRequest("POST", "/", bytes.NewReader(body)), n)
	var reply link.HeartbeatReply
	f.must(json.Unmarshal(w.Body.Bytes(), &reply))
	return w.Code, reply
}

func sample(sandboxID string, at time.Time) link.Usage {
	return link.Usage{SandboxID: sandboxID, TSMillis: at.UnixMilli(), CPUUS: 1000, MemPeakKB: 1000, TxBytes: 10, Running: true, IntervalS: 15}
}

// ---- what a node may put on the books ----

func TestImpossibleUsageIsNotBooked(t *testing.T) {
	f := newFleet(t)
	n := f.join("org_own", "127.0.0.1:1", 4096)
	sb := f.place(n)
	now := time.Now()
	f.must(f.st.SetOrgEgressQuota(t.Context(), "org_own", 5))
	f.report(n, link.Report{Usage: []link.Usage{sample(sb.ID, now)}})

	hostile := []func(*link.Usage){
		func(u *link.Usage) { u.CPUUS = math.MaxInt64 },
		func(u *link.Usage) { u.TxBytes = math.MaxInt64 },
		func(u *link.Usage) { u.RxBytes = math.MaxInt64 },
		func(u *link.Usage) { u.MemPeakKB = math.MaxInt64 },
		func(u *link.Usage) { u.MemPeakKB = 4 << 20 }, // the sandbox has 64 MiB
		func(u *link.Usage) { u.IntervalS = math.MaxInt64 },
		func(u *link.Usage) { u.IntervalS = maxInterval + 1 },
		func(u *link.Usage) { u.TxBytes = -1 },
		func(u *link.Usage) { u.TSMillis = now.AddDate(-1, 0, 0).UnixMilli() },
	}
	var rep link.Report
	for i, change := range hostile {
		for j := range 2 {
			u := sample(sb.ID, now.Add(-time.Duration(2*i+j+1)*time.Millisecond))
			change(&u)
			rep.Usage = append(rep.Usage, u)
		}
	}
	f.report(n, rep)
	if c := f.count(`SELECT COUNT(*) FROM usage_samples`); c != 1 {
		t.Errorf("%d samples stored, want 1", c)
	}
	e, err := f.st.OrgEgressState(t.Context(), "org_own", now)
	f.must(err)
	if e.TxBytes != 10 || !e.Exceeded() {
		t.Errorf("egress %+v", e)
	}
	rows, err := f.st.UsageRollup(t.Context(), store.UsageFilter{OrgID: "org_own", GroupBy: "project_id"})
	f.must(err)
	if len(rows) != 1 || rows[0].MemKBSeconds != 15000 {
		t.Errorf("usage %+v", rows)
	}
}

// Each sample is plausible, but an hour has only so many seconds.
func TestAnHourHoldsOnlyAnHourOfUsage(t *testing.T) {
	f := newFleet(t)
	n := f.join("org_own", "127.0.0.1:1", 4096)
	sb := f.place(n)
	hour := time.Now().Add(-2 * time.Hour).Truncate(time.Hour)
	var full, short, idle link.Report
	for i := range 40 {
		u := sample(sb.ID, hour.Add(time.Duration(i)*time.Second))
		u.IntervalS = 300
		full.Usage = append(full.Usage, u)
	}
	f.report(n, full)
	f.report(n, full) // a repeat must not use up anything
	if c := f.count(`SELECT running_s FROM usage_hourly WHERE sandbox_id = $1`, sb.ID); c != 3900 {
		t.Errorf("%d seconds in an hour", c)
	}

	// An honest hour has 240 samples, and all of them have to be booked.
	next := hour.Add(time.Hour)
	for i := range 240 {
		short.Usage = append(short.Usage, sample(sb.ID, next.Add(time.Duration(i)*15*time.Second)))
	}
	f.report(n, short)
	f.report(n, short)
	if c := f.count(`SELECT running_s FROM usage_hourly WHERE sandbox_id = $1 AND hour = $2`, sb.ID, next.UnixMilli()); c != 3600 {
		t.Errorf("%d seconds of an honest hour", c)
	}

	// Samples without running time cost no money, but room.
	before := hour.Add(-time.Hour)
	for i := range 2 * maxHourSamples {
		u := sample(sb.ID, before.Add(time.Duration(i)*time.Second))
		u.Running = false
		idle.Usage = append(idle.Usage, u)
	}
	f.report(n, idle)
	if c := f.count(`SELECT COUNT(*) FROM usage_samples WHERE ts >= $1 AND ts < $2`, before.UnixMilli(), hour.UnixMilli()); c != maxHourSamples {
		t.Errorf("%d samples in an hour", c)
	}
}

func TestEventsAreLimited(t *testing.T) {
	f := newFleet(t)
	n := f.join("org_own", "127.0.0.1:1", 4096)
	sb := f.place(n)
	now := time.Now()
	event := func(id string) link.Event {
		return link.Event{ID: id, TSMillis: now.UnixMilli(), SandboxID: sb.ID, Type: "running", Data: json.RawMessage(`{}`)}
	}
	big, longID, longType, odd, old := event("ev_big"), event(strings.Repeat("x", 129)), event("ev_type"), event("ev odd"), event("ev_old")
	big.Data = json.RawMessage(`"` + strings.Repeat("x", maxEventData) + `"`)
	longType.Type = strings.Repeat("x", 129)
	old.TSMillis = now.AddDate(0, -3, 0).UnixMilli()
	f.report(n, link.Report{Events: []link.Event{big, longID, longType, odd, old, event("ev_good")}})
	if c := f.count(`SELECT COUNT(*) FROM events`); c != 1 {
		t.Errorf("%d events stored, want 1", c)
	}

	var flood link.Report
	for i := range 2 * maxHourEvents {
		flood.Events = append(flood.Events, event(fmt.Sprintf("ev_%d", i)))
	}
	f.report(n, flood)
	f.report(n, flood)
	if c := f.count(`SELECT COUNT(*) FROM events`); c != maxHourEvents {
		t.Errorf("%d events in an hour", c)
	}
}

func TestCustomerMachinesHaveAByteBudget(t *testing.T) {
	f := newFleet(t)
	send := func(n *Node, size int) int {
		w := httptest.NewRecorder()
		f.srv.NodeReport(w, httptest.NewRequest("POST", "/", strings.NewReader("{}"+strings.Repeat(" ", size))), n)
		return w.Code
	}
	theirs, shared := f.join("org_own", "127.0.0.1:1", 4096), f.join("", "127.0.0.1:1", 4096)
	if got := send(theirs, maxOwnedNodeMessage); got != 413 {
		t.Errorf("oversized report of a customer's machine: %d", got)
	}
	if got := send(shared, maxOwnedNodeMessage); got != 200 {
		t.Errorf("the same from the shared fleet: %d", got)
	}
	last := 0
	for range reportBurst/(maxOwnedNodeMessage/2) + 2 {
		last = send(theirs, maxOwnedNodeMessage/2)
	}
	if last != 429 {
		t.Errorf("after more than the budget: %d", last)
	}

	var b byteBudget
	now := time.Now()
	b.left("n", now)
	b.spend("n", reportBurst+reportRate)
	if b.left("n", now.Add(time.Second/2)) || !b.left("n", now.Add(2*time.Second)) {
		t.Error("the budget does not refill at its rate")
	}
}

func TestANodeCannotSuppressTheLossOfAnother(t *testing.T) {
	f := newFleet(t)
	n, theirs := f.join("", "127.0.0.1:1", 4096), f.join("org_other", "127.0.0.1:1", 4096)
	victim := f.place(n)
	req := f.want("theirs")
	req.OrgID, req.ProjectID = "org_other", "prj_other"
	p, _, err := f.reg.Reserve(t.Context(), req)
	f.must(err)
	own := link.Sandbox{ID: ids.Sandbox(), OrgID: "org_other", ProjectID: "prj_other", State: "running", MemMiB: 64, VCPUs: 1, CreatedAt: time.Now()}
	f.must(f.srv.adopt(t.Context(), theirs, p, own))

	f.report(theirs, link.Report{Events: []link.Event{{ID: "ev_lost_" + victim.ID, TSMillis: time.Now().UnixMilli(), SandboxID: own.ID, Type: "running"}}})
	f.must(f.reg.removeNode(t.Context(), n, true))
	f.must(f.srv.announceLosses(t.Context()))
	if c := f.count(`SELECT COUNT(*) FROM events WHERE type = 'lost' AND org_id = 'org_own'`); c != 1 {
		t.Errorf("%d lost events for the victim", c)
	}
}

func TestUsageAfterALossIsNotBilled(t *testing.T) {
	f := newFleet(t)
	n := f.join("", "127.0.0.1:1", 4096)
	sb := f.place(n)
	_, err := f.reg.db.Exec(`UPDATE nodes SET last_heartbeat_ms = 1`)
	f.must(err)
	n, err = f.reg.Node(t.Context(), n.ID)
	f.must(err)
	f.must(f.reg.endNode(t.Context(), n))
	f.must(f.srv.announceLosses(t.Context()))
	lost := time.Now()
	rep := link.Report{Usage: []link.Usage{sample(sb.ID, lost.Add(-time.Minute)), sample(sb.ID, lost.Add(time.Minute))}}
	f.report(n, rep)
	// The time of the loss must outlast the state.
	f.must(f.reg.confirmDestroyed(t.Context(), sb.ID))
	rep.Usage = append(rep.Usage, sample(sb.ID, lost.Add(2*time.Minute)))
	f.report(n, rep)
	if c := f.count(`SELECT COALESCE(SUM(running_s), 0) FROM usage_hourly`); c != 15 {
		t.Errorf("%d seconds billed, want the 15 from before the loss", c)
	}
	e, err := f.st.OrgEgressState(t.Context(), "org_own", lost)
	f.must(err)
	if e.TxBytes != 10 {
		t.Errorf("%d bytes counted against the egress quota", e.TxBytes)
	}
}

func TestUsageOutstanding(t *testing.T) {
	f := newFleet(t)
	n := f.join("", "127.0.0.1:1", 4096)
	f.join("", "127.0.0.1:1", 4096) // never had a sandbox
	sb := f.place(n)
	f.place(n) // two of the same organisation
	_, err := f.reg.db.Exec(`UPDATE placements SET placed_at = 0`)
	f.must(err)
	to := time.Now().Add(-time.Hour)
	from := to.AddDate(0, -1, 0)
	check := func(when string, want ...string) {
		t.Helper()
		got, err := f.srv.UsageOutstanding(t.Context(), from, to)
		if err != nil || !slices.Equal(slices.Sorted(maps.Keys(got)), want) {
			t.Errorf("%s: %v, %v; want %v", when, got, err, want)
		}
		for node, orgs := range got {
			if !slices.Equal(orgs, []string{"org_own"}) {
				t.Errorf("%s: %s has usage of %v", when, node, orgs)
			}
		}
	}
	check("nothing delivered", n.ID)
	if status, _ := f.heartbeat(n, link.Heartbeat{}); status != 200 {
		t.Fatal(status)
	}
	check("a heartbeat is not a delivery", n.ID)
	f.report(n, link.Report{Usage: []link.Usage{sample(sb.ID, to.Add(-time.Minute))}})
	check("delivered up to before the end", n.ID)
	f.report(n, link.Report{Usage: []link.Usage{sample(sb.ID, to.Add(time.Second)), sample(ids.Sandbox(), to)}})
	check("some of it was not taken", n.ID)
	f.report(n, link.Report{Usage: []link.Usage{sample(sb.ID, to.Add(time.Second))}})
	check("delivered past the end")

	_, err = f.reg.db.Exec(`UPDATE nodes SET usage_through = 0`)
	f.must(err)
	f.heartbeat(n, link.Heartbeat{UsageThrough: to.UnixMilli()})
	check("the node says that it has nothing left")
	_, err = f.reg.db.Exec(`UPDATE nodes SET usage_through = 0`)
	f.must(err)
	_, err = f.reg.db.Exec(`UPDATE nodes SET last_heartbeat_ms = 1`)
	f.must(err)
	n, err = f.reg.Node(t.Context(), n.ID)
	f.must(err)
	f.must(f.reg.endNode(t.Context(), n))
	lostAt := func(at time.Time) {
		t.Helper()
		_, err := f.reg.db.Exec(`UPDATE placements SET lost_at = $1`, at.UnixMilli())
		f.must(err)
	}
	lostAt(from.Add(time.Hour))
	check("lost during the month", n.ID)
	lostAt(from.Add(-time.Hour))
	check("lost before it")
	f.must(f.reg.confirmDestroyed(t.Context(), sb.ID))
	check("back after having been lost before it")
	lostAt(from.Add(time.Hour))
	f.must(f.reg.removeNode(t.Context(), n, true))
	check("removed")
}

// A node of the shared fleet has sandboxes of many, and holds up only them.
func TestUsageOutstandingNamesTheOrganisations(t *testing.T) {
	f := newFleet(t)
	shared, own := f.join("", "127.0.0.1:1", 4096), f.join("org_own", "127.0.0.1:1", 4096)
	for _, p := range []struct {
		n     *Node
		org   string
		since int64
	}{{shared, "org_own", 0}, {shared, "org_other", 0}, {own, "org_own", 0}, {own, "org_new", time.Now().UnixMilli()}} {
		_, err := f.reg.db.Exec(`INSERT INTO placements (sandbox_id, node_id, placed_at, org_id) VALUES ($1, $2, $3, $4)`,
			ids.Sandbox(), p.n.ID, p.since, p.org)
		f.must(err)
	}
	to := time.Now().Add(-time.Hour)
	got, err := f.srv.UsageOutstanding(t.Context(), to.AddDate(0, -1, 0), to)
	f.must(err)
	want := map[string][]string{shared.ID: {"org_other", "org_own"}, own.ID: {"org_own"}}
	if !maps.EqualFunc(got, want, slices.Equal) {
		t.Errorf("%v, want %v", got, want)
	}
}

func TestUsageAfterTheInvoiceIsNoticed(t *testing.T) {
	f := newFleet(t)
	f.srv.cfg.Limits.RawUsageRetentionDays = 31
	logged := f.captureLog()
	n := f.join("", "127.0.0.1:1", 4096)
	sb := f.place(n)
	now := time.Now()
	last := monthOf(now).Add(-time.Hour)
	count := func() float64 {
		var m dto.Metric
		f.must(usageAfterInvoice.Write(&m))
		return m.GetCounter().GetValue()
	}
	before := count()
	f.report(n, link.Report{Usage: []link.Usage{sample(sb.ID, last)}})
	if got := count() - before; got != 0 {
		t.Errorf("%v seconds counted although there is no invoice yet", got)
	}
	month := monthOf(last)
	_, err := f.st.PutInvoice(t.Context(), &store.Invoice{ID: "inv", OrgID: "org_own", PeriodStart: month, PeriodEnd: monthOf(now),
		Status: store.InvoiceFinalized, Body: []byte(`{}`), CreatedAt: now})
	f.must(err)
	rep := link.Report{Usage: []link.Usage{sample(sb.ID, last), sample(sb.ID, last.Add(time.Minute)), sample(sb.ID, now)}}
	f.report(n, rep)
	f.report(n, rep)
	if got := count() - before; got != 15 {
		t.Errorf("%v seconds counted, want the 15 that are new", got)
	}
	// An operator who is told that nobody charges it would do so by hand.
	if text := logged(); strings.Count(text, "the next invoice charges it as an adjustment") != 1 || strings.Contains(text, `"error"`) {
		t.Errorf("the log says: %s", text)
	}
	if text := usageAfterInvoice.Desc().String(); !strings.Contains(text, "adjustment") {
		t.Errorf("the metric says: %s", text)
	}
}

// captureLog returns a function that returns what the server has logged since.
func (f *fleet) captureLog() func() string {
	f.t.Helper()
	path := filepath.Join(f.t.TempDir(), "log")
	file, err := os.Create(path)
	f.must(err)
	f.t.Cleanup(func() { file.Close() })
	stderr := os.Stderr
	os.Stderr = file // which is where a new logger writes for good
	f.srv.log = logging.New("info")
	os.Stderr = stderr
	return func() string {
		b, err := os.ReadFile(path)
		f.must(err)
		return string(b)
	}
}

// ---- heartbeats ----

func TestHeartbeatListsAreLimited(t *testing.T) {
	f := newFleet(t)
	n := f.join("org_other", "127.0.0.1:1", 4096)
	hb := link.Heartbeat{Version: strings.Repeat("v", 1000), Templates: []string{"", strings.Repeat("x", maxListedName+1), "tpl_a"}, Images: []string{"img"}}
	for i := range 2 * maxListed {
		hb.Templates = append(hb.Templates, fmt.Sprint("tpl_", i))
	}
	// Truncated, not refused: the node must not be declared lost over this.
	if status, _ := f.heartbeat(n, hb); status != 200 {
		t.Fatalf("status %d", status)
	}
	got, err := f.reg.Node(t.Context(), n.ID)
	f.must(err)
	if len(got.SnapshotCache) != maxListed || got.SnapshotCache[0] != "tpl_a" || len(got.Images) != 1 || len(got.Version) != maxVersion {
		t.Errorf("%d templates, first %.20q, %d images, version of %d bytes", len(got.SnapshotCache), got.SnapshotCache[0], len(got.Images), len(got.Version))
	}
	if status, _ := f.heartbeat(n, link.Heartbeat{Tier: strings.Repeat("t", 1000)}); status != 400 {
		t.Errorf("made-up tier: %d", status)
	}
}

// A create must not read what other customers' machines say. A list that cannot
// be decoded stands for one that takes long to.
func TestReserveReadsOnlyEligibleNodes(t *testing.T) {
	f := newFleet(t)
	theirs, own := f.join("org_other", "127.0.0.1:1", 4096), f.join("org_own", "127.0.0.1:1", 4096)
	_, err := f.reg.db.Exec(`UPDATE nodes SET snapshot_cache = 'broken', images = 'broken' WHERE id = $1`, theirs.ID)
	f.must(err)
	if _, n, err := f.reg.Reserve(t.Context(), f.want("a")); err != nil || n.ID != own.ID {
		t.Fatalf("%v, %v", n, err)
	}
	if err := f.srv.sweepNodes(t.Context(), time.Now(), f.seen); err != nil {
		t.Errorf("the sweep reads the lists: %v", err)
	}
}

func TestReserveFindsTemplatesAndImages(t *testing.T) {
	f := newFleet(t)
	plain, warm := f.join("", "127.0.0.1:1", 4096), f.join("", "127.0.0.1:1", 4096)
	f.heartbeat(plain, link.Heartbeat{Templates: []string{`x"tpl_a"`, "tpl_ab"}, Images: []string{"debian-12", `"debian"`}})
	f.heartbeat(warm, link.Heartbeat{Templates: []string{"tpl_b", "tpl_a"}, Images: []string{"a&b", "debian"}})
	for _, image := range []string{"", "debian", "a&b"} {
		req := f.want(ids.New("key"))
		req.TemplateID, req.Image = "tpl_a", image
		if _, n, err := f.reg.Reserve(t.Context(), req); err != nil || n.ID != warm.ID {
			t.Errorf("image %q: %v, %v", image, n, err)
		}
	}
	req := f.want("none")
	req.Image = "deb"
	if _, n, err := f.reg.Reserve(t.Context(), req); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("image nobody has: %v, %v", n, err)
	}
}

func TestNodesHearOnlyOfTheirOwnOrganisations(t *testing.T) {
	f := newFleet(t)
	shared, theirs := f.join("", "127.0.0.1:1", 4096), f.join("org_other", "127.0.0.1:1", 4096)
	f.place(shared)
	for _, org := range []string{"org_own", "org_other"} {
		f.must(f.st.SetOrgSuspended(t.Context(), org, true, "fraud case 17"))
	}
	ask := link.Heartbeat{Orgs: []string{"org_own", "org_other"}}
	for _, tc := range []struct {
		n    *Node
		want string
	}{{shared, "org_own"}, {theirs, "org_other"}} {
		if _, reply := f.heartbeat(tc.n, ask); len(reply.Suspended) != 1 || reply.Suspended[tc.want] == "" {
			t.Errorf("told %v, want only %s", reply.Suspended, tc.want)
		}
	}
}

// ---- enrolment ----

func TestAReplacedMachineCannotRepeatItsEnrolment(t *testing.T) {
	f := newFleet(t)
	ctx := t.Context()
	old := machine(ids.Node(), "127.0.0.1:1")
	successor := old
	successor.KeyHash = "another key"
	_, first, err := f.reg.CreateToken(ctx, "", "", time.Minute)
	f.must(err)
	n, err := f.reg.Enroll(ctx, first, old)
	f.must(err)
	if again, err := f.reg.Enroll(ctx, first, old); err != nil || again.Epoch != n.Epoch {
		t.Errorf("honest repeat: %v, %v", again, err)
	}
	refused := func(when, secret string, m Machine) {
		t.Helper()
		if err := f.reg.CheckToken(ctx, secret, m); !errors.Is(err, ErrBadToken) {
			t.Errorf("%s: CheckToken: %v", when, err)
		}
		if got, err := f.reg.Enroll(ctx, secret, m); !errors.Is(err, ErrBadToken) {
			t.Errorf("%s: Enroll: %v, %v", when, got, err)
		}
	}
	_, second, err := f.reg.CreateToken(ctx, "", old.NodeID, time.Minute)
	f.must(err)
	replaced, err := f.reg.Enroll(ctx, second, successor)
	f.must(err)
	refused("replaced", first, old)
	if again, err := f.reg.Enroll(ctx, second, successor); err != nil || again.Epoch != replaced.Epoch {
		t.Errorf("repeat of the successor: %v, %v", again, err)
	}
	f.must(f.reg.removeNode(ctx, replaced, false))
	refused("removed", second, successor)
}

// A machine says itself what its address is. A customer's that claimed the cell's
// would get a certificate that other nodes accept for the cell.
func TestCustomerMachinesGetNoCertificateForAnAddress(t *testing.T) {
	f := newFleet(t)
	caCert, caKey, err := link.GenerateCA(time.Now())
	f.must(err)
	f.srv.ca, err = link.ParseCA(caCert, caKey)
	f.must(err)
	key, err := link.NewKey()
	f.must(err)
	csr, err := link.NewCSR(key)
	f.must(err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	f.must(err)
	defer ln.Close()
	for org, want := range map[string]int{"org_own": 0, "": 1} {
		_, secret, err := f.reg.CreateToken(t.Context(), org, "", time.Minute)
		f.must(err)
		joined, e := f.srv.enroll(t.Context(), link.EnrollRequest{Token: secret, NodeID: ids.Node(), CSR: csr, Region: "eu",
			Tier: "process", APIAddr: ln.Addr().String()})
		if e != nil {
			t.Fatal(e)
		}
		n, err := f.reg.Node(t.Context(), joined.NodeID)
		f.must(err)
		body, err := json.Marshal(link.RenewRequest{CSR: csr})
		f.must(err)
		w := httptest.NewRecorder()
		f.srv.RenewNode(w, httptest.NewRequest("POST", "/", bytes.NewReader(body)), n)
		var renewed link.RenewResponse
		f.must(json.Unmarshal(w.Body.Bytes(), &renewed))
		for how, pem := range map[string]string{"enrolled": joined.Certificate, "renewed": renewed.Certificate} {
			pair, err := tls.X509KeyPair([]byte(pem), key)
			f.must(err)
			if got := pair.Leaf.IPAddresses; len(got) != want {
				t.Errorf("owner %q, %s: certified for %v", org, how, got)
			}
		}
	}
}

// ---- the sweep ----

// steady sweeps every 10 seconds for two and a half minutes, after which the
// sweep believes the heartbeat times. It returns the time of the next sweep.
func (f *fleet) steady(start time.Time) time.Time {
	f.t.Helper()
	at := start
	for ; at.Before(start.Add(steadyFor + 30*time.Second)); at = at.Add(sweepEvery) {
		f.must(f.srv.sweepNodes(f.t.Context(), at, f.seen))
	}
	return at
}

func (f *fleet) heard(at time.Time, nodes ...*Node) {
	f.t.Helper()
	for _, n := range nodes {
		_, err := f.reg.db.Exec(`UPDATE nodes SET last_heartbeat_ms = $2, enrolled_at = 0 WHERE id = $1`, n.ID, at.UnixMilli())
		f.must(err)
	}
}

func (f *fleet) status(n *Node) string {
	f.t.Helper()
	got, err := f.reg.Node(f.t.Context(), n.ID)
	f.must(err)
	return got.Status
}

func TestClockJumpLosesNoNode(t *testing.T) {
	f := newFleet(t)
	n := f.join("", "127.0.0.1:1", 4096)
	sb := f.place(n)
	at := f.steady(time.Now())
	f.heard(at, n)
	jumped := wallJump(at, 2*time.Hour)
	if jumped.Sub(at) != 0 || jumped.Round(0).Sub(at.Round(0)) != 2*time.Hour {
		t.Fatal("wallJump does not do what it says")
	}
	f.must(f.srv.sweepNodes(t.Context(), jumped, f.seen))
	if s := f.status(n); s != NodeActive {
		t.Fatalf("after a jump of the wall clock the node is %s", s)
	}
	f.must(f.srv.sweepNodes(t.Context(), jumped.Add(sweepEvery), f.seen))
	if p, _ := f.state(sb.ID); p != "running" {
		t.Errorf("the sandbox is %s", p)
	}
	// A node that stays silent after the jump is given up all the same.
	f.steady(jumped.Add(2 * sweepEvery))
	if s := f.status(n); s != NodeLost {
		t.Errorf("later the node is %s", s)
	}
}

// wallJump moves the wall clock of a time and leaves its monotonic one, as
// suspending a machine does. The time package has no way to express that; the
// seconds are above the 30 bits of nanoseconds in the first word.
func wallJump(at time.Time, d time.Duration) time.Time {
	*(*uint64)(unsafe.Pointer(&at)) += uint64(d/time.Second) << 30
	return at
}

func TestSilenceOfMostOfTheFleetLosesNoNode(t *testing.T) {
	f := newFleet(t)
	var shared []*Node
	for range 4 {
		shared = append(shared, f.join("", "127.0.0.1:1", 4096))
	}
	own := f.join("org_own", "127.0.0.1:1", 4096)
	at := f.steady(time.Now().Add(3 * time.Hour))
	long := at.Add(-2 * time.Hour)
	next := func() { t.Helper(); f.must(f.srv.sweepNodes(t.Context(), at, f.seen)); at = at.Add(sweepEvery) }

	f.heard(long, append(shared, own)...)
	next()
	for _, n := range append(shared, own) {
		if s := f.status(n); s != NodeActive {
			t.Fatalf("the whole fleet is silent, and a node was given up: %s", s)
		}
	}
	// Three of the operator's four stay silent, and so does the customer's only
	// machine. The outage of the whole fleet is over, so that one is on its own.
	for end := at.Add(steadyFor); at.Before(end); {
		f.heard(at, shared[3])
		next()
		if s := f.status(own); s != NodeActive {
			t.Fatalf("the customer's machine did not get the time to report: %s", s)
		}
	}
	f.heard(at, shared[3])
	next()
	if a, b := f.status(shared[0]), f.status(own); a != NodeActive || b != NodeLost {
		t.Errorf("most of the shared fleet silent: %s; the customer's machine: %s", a, b)
	}
}

// Nodes come back over some seconds after an outage. The first ones must not
// cost the others their sandboxes, but what stays away is given up in time.
func TestNodesHaveTimeToReportAfterAnOutage(t *testing.T) {
	for name, silentFor := range map[string]time.Duration{
		"long outage": 2 * time.Hour,
		// Nobody was old enough to be given up while the outage lasted.
		"ends just before the limit": 10*time.Minute - 5*time.Second,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFleet(t)
			f.srv.cfg.Cell.NodeLostAfterMins = 10
			var nodes []*Node
			for range 5 {
				nodes = append(nodes, f.join("", "127.0.0.1:1", 4096))
			}
			slow, dead := nodes[3], nodes[4]
			sb := f.place(slow)
			at := time.Now().Add(3 * time.Hour)
			start := at.Add(steadyFor + 30*time.Second) // when steady is done
			f.heard(start.Add(-silentFor), nodes...)
			if got := f.steady(at); !got.Equal(start) {
				t.Fatal("steady took another time than expected")
			}

			for at = start; at.Before(start.Add(steadyFor)); at = at.Add(sweepEvery) {
				f.heard(at, nodes[:3]...)
				f.must(f.srv.sweepNodes(t.Context(), at, f.seen))
				if a, b := f.status(slow), f.status(dead); a != NodeActive || b != NodeActive {
					t.Fatalf("%s after the first nodes were back: %s, %s", at.Sub(start), a, b)
				}
			}
			f.heard(at, nodes[:4]...)
			f.must(f.srv.sweepNodes(t.Context(), at, f.seen))
			if a, b := f.status(slow), f.status(dead); a != NodeActive || b != NodeLost {
				t.Errorf("the node that came back late: %s; the dead one: %s", a, b)
			}
			if p, _ := f.state(sb.ID); p != "running" {
				t.Errorf("the sandbox on the late node is %s", p)
			}
		})
	}
}

// Whoever turns machines off, or on again, must not keep the loss of somebody
// else's from being noticed.
func TestAnOutageOfOneOwnerIsNotAnothers(t *testing.T) {
	f := newFleet(t)
	alive, dead := f.join("", "127.0.0.1:1", 4096), f.join("", "127.0.0.1:1", 4096)
	own := []*Node{f.join("org_own", "127.0.0.1:1", 4096), f.join("org_own", "127.0.0.1:1", 4096)}
	at := f.steady(time.Now().Add(3 * time.Hour))
	long := at.Add(-2 * time.Hour)
	f.heard(at, append(own, alive, dead)...)
	f.seen = outages{} // everybody was silent until now
	f.heard(long, own...)
	f.must(f.srv.sweepNodes(t.Context(), at, f.seen))

	at = at.Add(sweepEvery)
	f.heard(long, dead)
	f.heard(at, alive, own[0]) // the customer's outage ends in the same moment
	f.must(f.srv.sweepNodes(t.Context(), at, f.seen))
	if a, b := f.status(dead), f.status(own[1]); a != NodeLost || b != NodeActive {
		t.Errorf("the operator's dead node: %s; the customer's, which has yet to report: %s", a, b)
	}
}

// An outage that was seen before the clock was set back must not last until the
// clock has caught up.
func TestClockSetBackEndsAnOutage(t *testing.T) {
	f := newFleet(t)
	nodes := []*Node{f.join("", "127.0.0.1:1", 4096), f.join("", "127.0.0.1:1", 4096)}
	at := f.steady(time.Now().Add(5 * time.Hour)) // both are silent
	back := at.Add(-2 * time.Hour)
	f.heard(back.Add(-time.Hour), nodes[1])
	for i := range 20 {
		at := back.Add(time.Duration(i) * sweepEvery)
		f.heard(at, nodes[0])
		f.must(f.srv.sweepNodes(t.Context(), at, f.seen))
	}
	if s := f.status(nodes[1]); s != NodeLost {
		t.Errorf("the dead node is %s", s)
	}
}

// flakyStore fails the next change of a sandbox's state, as a crash would.
type flakyStore struct {
	store.Store
	fail bool
}

func (s *flakyStore) TransitionSandbox(ctx context.Context, id string, from []store.SandboxState, p store.SandboxPatch) error {
	if s.fail {
		s.fail = false
		return errors.New("the database went away")
	}
	return s.Store.TransitionSandbox(ctx, id, from, p)
}

func TestListingFollowsThePlacementAfterAFailure(t *testing.T) {
	f := newFleet(t)
	n := f.join("", "127.0.0.1:1", 4096)
	broken, gone := f.place(n), f.place(n)
	flaky := &flakyStore{Store: f.st}
	f.srv.st = flaky
	later := time.Now().Add(settleAfter + time.Second)
	broken.State, broken.Error = "error", "boom"
	for _, inv := range [][]link.Sandbox{{broken, gone}, {broken}} {
		flaky.fail = true
		if _, err := f.srv.reconcile(t.Context(), n, inv, later); err == nil {
			t.Fatal("the failure was not reported")
		}
		_, err := f.srv.reconcile(t.Context(), n, inv, later)
		f.must(err)
	}
	if p, m := f.state(broken.ID); p != "error" || m != "error" {
		t.Errorf("states %s, %s", p, m)
	}
	if p, m := f.state(gone.ID); p != StateDestroyed || m != StateDestroyed {
		t.Errorf("states %s, %s", p, m)
	}
}

// Databases have such rows from before the order of the writes was changed.
func TestSweepRepairsListings(t *testing.T) {
	f := newFleet(t)
	n := f.join("", "127.0.0.1:1", 4096)
	gone, broken := f.place(n), f.place(n)
	f.must(f.reg.confirmDestroyed(t.Context(), gone.ID))
	f.must(f.reg.SetPlacementState(t.Context(), broken.ID, "error"))
	f.must(f.srv.sweepNodes(t.Context(), time.Now(), f.seen))
	for id, want := range map[string]string{gone.ID: StateDestroyed, broken.ID: "error"} {
		if _, m := f.state(id); m != want {
			t.Errorf("listed as %s, want %s", m, want)
		}
	}
}

func TestSandboxesOfAnOldCellAreShownToTheOperator(t *testing.T) {
	f := newFleet(t)
	n := f.join("", "127.0.0.1:1", 4096)
	id := ids.Sandbox()
	_, err := f.reg.db.Exec(`INSERT INTO placements (sandbox_id, node_id, placed_at, org_id) VALUES ($1, $2, 0, 'org_own')`, id, n.ID)
	f.must(err)
	destroy, err := f.srv.reconcile(t.Context(), n, []link.Sandbox{{ID: id, OrgID: "org_local", ProjectID: "prj_default", State: "running"}}, time.Now())
	if err != nil || len(destroy) != 0 {
		t.Errorf("%v, %v: a tenant's data must not go without the operator's word", destroy, err)
	}
	if _, told := f.srv.unclaimed.Load(id); !told {
		t.Error("nothing was logged")
	}
	w := httptest.NewRecorder()
	f.srv.AdminListNodes(w, httptest.NewRequest("GET", "/", nil))
	if !strings.Contains(w.Body.String(), `"unclaimed_sandboxes":["`+id+`"]`) {
		t.Errorf("node list: %s", w.Body)
	}
}
