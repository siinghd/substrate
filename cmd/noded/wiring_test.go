package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/substrate-sh/substrate/internal/billing"
	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// The tests in this file go through startNode and shutdown. The parts have tests
// of their own, and all of those passed while nothing called the parts.

// processNode makes cfg start for real on the process tier.
func processNode(t *testing.T, cfg *config.Config) {
	t.Helper()
	if testing.Short() {
		t.Skip("builds the agent and starts a node")
	}
	dir, err := os.MkdirTemp("", "noded") // see newE2ENode
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	build := exec.Command("go", "build", "-o", dir+"/", "../shim")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	cfg.Node.DataDir, cfg.Node.MemTotalMiB = dir+"/data", 4096
	cfg.API.Listen, cfg.API.MetricsListen, cfg.API.ShutdownGraceSecs = "127.0.0.1:0", "", 1
	cfg.Gateway.Enabled, cfg.Backup.Enabled = false, false
	cfg.Driver.Name, cfg.Driver.AllowProcess, cfg.Driver.AgentBin = "process", true, dir+"/shim"
	if err := prepareDataDir(cfg.Node.DataDir); err != nil {
		t.Fatal(err)
	}
}

// start is startNode for tests, which start several nodes in one process.
func start(t *testing.T, cfg *config.Config, st store.Store) *node {
	t.Helper()
	old := prometheus.DefaultRegisterer
	prometheus.DefaultRegisterer = prometheus.NewRegistry()
	t.Cleanup(func() { prometheus.DefaultRegisterer = old })
	n, err := startNode(t.Context(), cfg, testLog(), st)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// stopOnce returns a function that shuts n down. It runs when the test ends, if
// it has not run before.
func stopOnce(t *testing.T, n *node) func() {
	stop := sync.OnceFunc(n.shutdown)
	t.Cleanup(stop)
	return stop
}

// busyStore refuses usage while busy is above 0.
type busyStore struct {
	store.Store
	mu   sync.Mutex
	busy int
}

func (s *busyStore) refuse(times int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.busy = times
}

func (s *busyStore) InsertUsageSamples(ctx context.Context, us []store.UsageSample) error {
	s.mu.Lock()
	refused := s.busy > 0
	if refused {
		s.busy--
	}
	s.mu.Unlock()
	if refused {
		return errors.New("database is locked")
	}
	return s.Store.InsertUsageSamples(ctx, us)
}

// burn uses CPU in a sandbox and returns how much its machine has used so far.
func burn(t *testing.T, n *node, id string) (cpuUS int64) {
	t.Helper()
	var m vmm.Machine
	waitFor(t, id+" to run", func() bool {
		var ok bool
		m, ok = n.sup.Get(id)
		return ok
	})
	h, err := m.Exec(t.Context(), vmm.ExecSpec{Argv: []string{"sh", "-c", "i=0; while [ $i -lt 200000 ]; do i=$((i+1)); done"}})
	if err != nil {
		t.Fatal(err)
	}
	io.Copy(io.Discard, h.Stdout)
	if _, err := h.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	proc := metrics.NewProcResolver(n.sup.VMMpid)
	proc.Sync(nil) // so that the first reading counts from zero
	waitFor(t, "the CPU time to show", func() bool {
		if st := proc.Stats(id); st != nil {
			cpuUS += st.CPUUS
		}
		return cpuUS > 0
	})
	return cpuUS
}

// TestCPUOfShortSandboxesIsBilled: sandboxes that start and end before the
// sampler's first round. Their only reading is the one taken as they stop, and it
// counts only if the resolver knew before they started what had been running.
func TestCPUOfShortSandboxesIsBilled(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mode = "standalone"
	processNode(t, cfg)
	const destroyed, stopped = "sb_destroyed0001", "sb_stopped000001"
	st := &busyStore{Store: testStore(t)}
	seedSandboxes(t, st, map[string]store.SandboxState{})
	n := start(t, cfg, st)
	stop := stopOnce(t, n)
	ctx, now := t.Context(), time.Now()
	if err := st.PutTemplate(ctx, &store.Template{ID: "tpl_1", ProjectID: "prj_1", Name: "t", MemMiB: 128, VCPUs: 1, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{destroyed, stopped} {
		if err := st.CreateSandbox(ctx, &store.Sandbox{ID: id, OrgID: "org_1", ProjectID: "prj_1", TemplateID: "tpl_1", State: store.StateCreating,
			Desired: "running", MemMiB: 128, VCPUs: 1, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	used := map[string]int64{destroyed: burn(t, n, destroyed), stopped: burn(t, n, stopped)}
	if err := n.sup.Destroy(ctx, destroyed); err != nil {
		t.Fatal(err)
	}
	// The store is busy at the worst moment: for the sampler's last flush, and
	// once more after that.
	st.refuse(2)
	stop()

	rows, err := st.UsageRollup(context.Background(), store.UsageFilter{OrgID: "org_1", GroupBy: "sandbox_id"})
	if err != nil {
		t.Fatal(err)
	}
	billed := map[string]float64{}
	for _, r := range rows {
		billed[r.Group] = r.CPUSeconds
	}
	for id, us := range used {
		if got, least := billed[id], float64(us)/1e6; got < least || got > least+5 {
			t.Errorf("%s used %.2fs of CPU, billed %.2fs", id, least, got)
		}
	}
}

// TestPriceChangeAcrossARestart: the operator raises a price and restarts the
// node before a finished month has been invoiced.
func TestPriceChangeAcrossARestart(t *testing.T) {
	cfg := config.Defaults()
	cfg.Mode = "standalone"
	cfg.API.AdminKey = e2eAdminKey
	processNode(t, cfg)
	ctx, st, now := t.Context(), testStore(t), time.Now().UTC()
	// Two months back, so that it is due on whatever day this runs.
	month := time.Date(now.Year(), now.Month()-2, 1, 0, 0, 0, 0, time.UTC)
	price := func(cents int64) billing.Plan {
		cfg.Billing.SandboxSecondNanoCents, cfg.Billing.GiBHourNanoCents = 0, 0
		cfg.Billing.Currency, cfg.Billing.CPUSecondNanoCents = "USD", cents*1_000_000_000
		return billing.PlanFromConfig(cfg.Billing)
	}
	for _, err := range []error{
		st.CreateOrg(ctx, &store.Org{ID: "org_1", CreatedAt: month}),
		st.CreateProject(ctx, &store.Project{ID: "prj_1", OrgID: "org_1", CreatedAt: month}),
		st.InsertUsageSamples(ctx, []store.UsageSample{{SandboxID: "sb_1", OrgID: "org_1", ProjectID: "prj_1", TS: month.AddDate(0, 0, 9), CPUUS: 100_000_000}}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := billing.RecordDefaultPlan(ctx, st, price(1), month); err != nil { // the node before the restart
		t.Fatal(err)
	}
	price(2)
	n := start(t, cfg, st)
	stopOnce(t, n)

	recorded, err := st.DefaultPlans(ctx)
	if err != nil || len(recorded) != 2 {
		t.Fatalf("price lists %+v, err %v", recorded, err)
	}
	var stored *store.Invoice
	waitFor(t, "the invoice", func() bool {
		stored, err = st.GetInvoice(ctx, "org_1", month)
		return err == nil
	})
	var body billing.Invoice
	if err := json.Unmarshal(stored.Body, &body); err != nil || body.TotalCents != 100 {
		t.Errorf("%d cents, want 100 (%v)", body.TotalCents, err)
	}

	// The same list decides which currency an organisation may change to.
	call := func(want int, method, path, body string) {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+n.server(apiServer).ln.Addr().String()+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+e2eAdminKey)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if out, _ := io.ReadAll(resp.Body); resp.StatusCode != want {
			t.Errorf("%s %s %s: %d %s, want %d", method, path, body, resp.StatusCode, out, want)
		}
	}
	call(201, "POST", "/v1/admin/plans", `{"id":"eur","currency":"eur"}`)
	call(201, "POST", "/v1/admin/plans", `{"id":"usd","currency":"usd"}`)
	tenth := time.Date(now.Year(), now.Month()+1, 10, 0, 0, 0, 0, time.UTC).Format(time.RFC3339)
	for _, tc := range []struct {
		plan string
		want int
	}{{"eur", 409}, {"usd", 200}, {"eur", 409}} {
		call(tc.want, "PUT", "/v1/admin/orgs/org_1/plan", fmt.Sprintf(`{"plan_id":%q,"effective_from":%q}`, tc.plan, tenth))
	}
}

// TestCellHearsHowFarUsageIsDelivered: the cell writes no invoice before it knows
// that. A node without sandboxes sends no usage that would tell.
func TestCellHearsHowFarUsageIsDelivered(t *testing.T) {
	c := newFakeCell(t)
	cfg := c.config(t)
	processNode(t, cfg)
	cfg.Mode = "node"
	var mu sync.Mutex
	var beats []int64
	reported := 0
	c.respond = func(w http.ResponseWriter, r *http.Request) bool {
		mu.Lock()
		defer mu.Unlock()
		switch filepath.Base(r.URL.Path) {
		case "heartbeat":
			var hb link.Heartbeat
			if err := json.NewDecoder(r.Body).Decode(&hb); err != nil {
				t.Error(err)
			}
			beats = append(beats, hb.UsageThrough)
			json.NewEncoder(w).Encode(link.HeartbeatReply{})
		case "report":
			var rep link.Report
			if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
				t.Error(err)
			}
			reported += len(rep.Usage)
			json.NewEncoder(w).Encode(link.ReportReply{})
		default:
			return false
		}
		return true
	}
	ctx, st := t.Context(), testStore(t)
	seedSandboxes(t, st, map[string]store.SandboxState{"sb_destroyed0001": store.StateDestroyed})
	old := time.Now().Add(-time.Hour)
	if err := st.InsertUsageSamples(ctx, []store.UsageSample{{SandboxID: "sb_destroyed0001", TS: old, CPUUS: 1}}); err != nil {
		t.Fatal(err)
	}
	begin := time.Now()
	n := start(t, cfg, st)
	stopOnce(t, n)
	waitFor(t, "the usage to be delivered", func() bool {
		left, err := st.(store.Outbox).UnshippedUsage(ctx, 1)
		return err == nil && len(left) == 0
	})
	if err := n.heartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if reported != 1 || beats[0] != old.UnixMilli()-1 {
		t.Errorf("%d samples reported; first heartbeat says %d, want just before %d", reported, beats[0], old.UnixMilli())
	}
	if last := beats[len(beats)-1]; last < begin.UnixMilli()-1 || last > time.Now().UnixMilli() {
		t.Errorf("with nothing left to send it says %d, want about %d", last, begin.UnixMilli())
	}
}

// TestHeartbeatsGoOnDuringABacklog: after an outage a node has hours of usage to
// send. Silent meanwhile, it would be taken for down, and in the end for lost.
func TestHeartbeatsGoOnDuringABacklog(t *testing.T) {
	const batches = 8
	normal := shipFor
	shipFor = 20 * time.Millisecond
	t.Cleanup(func() { shipFor = normal })
	c := newFakeCell(t)
	cfg := c.config(t)
	processNode(t, cfg)
	cfg.Mode = "node"
	var mu sync.Mutex
	inARow, longest, reported := 0, 0, 0
	c.respond = func(w http.ResponseWriter, r *http.Request) bool {
		mu.Lock()
		defer mu.Unlock()
		switch filepath.Base(r.URL.Path) {
		case "heartbeat":
			inARow = 0
			json.NewEncoder(w).Encode(link.HeartbeatReply{})
		case "report":
			var rep link.Report
			if err := json.NewDecoder(r.Body).Decode(&rep); err != nil {
				t.Error(err)
			}
			time.Sleep(shipFor) // so slow that every report uses up the time there is
			inARow, reported = inARow+1, reported+len(rep.Usage)
			longest = max(longest, inARow)
			json.NewEncoder(w).Encode(link.ReportReply{})
		default:
			return false
		}
		return true
	}
	st := testStore(t)
	seedSandboxes(t, st, map[string]store.SandboxState{"sb_destroyed0001": store.StateDestroyed})
	old := time.Now().Add(-24 * time.Hour)
	backlog := make([]store.UsageSample, batches*usageBatch)
	for i := range backlog {
		backlog[i] = store.UsageSample{SandboxID: "sb_destroyed0001", TS: old.Add(time.Duration(i) * time.Second), CPUUS: 1}
	}
	if err := st.InsertUsageSamples(t.Context(), backlog); err != nil {
		t.Fatal(err)
	}
	stopOnce(t, start(t, cfg, st))
	// Well below the pause between two heartbeats: the backlog does not wait for it.
	waitFor(t, "the backlog to be delivered", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return reported == len(backlog)
	})
	mu.Lock()
	defer mu.Unlock()
	if longest != 1 {
		t.Errorf("%d reports without a heartbeat in between, although each took all the time there is", longest)
	}
}
