package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/api"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/connlimit"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/reconcile"
	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// startServer runs handler as noded would run it.
func startServer(t *testing.T, ln net.Listener, h http.Handler) *http.Server {
	t.Helper()
	srv := newHTTPServer("test", testLog())
	srv.Handler = h
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return srv
}

func loopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// F22: the API server had no limit on clients that say nothing.
func TestServersBoundIdleClientsButNotLongTransfers(t *testing.T) {
	for _, name := range []string{apiServer, gatewayServer, metricsServer, consoleServer} {
		srv := newHTTPServer(name, testLog())
		if srv.ReadHeaderTimeout <= 0 || srv.IdleTimeout <= 0 || srv.MaxHeaderBytes <= 0 {
			t.Errorf("%s: unbounded: %+v", name, srv)
		}
		if srv.ReadTimeout != 0 || srv.WriteTimeout != 0 {
			t.Errorf("%s: would cut streams and large uploads", name)
		}
	}
}

func TestConnectionsAreCapped(t *testing.T) {
	ln := connlimit.Listen(loopback(t), connlimit.Limits{Total: 2})
	startServer(t, ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") }))
	get := func(c net.Conn) error {
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n"); err != nil {
			return err
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}
	dial := func() net.Conn {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	first, second := dial(), dial()
	if err := errors.Join(get(first), get(second)); err != nil {
		t.Fatal(err)
	}
	if err := get(dial()); err == nil {
		t.Fatal("a third connection was served")
	}
	first.Close()
	// The server notices the closed connection a moment later.
	for deadline := time.Now().Add(5 * time.Second); get(dial()) != nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("a closed connection still counts")
		}
	}
}

// One address that opens connections and sends nothing used to take all of them:
// no request, so no rate limit.
func TestPublicListenersLimitOneAddress(t *testing.T) {
	for _, tc := range []struct {
		mode, server string
		proxies      []string
		allowed      int
		refused      bool
	}{
		// A backend may have 2048 output streams open with one key, and each
		// takes a connection.
		{"standalone", apiServer, nil, 2048 + 256, false},
		{"standalone", apiServer, nil, maxAPIConnsPerAddr, true},
		{"standalone", gatewayServer, nil, maxGatewayConnsPerAddr, true},
		{"standalone", gatewayServer, []string{"127.0.0.0/8"}, maxGatewayConnsPerAddr, false},
		{"node", apiServer, nil, 2048 + 256, false}, // that one address is the cell
	} {
		t.Run(fmt.Sprint(tc.mode, tc.server, tc.proxies, tc.allowed), func(t *testing.T) {
			cfg := config.Defaults()
			cfg.Mode, cfg.API.TrustedProxies = tc.mode, tc.proxies
			cfg.API.Listen, cfg.API.MetricsListen = "127.0.0.1:0", ""
			cfg.Gateway.Enabled, cfg.Gateway.Listen = true, "127.0.0.1:0"
			n := &node{cfg: cfg, log: testLog()}
			if err := n.listen(); err != nil {
				t.Fatal(err)
			}
			for _, s := range n.servers {
				defer s.ln.Close()
			}
			ln := n.server(tc.server).ln
			accepted := make(chan net.Conn)
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					accepted <- c
				}
			}()
			dial := func() net.Conn {
				c, err := net.Dial("tcp", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			accept := func() {
				t.Helper()
				select {
				case c := <-accepted:
					t.Cleanup(func() { c.Close() })
				case <-time.After(5 * time.Second):
					t.Fatal("a connection within the limit was refused")
				}
			}
			for range tc.allowed {
				dial()
				accept()
			}
			extra := dial()
			if !tc.refused {
				accept()
				return
			}
			extra.SetReadDeadline(time.Now().Add(5 * time.Second))
			if _, err := extra.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("one more connection was not closed: %v", err)
			}
		})
	}
}

func TestDrainEndsExecStreamsOnly(t *testing.T) {
	drain, begin := context.WithCancel(context.Background())
	ended := make(chan string, 2)
	h := endStreamsOnDrain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
		ended <- r.URL.Path
	}), drain)
	other, stop := context.WithCancel(context.Background())
	defer stop()
	go h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(other, "PUT", "/v1/sandboxes/sb_1/fs/a/stream", nil))
	go h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/v1/execs/ex_1/stream", nil))
	begin()
	if got := <-ended; got != "/v1/execs/ex_1/stream" {
		t.Fatalf("drain ended %s", got)
	}
	select {
	case got := <-ended:
		t.Fatalf("drain cut off an ordinary request: %s", got)
	case <-time.After(50 * time.Millisecond):
	}
}

// A visitor that stops half way through a body held a connection to the
// tenant's server for as long as it liked.
func TestStalledBodyIsCutAndSlowResponseIsNot(t *testing.T) {
	const stall = 200 * time.Millisecond
	read := make(chan error, 1)
	ln := loopback(t)
	startServer(t, ln, paceBody(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.Copy(io.Discard, r.Body)
		read <- err
		if err != nil {
			return
		}
		select {
		case <-time.After(3 * stall):
			fmt.Fprint(w, "done")
		case <-r.Context().Done():
			fmt.Fprint(w, "cancelled")
		}
	}), stall))

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprint(c, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc")
	select {
	case err := <-read:
		if err == nil {
			t.Fatal("an incomplete body was read without an error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting for the rest of the body")
	}

	resp, err := http.Post("http://"+ln.Addr().String(), "text/plain", strings.NewReader("whole"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "done" {
		t.Fatalf("a response slower than the body limit: %q, %v", body, err)
	}
	<-read
}

// F21: /metrics named every tenant's activity to anyone who asked.
func TestMetricsAreNotOnThePublicListener(t *testing.T) {
	cfg := config.Defaults()
	st := testStore(t)
	sup := reconcile.NewSupervisor(st, &fakeDriver{}, testLog(), t.TempDir())
	n := &node{cfg: cfg, log: testLog(), st: st, sup: sup, drainStreams: context.Background()}
	n.api = api.NewServer(cfg, testLog(), st, sup)
	h := n.apiHandler()
	status := func(path string) int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w.Code
	}
	if code := status("/metrics"); code == http.StatusOK {
		t.Error("/metrics is public")
	}
	if code := status("/livez"); code != http.StatusOK {
		t.Errorf("/livez: %d", code)
	}
}

func TestVisitorLimitHasNoExemptPaths(t *testing.T) {
	h := limitVisitors(metrics.NewRateLimiter(0.001, 1), func(r *http.Request) string { return r.RemoteAddr },
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	status := func(addr, path string) int {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr = addr
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	if code := status("192.0.2.1:1", "/metrics"); code != http.StatusOK {
		t.Fatalf("first request: %d", code)
	}
	for _, path := range []string{"/metrics", "/healthz", "/"} {
		if code := status("192.0.2.1:1", path); code != http.StatusTooManyRequests {
			t.Errorf("%s: %d", path, code)
		}
	}
	if code := status("192.0.2.2:1", "/"); code != http.StatusOK {
		t.Errorf("another visitor was limited too: %d", code)
	}
}

func TestDeadListenerStopsTheNode(t *testing.T) {
	cfg := config.Defaults()
	cfg.API.Listen, cfg.API.MetricsListen, cfg.Gateway.Enabled = "127.0.0.1:0", "", false
	st := testStore(t)
	sup := reconcile.NewSupervisor(st, &fakeDriver{}, testLog(), t.TempDir())
	n := &node{cfg: cfg, log: testLog(), st: st, sup: sup, drainStreams: context.Background(), failed: make(chan error, 1)}
	n.api = api.NewServer(cfg, testLog(), st, sup)
	if err := n.listen(); err != nil {
		t.Fatal(err)
	}
	n.serve()
	n.servers[0].ln.Close()
	select {
	case err := <-n.failed:
		if err == nil {
			t.Fatal("no error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("nobody noticed")
	}
}

// F144: noded closed the store while the sampler was still writing its last
// samples.
func TestShutdownWaitsForTheLastSamples(t *testing.T) {
	cfg := config.Defaults()
	cfg.API.Listen, cfg.API.MetricsListen, cfg.Gateway.Enabled = "127.0.0.1:0", "", false
	st := testStore(t)
	seedSandboxes(t, st, map[string]store.SandboxState{"sb_paused0000001": store.StatePaused})
	sup := reconcile.NewSupervisor(st, &fakeDriver{}, testLog(), t.TempDir())
	n := &node{cfg: cfg, log: testLog(), st: st, sup: sup, failed: make(chan error, 1),
		usage: metrics.NewSampler(st, testLog()), sampler: newTasks(), workers: newTasks(), events: newTasks()}
	n.drainStreams, n.endStreams = context.WithCancel(context.Background())
	n.api = api.NewServer(cfg, testLog(), st, sup)
	if err := n.listen(); err != nil {
		t.Fatal(err)
	}
	n.serve()
	n.sampler.Go(func(ctx context.Context) {
		<-ctx.Done()
		time.Sleep(100 * time.Millisecond) // a slow disk
		if err := st.InsertUsageSamples(context.Background(), []store.UsageSample{{SandboxID: "sb_paused0000001", TS: time.Now(), TxBytes: 7}}); err != nil {
			t.Error(err)
		}
	})
	n.shutdown()
	rows, err := st.UsageRollup(context.Background(), store.UsageFilter{OrgID: "org_1", GroupBy: "sandbox_id"})
	if err != nil || len(rows) != 1 || rows[0].TxBytes != 7 {
		t.Fatalf("when shutdown returned, the store had %+v (err %v)", rows, err)
	}
}

// napDriver can pause. A machine is only its existence.
type napDriver struct {
	fakeDriver
	restored atomic.Int32
}

type napMachine struct {
	vmm.Machine
	d    *napDriver
	id   string
	once sync.Once
	done chan struct{}
}

func (d *napDriver) Create(_ context.Context, spec vmm.Spec) (vmm.Machine, error) {
	return &napMachine{d: d, id: spec.ID, done: make(chan struct{})}, nil
}

func (d *napDriver) Restore(ctx context.Context, spec vmm.Spec, _, _ string) (vmm.Machine, error) {
	d.restored.Add(1)
	return d.Create(ctx, spec)
}

func (m *napMachine) ID() string            { return m.id }
func (m *napMachine) Caps() vmm.Caps        { return m.d.Caps() }
func (m *napMachine) Done() <-chan struct{} { return m.done }
func (m *napMachine) Kill() error           { m.once.Do(func() { close(m.done) }); return nil }
func (m *napMachine) Pause(context.Context, string) (string, error) {
	return "mem|snap", m.Kill()
}

// TestSandboxesWakeAfterARestart: the node itself, stopped and started, brings
// back what it paused. What a tenant paused stays asleep.
func TestSandboxesWakeAfterARestart(t *testing.T) {
	const working, paused = "sb_working000001", "sb_paused0000001"
	st, dir := testStore(t), t.TempDir()
	seedSandboxes(t, st, map[string]store.SandboxState{})
	now := time.Now()
	if err := st.PutTemplate(t.Context(), &store.Template{ID: "tpl_1", ProjectID: "prj_1", Name: "t", MemMiB: 128, VCPUs: 1, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{working, paused} {
		if err := st.CreateSandbox(t.Context(), &store.Sandbox{ID: id, OrgID: "org_1", ProjectID: "prj_1", TemplateID: "tpl_1",
			State: store.StateCreating, Desired: "running", MemMiB: 128, VCPUs: 1, CreatedAt: now, UpdatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	drv := &napDriver{fakeDriver: fakeDriver{pause: true}}

	boot := func() *node {
		cfg := config.Defaults()
		cfg.Driver.Name, cfg.Node.DataDir, cfg.Node.MemTotalMiB = "process", dir, 4096
		cfg.API.Listen, cfg.API.MetricsListen, cfg.Gateway.Enabled = "127.0.0.1:0", "", false
		n := &node{cfg: cfg, log: testLog(), st: st, drv: drv, sup: reconcile.NewSupervisor(st, drv, testLog(), dir), failed: make(chan error, 1),
			usage: metrics.NewSampler(st, testLog()), sampler: newTasks(), workers: newTasks(), events: newTasks()}
		n.drainStreams, n.endStreams = context.WithCancel(context.Background())
		n.events.Go(n.sup.Events)
		if err := n.takeOver(t.Context()); err != nil {
			t.Fatal(err)
		}
		n.api = api.NewServer(cfg, testLog(), st, n.sup)
		if err := n.listen(); err != nil {
			t.Fatal(err)
		}
		n.sup.StartWorkers(n.workers.ctx, 0)
		n.workers.Go(n.converge)
		n.serve()
		return n
	}
	live := func(n *node, id string) bool { _, ok := n.sup.Get(id); return ok }

	n := boot()
	stop := stopOnce(t, n)
	waitFor(t, "both sandboxes to run", func() bool { return n.sup.LiveCount() == 2 })
	if err := n.sup.Pause(t.Context(), paused); err != nil {
		t.Fatal(err)
	}
	stop()
	if sb, err := st.GetSandbox(t.Context(), working); err != nil || sb.State != store.StatePaused {
		t.Fatalf("after the stop: %+v, err %v", sb, err)
	}

	n = boot()
	stop = stopOnce(t, n)
	waitFor(t, "the sandbox to wake", func() bool { return live(n, working) })
	time.Sleep(2500 * time.Millisecond) // another pass of the reconciler
	if live(n, paused) || drv.restored.Load() != 1 {
		t.Errorf("%d sandboxes were restored, want only %s", drv.restored.Load(), working)
	}
	stop()
	evs, err := st.ListEvents(context.Background(), store.EventFilter{OrgID: "org_1", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	reasons := 0
	for _, ev := range evs {
		if ev.Type == "running" && strings.Contains(string(ev.Data), `"reason":"node_restarted"`) {
			reasons++
		}
	}
	if reasons != 1 {
		t.Errorf("%d events give the restart as their reason, want 1", reasons)
	}
}

// The console and the API it talks to share a listener, which takes no part in
// what tenants reach, and which sandboxes must not reach either.
func TestConsoleListener(t *testing.T) {
	cfg := config.Defaults()
	cfg.API.Listen, cfg.API.MetricsListen, cfg.API.ConsoleListen = "127.0.0.1:0", "", "127.0.0.1:0"
	cfg.Gateway.Enabled = false
	n := &node{cfg: cfg, log: testLog()}
	if err := n.listen(); err != nil {
		t.Fatal(err)
	}
	for _, s := range n.servers {
		defer s.ln.Close()
	}
	if n.server(consoleServer) == nil {
		t.Fatal("no listener for the console")
	}
	cfg.API.ConsoleListen = "127.0.0.1:18082"
	if _, reserved := nodeReservedPorts(cfg)[18082]; !reserved {
		t.Error("a preview could be pointed at the console")
	}
}
