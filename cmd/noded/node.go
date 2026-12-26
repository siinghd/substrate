package main

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/substrate-sh/substrate/internal/api"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/gateway"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/reconcile"
	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/version/buildinfo"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// node is everything a running noded consists of.
type node struct {
	cfg *config.Config
	log *logging.Logger
	st  store.Store
	drv vmm.Driver
	sup *reconcile.Supervisor
	net *netnsProvider // nil on tiers without sandbox networks
	api *api.Server
	gw  *gateway.Server // nil when the gateway is off
	// cell is nil unless the node belongs to a fleet.
	cell *cellLink

	servers []*server
	// drainStreams ends exec streams when shutdown begins.
	drainStreams context.Context
	endStreams   context.CancelFunc
	// failed receives the first listener that stops working.
	failed chan error

	usage *metrics.Sampler

	// Stopped in this order; see shutdown.go.
	sampler *tasks
	workers *tasks
	events  *tasks
}

// run starts a node and serves until ctx ends or a listener fails. Either way
// it drains before returning.
func run(ctx context.Context, cfg *config.Config, log *logging.Logger, opts store.OpenOptions) error {
	if err := prepareDataDir(cfg.Node.DataDir); err != nil {
		return err
	}
	lock, err := lockDataDir(cfg.Node.DataDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := prepareTemplateRoots(cfg); err != nil {
		return err
	}
	st, err := openStore(cfg.Node.DataDir, opts)
	if err != nil {
		return err
	}
	defer st.Close()
	// In a fleet the tenants come from the cell.
	if cfg.Mode != "node" || cfg.API.BootstrapKey != "" {
		if err := bootstrap(ctx, st, cfg.API.BootstrapKey, insecureDev(), log); err != nil {
			return fmt.Errorf("bootstrap: %w", err)
		}
	}
	if cfg.API.AdminKey == "" {
		log.Warn("SUBSTRATE_ADMIN_KEY is not set: the admin API is off, so no image or tenant can be added")
	}

	n, err := startNode(ctx, cfg, log, st)
	if err != nil {
		if ctx.Err() != nil {
			log.Info("stopped before the node was ready")
			return nil
		}
		return err
	}
	log.Info("noded ready", "mode", cfg.Mode, "driver", cfg.Driver.Name, "memory_mib", n.sup.SchedulableMiB())

	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err = <-n.failed:
		log.Error("shutting down after a failure", "err", err.Error())
	}
	n.shutdown()
	return err
}

// startNode brings the node up. The order matters:
//
//   - The runtime is checked and every port is taken before anything that runs
//     is touched, so a node that cannot serve changes nothing.
//   - Survivors of the last process are recovered before their networks are
//     swept, and adopted before anything could start a second machine on the
//     same disk.
//   - Requests are served last.
func startNode(ctx context.Context, cfg *config.Config, log *logging.Logger, st store.Store) (_ *node, err error) {
	n := &node{
		cfg: cfg, log: log, st: st, failed: make(chan error, 1),
		sampler: newTasks(), workers: newTasks(), events: newTasks(),
	}
	n.drainStreams, n.endStreams = context.WithCancel(context.Background())
	defer func() {
		if err != nil {
			n.abandonStart()
		}
	}()

	if n.drv, err = buildDriver(ctx, cfg, log); err != nil {
		return nil, err
	}
	if err := checkDriver(ctx, n.drv); err != nil {
		return nil, err
	}
	if err := n.listen(); err != nil {
		return nil, err
	}

	if cfg.Mode == "node" {
		// Before the API exists, which has to know the node's id.
		if n.cell, err = joinCell(ctx, cfg, log, n.drv.Caps().Tier); err != nil {
			return nil, err
		}
	}

	if err := buildinfo.Register(prometheus.DefaultRegisterer); err != nil {
		return nil, err
	}
	metrics.SetEventSink(func(ctx context.Context, e store.Event) error { return st.AppendEvent(ctx, &e) })

	n.sup = reconcile.NewSupervisor(st, n.drv, log, cfg.Node.DataDir)
	n.events.Go(n.sup.Events)
	if err := n.takeOver(ctx); err != nil {
		return nil, err
	}

	n.api = api.NewServer(cfg, log, st, n.sup)
	if n.cell != nil {
		n.api.SetCellAssertionSecret(n.cell.assertionSecret())
	}
	if r, ok := n.drv.(vmm.Readier); ok {
		n.api.SetDriverReady(r.Ready)
	}
	if err := n.buildGateway(); err != nil {
		return nil, err
	}
	if n.gw != nil {
		n.api.SetRouteChangeHook(routeChanged(n.gw))
		n.sup.SetRouteChangeHook(n.gw.InvalidateSandbox)
	}
	if err := n.recordPrices(ctx, time.Now()); err != nil {
		return nil, err
	}
	if err := n.startMetering(ctx); err != nil {
		return nil, err
	}

	n.sup.StartWorkers(n.workers.ctx, 0)
	n.workers.Go(n.converge)
	n.workers.Go(func(ctx context.Context) { n.sup.WatchMemory(ctx, reconcile.PressureConfig{}) })
	n.startMaintenance()
	n.serve()
	if n.cell != nil {
		// The cell sends sandboxes as soon as it hears from the node.
		n.workers.Go(n.reportToCell)
	}
	return n, nil
}

// takeOver gives the supervisor its machines, networks and limits.
func (n *node) takeOver(ctx context.Context) error {
	left, err := recoverMachines(ctx, n.st, n.drv, n.log)
	if err != nil {
		return err
	}
	if n.net, err = newNetnsProvider(ctx, n.cfg, n.log, left.ids()); err != nil {
		return fmt.Errorf("sandbox networking: %w", err)
	}
	if n.net != nil {
		n.sup.SetNetwork(n.net)
		left.dropUnreachable(n.net.GuestIP, n.log)
	}
	if err := setCapacity(n.cfg, n.sup, n.log); err != nil {
		return err
	}
	n.sup.Adopt(left.machines)
	return sweepDriver(ctx, n.drv, left.keep)
}

// converge runs the reconciler. Slow work goes to the supervisor's own workers.
func (n *node) converge(ctx context.Context) {
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()
	for {
		metrics.SetLive(n.sup.LiveCount())
		metrics.SetMemory(n.sup.ReservedMiB(), n.sup.SchedulableMiB())
		n.sup.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// tasks is a group of goroutines that end together.
type tasks struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newTasks() *tasks {
	t := &tasks{}
	t.ctx, t.cancel = context.WithCancel(context.Background())
	return t
}

func (t *tasks) Go(fn func(ctx context.Context)) {
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		fn(t.ctx)
	}()
}

// Stop cancels the group and waits for it, but not past the end of ctx. It
// reports whether every goroutine returned.
func (t *tasks) Stop(ctx context.Context) bool {
	t.cancel()
	done := make(chan struct{})
	go func() {
		t.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	}
}
