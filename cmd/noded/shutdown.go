package main

import (
	"context"
	"sync"
	"time"
)

// The budgets add up to less than TimeoutStopSec=120 of the systemd unit, which
// kills whatever is left.
const (
	shutdownTotal = 115 * time.Second
	// shutdownTail is for the last writes, after the sandboxes have stopped.
	shutdownTail = 15 * time.Second
	// sandboxStopMax bounds pausing: every sandbox writes its memory to disk.
	sandboxStopMax = 90 * time.Second
	// requestGraceMax leaves the sandboxes at least 40s.
	requestGraceMax = 60 * time.Second
	gatewayGrace    = 5 * time.Second
	lateStartGrace  = 5 * time.Second
	lastUsageGrace  = 5 * time.Second
	lastReportGrace = 5 * time.Second
)

// shutdown stops the node: requests, then sandboxes, then the records about
// them. Every phase has a budget of its own. With a shared one, a single open
// stream used it all up and the sandboxes were left running without an owner.
func (n *node) shutdown() {
	deadline := time.Now().Add(shutdownTotal)
	n.api.SetDraining(true)
	n.stopServing()

	sandboxes, cancel := context.WithTimeout(context.Background(),
		min(sandboxStopMax, time.Until(deadline)-shutdownTail))
	n.sup.Shutdown(sandboxes)
	cancel()

	tail, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	late, cancelLate := context.WithTimeout(tail, lateStartGrace)
	if err := n.api.Wait(late); err != nil {
		n.log.Warn("background API work did not finish", "err", err.Error())
	}
	// A start that was already under way can have registered its machine after
	// the first pass.
	n.sup.Shutdown(late)
	cancelLate()

	if !n.sampler.Stop(tail) {
		n.log.Error("usage sampler did not stop; the last samples may be lost")
	} else {
		last, cancel := context.WithTimeout(tail, lastUsageGrace)
		if err := n.usage.Finish(last); err != nil {
			n.log.Error("the last CPU time and traffic may be missing from the usage records", "err", err.Error())
		}
		cancel()
	}
	if !n.workers.Stop(tail) {
		n.log.Warn("background tasks did not stop in time")
	}
	// Last, because everything above emits events.
	if !n.events.Stop(tail) {
		n.log.Error("event writer did not stop; the last events may be lost")
	}
	if n.cell != nil {
		// The node may never start again.
		last, cancel := context.WithTimeout(tail, lastReportGrace)
		if err := n.shipRecords(last); err != nil {
			n.log.Warn("the last usage and events stay here until the next start", "err", err.Error())
		}
		cancel()
	}
	if s := n.server(metricsServer); s != nil {
		s.http.Close()
	}
	n.log.Info("noded stopped")
}

// stopServing finishes the requests in flight, up to a limit, and closes the
// API, the console and the gateway.
func (n *node) stopServing() {
	n.endStreams()
	grace := time.Duration(n.cfg.API.ShutdownGraceSecs) * time.Second
	if grace > requestGraceMax {
		n.log.Warn("api.shutdown_grace_secs is capped, to leave time to stop sandboxes", "cap", requestGraceMax.String())
		grace = requestGraceMax
	}
	var wg sync.WaitGroup
	for name, budget := range map[string]time.Duration{apiServer: grace, consoleServer: grace, gatewayServer: min(grace, gatewayGrace)} {
		s := n.server(name)
		if s == nil {
			continue
		}
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(context.Background(), budget)
			defer cancel()
			if err := s.http.Shutdown(ctx); err != nil {
				n.log.Info("closing connections that did not finish in time", "server", s.name)
				s.http.Close()
			}
		})
	}
	wg.Wait()
}

// abandonStart releases what a failed start has taken. Machines are left alone:
// the next start takes them over.
func (n *node) abandonStart() {
	n.endStreams()
	for _, s := range n.servers {
		s.ln.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), shutdownTail)
	defer cancel()
	for _, t := range []*tasks{n.sampler, n.workers, n.events} {
		t.Stop(ctx)
	}
}
