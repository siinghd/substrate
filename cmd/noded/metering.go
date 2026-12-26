package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/substrate-sh/substrate/internal/abuse"
	"github.com/substrate-sh/substrate/internal/metrics"
)

// liveIDs lists the sandboxes to sample.
type liveIDs func() []string

func (f liveIDs) LiveIDs() []string { return f() }

// startMetering samples usage and acts on it: egress quotas and abuse signals.
func (n *node) startMetering(ctx context.Context) error {
	if err := n.checkEgressPrice(); err != nil {
		return err
	}
	proc := metrics.NewProcResolver(n.sup.VMMpid)
	proc.SetCgroupSource(n.sup.CgroupPath)

	// Whatever is live now was adopted, and an earlier process may have billed it.
	// Taken before any sandbox can start, this baseline leaves out nobody's time.
	proc.Sync(n.sup.LiveSandboxes())
	n.sup.SetFinalReadingHook(proc.Final)

	n.usage = metrics.NewSampler(n.st, n.log)
	n.usage.SetTier(n.sup.Tier())
	n.usage.SetProcResolver(proc)
	if n.net != nil {
		meter := metrics.NewNetMeter(metrics.NetSourceOf(n.net.Counters))
		n.usage.SetNetMeter(meter)
		// The meter's first reading is only a baseline. Taken now, before any
		// sandbox can start, it costs nobody their first seconds of traffic.
		if _, err := meter.Collect(ctx); err != nil {
			return fmt.Errorf("read traffic counters: %w", err)
		}
	}
	live := liveIDs(func() []string {
		ids := n.sup.LiveSandboxes()
		proc.Sync(ids) // forgets the baselines of those that are gone
		return ids
	})
	// The store fills in who a sample belongs to, for a whole batch at once.
	owner := func(string) (project, user string) { return "", "" }
	n.sampler.Go(func(ctx context.Context) { n.usage.Run(ctx, live, owner) })

	guard, err := abuse.New(n.abuseConfig(), n.abuseDeps())
	if err != nil {
		return err
	}
	n.workers.Go(guard.Run)
	return nil
}

// checkEgressPrice refuses a price for something this node cannot count. Without
// sandbox networks a sandbox has no egress; only on the process tier does it
// have some that nobody measures.
func (n *node) checkEgressPrice() error {
	if n.cfg.Driver.Name == "process" && n.cfg.Billing.EgressGBNanoCents > 0 {
		return errors.New("billing.egress_gb_nano_cents is set, but the process tier cannot measure egress")
	}
	return nil
}

func (n *node) abuseConfig() abuse.Config {
	cfg := abuse.DefaultConfig()
	pps := n.cfg.Network.AbusePPS
	switch {
	case pps <= 0:
	case n.net == nil:
		n.log.Warn("network.abuse_pps has no effect without sandbox networks")
	default:
		cfg.Packets = abuse.Rule{Mode: abuse.Alert, Threshold: float64(pps), Window: 5 * time.Minute}
	}
	return cfg
}

func (n *node) abuseDeps() abuse.Deps {
	d := abuse.Deps{
		Store:      n.st,
		SuspendOrg: n.suspendOrg,
		Warn:       func(msg string, kv ...any) { n.log.Warn(msg, kv...) },
	}
	if n.net != nil {
		d.SetBlocked, d.PacketsSent = n.net.SetBlocked, n.net.PacketsSent
	}
	return d
}
