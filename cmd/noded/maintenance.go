package main

import (
	"context"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/substrate-sh/substrate/internal/billing"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

const (
	// idempotencyKeep covers the replay window with an hour to spare.
	idempotencyKeep = store.IdempotencyReplayWindow + time.Hour
	pruneBatch      = 5000
	// invoiceCatchUpMonths is how many past months are checked for a missing
	// invoice, in case the node was down when one was due.
	invoiceCatchUpMonths = 3
)

func (n *node) startMaintenance() {
	n.workers.Go(func(ctx context.Context) { every(ctx, time.Minute, n.recordMetrics) })
	n.workers.Go(func(ctx context.Context) { every(ctx, 10*time.Minute, n.prune) })
	// The cell bills in a fleet: one node sees only part of a tenant's usage.
	if n.cfg.Mode == "standalone" {
		inv := invoicer{st: n.st, plan: billing.PlanFromConfig(n.cfg.Billing), log: n.log}
		n.workers.Go(func(ctx context.Context) {
			every(ctx, time.Hour, func(ctx context.Context) { inv.finalize(ctx, time.Now()) })
		})
	}
	metrics.SetBackupEnabled(n.cfg.Backup.Enabled)
	if n.cfg.Backup.Enabled {
		b := newBackupLoop(n.st, n.cfg.Backup, n.log)
		n.workers.Go(b.run)
	} else {
		n.log.Warn("scheduled backups are DISABLED; the store is not being copied anywhere")
	}
}

// every runs fn now and then once per interval until ctx ends.
func every(ctx context.Context, interval time.Duration, fn func(context.Context)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		fn(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// recordMetrics keeps latency percentiles in the store, so that trends survive a
// restart.
func (n *node) recordMetrics(ctx context.Context) {
	metrics.UpdateRuntimeGauges()
	if _, err := metrics.PersistHistograms(ctx, n.st, prometheus.DefaultGatherer); err != nil && ctx.Err() == nil {
		n.log.Warn("metric snapshot failed", "err", err.Error())
	}
}

// retentionPolicy turns the configured days into cutoffs. 0 days keeps rows for
// ever, which the store expresses as a zero time.
func retentionPolicy(l config.LimitsConfig, now time.Time) store.PrunePolicy {
	before := func(days int) time.Time {
		if days <= 0 {
			return time.Time{}
		}
		return now.AddDate(0, 0, -days)
	}
	return store.PrunePolicy{
		Ops:         before(l.RetentionDays),
		RawUsage:    before(l.RawUsageRetentionDays),
		Usage:       before(l.UsageRetentionDays),
		Idempotency: now.Add(-idempotencyKeep),
	}
}

func (n *node) prune(ctx context.Context) {
	rows, err := n.st.Prune(ctx, retentionPolicy(n.cfg.Limits, time.Now()), pruneBatch)
	if err != nil && ctx.Err() == nil {
		n.log.Warn("retention prune failed", "err", err.Error())
	}
	logs, err := n.api.PruneExecLogs(ctx, execLogAge(n.cfg.Limits.RetentionDays))
	if err != nil && ctx.Err() == nil {
		n.log.Warn("exec log prune failed", "err", err.Error())
	}
	if rows > 0 || logs > 0 {
		n.log.Info("retention pruned", "rows", rows, "exec_logs", logs)
	}
}

// execLogAge keeps output as long as the exec records. Even with no limit the
// logs of destroyed sandboxes still go; only the store's rows are kept for ever.
func execLogAge(days int) time.Duration {
	if days <= 0 {
		days = 100 * 365
	}
	return time.Duration(days) * 24 * time.Hour
}
