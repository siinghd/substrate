package main

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/substrate-sh/substrate/internal/billing"
	"github.com/substrate-sh/substrate/internal/cell"
	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

const (
	backupPrefix = "substrate-cell-"
	backupRetry  = 5 * time.Minute
	// idempotencyKeep covers the replay window with an hour to spare.
	idempotencyKeep      = store.IdempotencyReplayWindow + time.Hour
	pruneBatch           = 5000
	invoiceCatchUpMonths = 3
	// invoiceSettle is how long the cell must have run before it writes invoices.
	// After an outage of the cell its nodes first deliver what they have kept.
	invoiceSettle = 30 * time.Minute
	// invoiceDeadline is how long after the end of a month a node can hold up
	// invoices. Some never come back, and nodes keep their usage for 7 days.
	invoiceDeadline = 7 * 24 * time.Hour
)

// startMaintenance runs the cell's background work until ctx ends. The function
// it returns waits for that. All of it may run on several replicas at once.
func startMaintenance(ctx context.Context, cfg *config.Config, log *logging.Logger, st store.Store, srv *cell.Server) (wait func(context.Context)) {
	var wg sync.WaitGroup
	wg.Go(func() { srv.WatchNodes(ctx) })
	wg.Go(func() {
		every(ctx, time.Minute, func() {
			srv.FlushKeyUse(ctx)
			metrics.UpdateRuntimeGauges()
			if _, err := metrics.PersistHistograms(ctx, st, prometheus.DefaultGatherer); err != nil && ctx.Err() == nil {
				log.Warn("metric snapshot failed", "err", err.Error())
			}
		})
	})
	wg.Go(func() { every(ctx, 10*time.Minute, func() { prune(ctx, cfg, log, st, srv) }) })
	inv := newInvoicer(cfg, log, st, srv, time.Now())
	wg.Go(func() { every(ctx, time.Hour, func() { inv.finalize(ctx, time.Now()) }) })
	metrics.SetBackupEnabled(cfg.Cell.BackupEnabled)
	if cfg.Cell.BackupEnabled {
		b := &backupLoop{st: st, dir: cfg.Cell.BackupDir, keep: cfg.Cell.BackupKeep, log: log,
			interval: time.Duration(cfg.Cell.BackupIntervalMins) * time.Minute}
		wg.Go(func() { b.run(ctx) })
	} else {
		log.Warn("scheduled backups are DISABLED; the database is not being copied by the cell")
	}
	return func(limit context.Context) {
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-limit.Done():
			log.Warn("background tasks did not stop in time")
		}
	}
}

// every runs fn now and then once per interval until ctx ends.
func every(ctx context.Context, interval time.Duration, fn func()) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		fn()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// ---- retention ----

func retentionPolicy(l config.LimitsConfig, now time.Time) store.PrunePolicy {
	before := func(days int) time.Time {
		if days <= 0 {
			return time.Time{} // keep for ever
		}
		return now.AddDate(0, 0, -days)
	}
	return store.PrunePolicy{Ops: before(l.RetentionDays), RawUsage: before(l.RawUsageRetentionDays),
		Usage: before(l.UsageRetentionDays), Idempotency: now.Add(-idempotencyKeep)}
}

func prune(ctx context.Context, cfg *config.Config, log *logging.Logger, st store.Store, srv *cell.Server) {
	policy := retentionPolicy(cfg.Limits, time.Now())
	rows, err := st.Prune(ctx, policy, pruneBatch)
	if err == nil && !policy.Ops.IsZero() {
		var n int64
		n, err = srv.Prune(ctx, policy.Ops)
		rows += n
	}
	if err != nil && ctx.Err() == nil {
		log.Warn("retention prune failed", "err", err.Error())
	}
	if rows > 0 {
		log.Info("retention pruned", "rows", rows)
	}
}

// ---- invoices ----

// recordPrices notes the prices of the config file, so that usage from before a
// change keeps the price it had. Call it before anything quotes or invoices.
func recordPrices(ctx context.Context, cfg *config.Config, log *logging.Logger, st store.Store, now time.Time) error {
	now = now.Truncate(time.Millisecond) // as it is stored
	from, err := billing.RecordDefaultPlan(ctx, st, billing.PlanFromConfig(cfg.Billing), now)
	if err != nil {
		return fmt.Errorf("record the configured prices: %w", err)
	}
	switch {
	case from.After(now):
		log.Warn("the prices in the config file do not apply yet: a new billing.currency waits for the start of next month, because an invoice cannot hold two currencies",
			"from", from.UTC().Format(time.RFC3339))
	case from.Equal(now):
		log.Warn("the prices in the config file have changed; earlier usage keeps the old ones", "from", from.UTC().Format(time.RFC3339))
	}
	return nil
}

// invoicer stores each month's invoices once the month is over.
type invoicer struct {
	st   store.Store
	plan billing.Plan
	log  *logging.Logger
	done time.Time // the newest month known to be complete
	// outstanding returns the nodes that may still have usage of a period, each
	// with the organisations it may be of.
	outstanding func(ctx context.Context, from, to time.Time) (map[string][]string, error)
	started     time.Time
}

func newInvoicer(cfg *config.Config, log *logging.Logger, st store.Store, srv *cell.Server, started time.Time) *invoicer {
	return &invoicer{st: st, plan: billing.PlanFromConfig(cfg.Billing), log: log, outstanding: srv.UsageOutstanding, started: started}
}

func (v *invoicer) finalize(ctx context.Context, now time.Time) {
	if now.Sub(v.started) < invoiceSettle {
		return
	}
	complete := true
	for _, month := range monthsToFinalize(now) {
		if !month.After(v.done) {
			continue
		}
		end := month.AddDate(0, 1, 0)
		// An invoice is never changed: usage that comes later is an adjustment on
		// the next one. It belongs on this one, so it is worth a wait.
		late, err := v.outstanding(ctx, month, end)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			complete = false
			v.log.Error("invoices not written: cannot tell whether all usage has arrived", "month", month.Format("2006-01"), "err", err.Error())
			continue
		}
		nodes := slices.Sorted(maps.Keys(late))
		// Only the organisations concerned wait. A customer's own machine can keep
		// its usage back for as long as the customer likes.
		waiting := map[string]bool{}
		if len(late) > 0 && now.Before(end.Add(invoiceDeadline)) {
			complete = false
			for _, orgs := range late {
				for _, org := range orgs {
					waiting[org] = true
				}
			}
			v.log.Warn("invoices wait for usage that nodes have not delivered yet", "month", month.Format("2006-01"), "nodes", nodes,
				"organisations", len(waiting), "at_most_until", end.Add(invoiceDeadline).Format(time.RFC3339))
		}
		written, err := billing.FinalizeMonthExcept(ctx, v.st, v.plan, month, now, waiting)
		if written > 0 {
			v.log.Info("invoices finalised", "month", month.Format("2006-01"), "count", written)
			if len(late) > 0 && len(waiting) == 0 {
				v.log.Error("invoices were written without the last usage of some nodes; if it still arrives, the next invoice charges it as an adjustment",
					"month", month.Format("2006-01"), "nodes", nodes)
			}
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			complete = false // later months still get theirs
			v.log.Error("invoices incomplete; retrying in an hour", "month", month.Format("2006-01"), "err", err.Error())
		}
		if complete {
			v.done = month
		}
	}
}

// monthsToFinalize lists the last months that are over, oldest first. The newest
// is left out until late usage of the nodes has had time to arrive.
func monthsToFinalize(now time.Time) []time.Time {
	now = now.UTC()
	this := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	var out []time.Time
	for back := invoiceCatchUpMonths; back >= 1; back-- {
		month := this.AddDate(0, -back, 0)
		if !now.Before(month.AddDate(0, 1, 0).Add(billing.FinalizeDelay)) {
			out = append(out, month)
		}
	}
	return out
}

// ---- backups ----

// backupLoop dumps the database on a schedule and verifies every dump.
type backupLoop struct {
	st       store.Store
	dir      string
	interval time.Duration
	keep     int
	log      *logging.Logger
}

func (b *backupLoop) run(ctx context.Context) {
	// A missing pg_dump would otherwise show up only as backups that never appear.
	if err := store.CheckBackup(ctx, b.st); err != nil && ctx.Err() == nil {
		b.log.Error("backups cannot run", "err", err.Error(),
			"fix", "install the Postgres client tools of the server's version, or set cell.backup_enabled: false")
		metrics.ObserveBackup(err, time.Now())
	}
	t := time.NewTimer(b.firstDelay(time.Now()))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := b.once(ctx)
		if ctx.Err() != nil {
			return
		}
		next := b.interval
		switch {
		case errors.Is(err, store.ErrBackupBusy):
			b.log.Info("another replica is making the backup")
		case err != nil:
			b.log.Error("backup FAILED", "dir", b.dir, "err", err.Error())
			metrics.ObserveBackup(err, time.Now())
			next = min(b.interval, backupRetry)
		default:
			metrics.ObserveBackup(nil, time.Now())
		}
		t.Reset(next)
	}
}

func (b *backupLoop) once(ctx context.Context) error {
	backuper, ok := b.st.(store.Backuper)
	if !ok {
		return errors.New("this store cannot be backed up from here")
	}
	path := filepath.Join(b.dir, store.BackupNameFor(b.st, backupPrefix, time.Now()))
	size, err := backuper.Backup(ctx, path)
	if err != nil {
		return err
	}
	if err := store.VerifyBackup(ctx, path); err != nil {
		return fmt.Errorf("backup was written but does not verify: %w", err)
	}
	if _, err := store.RotateBackups(b.dir, backupPrefix, b.keep); err != nil {
		b.log.Error("old backups could not be removed", "err", err.Error())
	}
	b.log.Info("backup ok", "path", path, "bytes", size)
	return nil
}

// firstDelay is zero unless a recent backup exists. One per start would let a
// cell in a restart loop replace every older copy within minutes.
func (b *backupLoop) firstDelay(now time.Time) time.Duration {
	entries, err := os.ReadDir(b.dir)
	if err != nil {
		return 0 // the first attempt reports what is wrong with the directory
	}
	ext := filepath.Ext(store.BackupNameFor(b.st, backupPrefix, now))
	var newest time.Time
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), backupPrefix) || filepath.Ext(e.Name()) != ext {
			continue // failed copies end in .bad
		}
		if fi, err := e.Info(); err == nil && fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
	}
	if newest.IsZero() || newest.After(now) {
		return 0
	}
	metrics.ObserveBackup(nil, newest)
	return max(0, b.interval-now.Sub(newest))
}
