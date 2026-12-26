package main

import (
	"context"
	"fmt"
	"time"

	"github.com/substrate-sh/substrate/internal/billing"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/store"
)

// invoicer stores each month's invoices once the month is over. Collecting the
// money is a separate, manual step.
type invoicer struct {
	st   store.Store
	plan billing.Plan
	log  *logging.Logger
	// done is the newest month known to be complete, to spare the hourly run a
	// query per organisation. Restarting forgets it, which is harmless.
	done time.Time
}

// recordPrices notes the prices of the config file, so that usage from before a
// change keeps the price it had. Only a standalone node prices anything.
func (n *node) recordPrices(ctx context.Context, now time.Time) error {
	if n.cfg.Mode != "standalone" {
		return nil
	}
	since, err := billing.RecordDefaultPlan(ctx, n.st, billing.PlanFromConfig(n.cfg.Billing), now)
	if err != nil {
		return fmt.Errorf("record the configured prices: %w", err)
	}
	switch {
	case since.After(now):
		n.log.Warn("the prices in the config file do not apply yet: a new billing.currency waits for the start of next month, because an invoice cannot hold two currencies",
			"from", since.Format(time.RFC3339))
	case since.Equal(now.Truncate(time.Millisecond)): // recorded just now, and not the first
		n.log.Warn("the prices in the config file have changed; earlier usage keeps the old ones", "from", since.Format(time.RFC3339))
	}
	return nil
}

func (v *invoicer) finalize(ctx context.Context, now time.Time) {
	complete := true
	for _, month := range monthsToFinalize(now) {
		if !month.After(v.done) {
			continue
		}
		written, err := billing.FinalizeMonth(ctx, v.st, v.plan, month, now)
		if written > 0 {
			v.log.Info("invoices finalised", "month", month.Format("2006-01"), "count", written)
		}
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			// Later months still get theirs: a month whose usage has been pruned
			// would otherwise stop invoicing for good.
			complete = false
			v.log.Error("invoices incomplete; retrying in an hour", "month", month.Format("2006-01"), "err", err.Error())
		}
		if complete {
			v.done = month
		}
	}
}

// monthsToFinalize lists the last months that are over, oldest first. The
// newest is left out until late samples have had time to arrive.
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
