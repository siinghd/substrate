package store

import (
	"context"
	"database/sql"
	"time"
)

const (
	defaultPruneBatch = 5000
	// pruneMaxSandboxes bounds the IN list used to delete a sandbox's children.
	pruneMaxSandboxes = 500
	// prunePause lets writers that queued behind one batch go before the next.
	prunePause = 10 * time.Millisecond

	pruneLockKey int64 = 0x5355425354524156
)

// PruneBefore applies one cutoff to operational data, idempotency records and
// raw usage samples. It never touches the billing ledger: with one cutoff for
// everything, a month's first days were gone before the month was invoiced.
func (s *sqlStore) PruneBefore(ctx context.Context, cutoff time.Time) (int64, error) {
	return s.Prune(ctx, PrunePolicy{Ops: cutoff, RawUsage: cutoff, Idempotency: cutoff}, 0)
}

// Prune deletes what the policy no longer keeps. It works in short batches,
// because one large DELETE holds SQLite's only write lock until it is done. On
// Postgres one replica prunes at a time and the others return 0.
func (s *sqlStore) Prune(ctx context.Context, p PrunePolicy, batch int) (int64, error) {
	if batch <= 0 {
		batch = defaultPruneBatch
	}
	if s.dialect != "postgres" || s.tx != nil {
		return s.prune(ctx, p, batch)
	}
	var total int64
	_, err := withTryLock(ctx, s.db, pruneLockKey, func() error {
		var err error
		total, err = s.prune(ctx, p, batch)
		return err
	})
	return total, err
}

// withTryLock runs fn while holding a session advisory lock, or returns false
// without running it when another replica holds the lock.
func withTryLock(ctx context.Context, db *sql.DB, key int64, fn func() error) (bool, error) {
	conn, err := db.Conn(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	var got bool
	if err := conn.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&got); err != nil || !got {
		return false, err
	}
	defer unlockAdvisory(conn, key)
	return true, fn()
}

func (s *sqlStore) prune(ctx context.Context, p PrunePolicy, batch int) (total int64, err error) {
	run := func(table, where string, cutoff int64) {
		if err != nil {
			return
		}
		var n int64
		n, err = s.deleteBatched(ctx, table, where, cutoff, batch)
		total += n
	}

	if !p.Idempotency.IsZero() {
		run(`idempotency`, `created_at < ?`, ms(p.Idempotency))
	}
	if !p.RawUsage.IsZero() && err == nil {
		// Whole hours only, and the floor is recorded before the first delete:
		// UsageRollup may trust any hour at or above it to be complete.
		cut := floorHour(ms(p.RawUsage))
		if err = s.raiseMetaInt(ctx, metaRawUsageFloor, cut); err == nil {
			run(`usage_samples`, `ts < ?`, cut)
		}
	}
	if !p.Usage.IsZero() && err == nil {
		cut := floorHour(ms(p.Usage))
		if err = s.raiseMetaInt(ctx, metaUsageFloor, cut); err == nil {
			run(`usage_hourly`, `hour < ?`, cut)
		}
		if err == nil {
			var n int64
			n, err = s.execAffected(ctx, `DELETE FROM egress_usage WHERE period < ?`, egressPeriod(p.Usage))
			total += n
		}
	}
	if !p.Ops.IsZero() {
		cut := ms(p.Ops)
		run(`events`, `ts < ?`, cut)
		run(`metric_snapshots`, `ts < ?`, cut)
		run(`execs`, `created_at < ? AND finished_at IS NOT NULL`, cut)
		// An unfinished exec of a live sandbox may really still be running,
		// however old it is. Without a live sandbox its handle is long dead.
		run(`execs`, `created_at < ? AND finished_at IS NULL AND NOT EXISTS (
		   SELECT 1 FROM sandboxes s WHERE s.id = execs.sandbox_id AND s.state NOT IN ('destroyed','error'))`, cut)
		if err == nil {
			var n int64
			n, err = s.pruneSandboxes(ctx, cut, min(batch, pruneMaxSandboxes))
			total += n
		}
	}
	return total, err
}

// deleteBatched deletes the matching rows of table a batch at a time.
func (s *sqlStore) deleteBatched(ctx context.Context, table, where string, cutoff int64, batch int) (int64, error) {
	q := `DELETE FROM ` + table + ` WHERE rowid IN (SELECT rowid FROM ` + table + ` WHERE ` + where + ` LIMIT ?)`
	if s.dialect == "postgres" {
		q = `DELETE FROM ` + table + ` WHERE ctid = ANY(ARRAY(SELECT ctid FROM ` + table + ` WHERE ` + where + ` LIMIT ?))`
	}
	var total int64
	for {
		n, err := s.execAffected(ctx, q, cutoff, batch)
		total += n
		if err != nil || n < int64(batch) {
			return total, err
		}
		if err := sleepCtx(ctx, prunePause); err != nil {
			return total, err
		}
	}
}

// pruneSandboxes deletes long-destroyed sandboxes together with their ports,
// execs and snapshots, so that no child row outlives its parent.
func (s *sqlStore) pruneSandboxes(ctx context.Context, cutoff int64, batch int) (int64, error) {
	var total int64
	for {
		var ids []string
		err := s.inTx(ctx, func(t *sqlStore) error {
			rows, err := t.query(ctx, `SELECT id FROM sandboxes WHERE state = 'destroyed' AND updated_at < ? LIMIT ?`, cutoff, batch)
			ids, err = collect(rows, err, scanString)
			if err != nil || len(ids) == 0 {
				return err
			}
			return t.deleteSandboxRows(ctx, ids)
		})
		if err != nil {
			return total, err
		}
		total += int64(len(ids))
		if len(ids) < batch {
			return total, nil
		}
		if err := sleepCtx(ctx, prunePause); err != nil {
			return total, err
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
