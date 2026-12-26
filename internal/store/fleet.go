package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// PostgresDB returns the connection pool of a Postgres store. The cell keeps its
// node registry in the same database, and a second pool would double the
// connections it takes from the server.
func PostgresDB(st Store) (*sql.DB, error) {
	s, ok := st.(*sqlStore)
	if !ok || s.dialect != "postgres" {
		return nil, errors.New("not a postgres store")
	}
	return s.db, nil
}

// Outbox is what a node still has to send to its cell. Records stay until they
// are marked, so an outage of the cell costs nothing up to the retention period.
type Outbox interface {
	UnshippedUsage(ctx context.Context, limit int) ([]UsageSample, error)
	MarkUsageShipped(ctx context.Context, us []UsageSample) error
	UnshippedEvents(ctx context.Context, limit int) ([]*Event, error)
	MarkEventsShipped(ctx context.Context, ids []string) error
}

var _ Outbox = (*sqlStore)(nil)

func (s *sqlStore) UnshippedUsage(ctx context.Context, limit int) ([]UsageSample, error) {
	rows, err := s.query(ctx, `SELECT sandbox_id, ts, cpu_us, mem_peak_kb, rx_bytes, tx_bytes, running, interval_s
FROM usage_samples WHERE shipped = 0 ORDER BY ts LIMIT ?`, limit)
	return collect(rows, err, func(r rowScanner) (UsageSample, error) {
		var u UsageSample
		var ts int64
		var running int
		err := r.Scan(&u.SandboxID, &ts, &u.CPUUS, &u.MemPeakKB, &u.RxBytes, &u.TxBytes, &running, &u.IntervalS)
		u.TS, u.Running = fromMS(ts), running == 1
		return u, err
	})
}

func (s *sqlStore) MarkUsageShipped(ctx context.Context, us []UsageSample) error {
	return s.inTx(ctx, func(t *sqlStore) error {
		for _, u := range us {
			if _, err := t.exec(ctx, `UPDATE usage_samples SET shipped = 1 WHERE sandbox_id = ? AND ts = ?`,
				u.SandboxID, ms(u.TS)); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *sqlStore) UnshippedEvents(ctx context.Context, limit int) ([]*Event, error) {
	rows, err := s.query(ctx, `SELECT id, ts, org_id, project_id, sandbox_id, type, data
FROM events WHERE shipped = 0 ORDER BY ts LIMIT ?`, limit)
	return collect(rows, err, func(r rowScanner) (*Event, error) {
		var e Event
		var ts int64
		var data string
		err := r.Scan(&e.ID, &ts, &e.OrgID, &e.ProjectID, &e.SandboxID, &e.Type, &data)
		e.TS, e.Data = fromMS(ts), json.RawMessage(data)
		return &e, err
	})
}

func (s *sqlStore) MarkEventsShipped(ctx context.Context, ids []string) error {
	return s.inTx(ctx, func(t *sqlStore) error {
		for start := 0; start < len(ids); start += sqlChunk {
			batch := ids[start:min(start+sqlChunk, len(ids))]
			args := make([]any, len(batch))
			for i, id := range batch {
				args[i] = id
			}
			if _, err := t.exec(ctx, `UPDATE events SET shipped = 1 WHERE id IN (`+placeholders(len(batch))+`)`, args...); err != nil {
				return err
			}
		}
		return nil
	})
}
