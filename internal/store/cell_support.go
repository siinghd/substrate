package store

import (
	"context"
	"errors"
	"slices"
	"time"
)

// What the cell needs of the store beyond the Store interface.

func init() {
	migrations = append(migrations, cellMigration)
	// The runner takes them in order, whichever file they come from.
	slices.SortFunc(migrations, func(a, b migration) int { return a.id - b.id })
}

var cellMigration = migration{
	id: 20, name: "fleet: limits on what nodes report, when placements were lost, how far usage was delivered",
	postgresTables: `
-- What the nodes have put on the books for each sandbox and hour. usage_hourly
-- has the amounts; this has the numbers of records.
CREATE TABLE IF NOT EXISTS report_hours (
  sandbox_id TEXT NOT NULL, hour BIGINT NOT NULL,
  samples BIGINT NOT NULL, events BIGINT NOT NULL,
  PRIMARY KEY (sandbox_id, hour));
`,
	postgresColumns: []column{
		// The credential epoch that the token produced; -1 if it was used before
		// this column existed.
		{"enroll_tokens", "used_epoch", "BIGINT NOT NULL DEFAULT -1"},
		{"placements", "lost_at", "BIGINT NOT NULL DEFAULT 0"},
		// The cell has all usage of the node up to this time.
		{"nodes", "usage_through", "BIGINT NOT NULL DEFAULT 0"},
	},
	postgresFixes: []string{
		`UPDATE placements SET lost_at = updated_at WHERE state = 'lost' AND lost_at = 0`,
		// Oversized lists from before they were limited. The next heartbeat of the
		// node fills them in again.
		`UPDATE nodes SET snapshot_cache = '[]' WHERE length(snapshot_cache) > 1000000`,
		`UPDATE nodes SET images = '[]' WHERE length(images) > 1000000`,
	},
}

// ReportLimits is the most that one sandbox can add to the books in one hour.
type ReportLimits struct {
	Samples, Events int64
	Seconds         int64 // running time
	NetBytes        int64 // each way
	// CPUUS depends on the size of the sandbox. One without an entry gets none.
	CPUUS map[string]int64
}

type ReportResult struct {
	// Stored are the samples that were new.
	Stored []UsageSample
	// SamplesOver and EventsOver were left out because of the limits.
	SamplesOver, EventsOver int
}

// ReportStore takes in what a node reports.
type ReportStore interface {
	InsertReport(ctx context.Context, nodeID string, us []UsageSample, evs []*Event, l ReportLimits) (ReportResult, error)
}

var _ ReportStore = (*sqlStore)(nil)

type hourBooks struct {
	samples, events, seconds, cpu, rx, tx int64
	changed                               bool
}

// InsertReport stores usage and events within the limits. Records that are
// already stored do not count against them, so repeating a report changes
// nothing. It works on Postgres only.
func (s *sqlStore) InsertReport(ctx context.Context, nodeID string, us []UsageSample, evs []*Event, l ReportLimits) (ReportResult, error) {
	if s.dialect != "postgres" {
		return ReportResult{}, errors.New("node reports need a postgres store")
	}
	var res ReportResult
	err := s.inTx(ctx, func(t *sqlStore) error {
		// Parallel reports of one node would each see the same room left.
		if _, err := t.exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended(?, 0))`, "report/"+nodeID); err != nil {
			return err
		}
		us, err := t.newSamples(ctx, us)
		if err != nil {
			return err
		}
		if evs, err = t.newEvents(ctx, evs); err != nil {
			return err
		}
		books, err := t.hourBooks(ctx, us, evs)
		if err != nil {
			return err
		}
		for _, u := range us {
			b := books[sampleKey{u.SandboxID, floorHour(ms(u.TS))}]
			seconds := u.IntervalS
			if !u.Running {
				seconds = 0
			}
			// Written as subtractions, which cannot overflow.
			if b.samples >= l.Samples || seconds > l.Seconds-b.seconds || u.CPUUS > l.CPUUS[u.SandboxID]-b.cpu ||
				u.RxBytes > l.NetBytes-b.rx || u.TxBytes > l.NetBytes-b.tx {
				res.SamplesOver++
				continue
			}
			b.samples++
			b.seconds, b.cpu, b.rx, b.tx = b.seconds+seconds, b.cpu+u.CPUUS, b.rx+u.RxBytes, b.tx+u.TxBytes
			b.changed = true
			res.Stored = append(res.Stored, u)
		}
		var events []*Event
		for _, e := range evs {
			b := books[sampleKey{e.SandboxID, floorHour(ms(e.TS))}]
			if b.events >= l.Events {
				res.EventsOver++
				continue
			}
			b.events++
			b.changed = true
			events = append(events, e)
		}
		return errors.Join(t.saveReportHours(ctx, books), t.InsertUsageSamples(ctx, res.Stored), t.AppendEvents(ctx, events))
	})
	if err != nil {
		return ReportResult{}, err
	}
	return res, nil
}

// newSamples leaves out those that are stored already, or twice in us.
func (s *sqlStore) newSamples(ctx context.Context, us []UsageSample) ([]UsageSample, error) {
	if len(us) == 0 {
		return nil, nil
	}
	sandboxes, times := make([]string, len(us)), make([]int64, len(us))
	for i, u := range us {
		sandboxes[i], times[i] = u.SandboxID, ms(u.TS)
	}
	rows, err := s.query(ctx, `SELECT u.sandbox_id, u.ts FROM unnest(?::text[], ?::bigint[]) k(sandbox_id, ts)
JOIN usage_samples u ON u.sandbox_id = k.sandbox_id AND u.ts = k.ts`, sandboxes, times)
	stored, err := collect(rows, err, func(r rowScanner) (k sampleKey, err error) { return k, r.Scan(&k.sandbox, &k.ts) })
	if err != nil {
		return nil, err
	}
	seen := make(map[sampleKey]bool, len(us))
	for _, k := range stored {
		seen[k] = true
	}
	var out []UsageSample
	for _, u := range us {
		if k := (sampleKey{u.SandboxID, ms(u.TS)}); !seen[k] {
			seen[k] = true
			out = append(out, u)
		}
	}
	return out, nil
}

func (s *sqlStore) newEvents(ctx context.Context, evs []*Event) ([]*Event, error) {
	if len(evs) == 0 {
		return nil, nil
	}
	ids := make([]string, len(evs))
	for i, e := range evs {
		ids[i] = e.ID
	}
	rows, err := s.query(ctx, `SELECT id FROM events WHERE id = ANY(?::text[])`, ids)
	stored, err := collect(rows, err, scanString)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(evs))
	for _, id := range stored {
		seen[id] = true
	}
	var out []*Event
	for _, e := range evs {
		if !seen[e.ID] {
			seen[e.ID] = true
			out = append(out, e)
		}
	}
	return out, nil
}

func (s *sqlStore) hourBooks(ctx context.Context, us []UsageSample, evs []*Event) (map[sampleKey]*hourBooks, error) {
	books := map[sampleKey]*hourBooks{}
	var sandboxes []string
	var hours []int64
	add := func(sandbox string, at time.Time) {
		k := sampleKey{sandbox, floorHour(ms(at))}
		if books[k] == nil {
			books[k] = &hourBooks{}
			sandboxes, hours = append(sandboxes, k.sandbox), append(hours, k.ts)
		}
	}
	for _, u := range us {
		add(u.SandboxID, u.TS)
	}
	for _, e := range evs {
		add(e.SandboxID, e.TS)
	}
	if len(books) == 0 {
		return books, nil
	}
	// A negative total, from before reports were checked, leaves no extra room.
	rows, err := s.query(ctx, `SELECT k.sandbox_id, k.hour, COALESCE(r.samples, 0), COALESCE(r.events, 0),
 GREATEST(COALESCE(h.running_s, 0), 0), GREATEST(COALESCE(h.cpu_us, 0), 0),
 GREATEST(COALESCE(h.rx_bytes, 0), 0), GREATEST(COALESCE(h.tx_bytes, 0), 0)
FROM unnest(?::text[], ?::bigint[]) k(sandbox_id, hour)
LEFT JOIN report_hours r ON r.sandbox_id = k.sandbox_id AND r.hour = k.hour
LEFT JOIN usage_hourly h ON h.sandbox_id = k.sandbox_id AND h.hour = k.hour`, sandboxes, hours)
	_, err = collect(rows, err, func(r rowScanner) (struct{}, error) {
		var k sampleKey
		var b hourBooks
		err := r.Scan(&k.sandbox, &k.ts, &b.samples, &b.events, &b.seconds, &b.cpu, &b.rx, &b.tx)
		books[k] = &b
		return struct{}{}, err
	})
	return books, err
}

func (s *sqlStore) saveReportHours(ctx context.Context, books map[sampleKey]*hourBooks) error {
	var sandboxes []string
	var hours, samples, events []int64
	for k, b := range books {
		if b.changed {
			sandboxes, hours = append(sandboxes, k.sandbox), append(hours, k.ts)
			samples, events = append(samples, b.samples), append(events, b.events)
		}
	}
	if len(sandboxes) == 0 {
		return nil
	}
	_, err := s.exec(ctx, `INSERT INTO report_hours (sandbox_id, hour, samples, events)
SELECT * FROM unnest(?::text[], ?::bigint[], ?::bigint[], ?::bigint[])
ON CONFLICT (sandbox_id, hour) DO UPDATE SET samples = excluded.samples, events = excluded.events`,
		sandboxes, hours, samples, events)
	return err
}
