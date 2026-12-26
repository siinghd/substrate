package store

import (
	"context"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Usage is kept at two resolutions. usage_samples holds what the sampler wrote,
// for days. usage_hourly holds one row per sandbox and hour, for as long as
// bills must be reproducible. Both are written in one transaction.

const hourMS = int64(time.Hour / time.Millisecond)

func floorHour(t int64) int64 { return t - mod(t, hourMS) }
func ceilHour(t int64) int64  { return floorHour(t + hourMS - 1) }

func mod(a, b int64) int64 { return ((a % b) + b) % b }

func (s *sqlStore) InsertUsageSample(ctx context.Context, u UsageSample) error {
	return s.InsertUsageSamples(ctx, []UsageSample{u})
}

// InsertUsageSamples records a batch and adds it to the hourly ledger and the
// orgs' monthly egress totals.
//
// It is all or nothing, and a sample is identified by (sandbox, ts), so
// retrying a batch is always safe: after a partial failure nothing was stored,
// and after a commit whose reply was lost every row is recognised and skipped.
func (s *sqlStore) InsertUsageSamples(ctx context.Context, us []UsageSample) error {
	if len(us) == 0 {
		return nil
	}
	return s.inTx(ctx, func(t *sqlStore) error {
		us, err := t.attributeSamples(ctx, us)
		if err != nil {
			return err
		}
		var stored []UsageSample
		for start := 0; start < len(us); start += sqlChunk {
			fresh, err := t.insertSampleChunk(ctx, us[start:min(start+sqlChunk, len(us))])
			if err != nil {
				return err
			}
			stored = append(stored, fresh...)
		}
		if err := t.addToHourly(ctx, stored); err != nil {
			return err
		}
		return t.addToEgress(ctx, stored)
	})
}

// No real sample comes near these limits. They exist because a node reports its
// own numbers: a total that wrapped to a negative number would erase the rest of
// the organisation's bill, and on Postgres an overflow fails the whole batch,
// which the node would then send again for ever.
const (
	maxSampleCount     int64 = 1 << 50 // microseconds or bytes
	maxSampleMemKB     int64 = 1 << 32 // 4 TiB
	maxSampleIntervalS int64 = 1 << 17 // a day and a half
	maxHourlyTotal     int64 = 1 << 50
	maxEgressTotal     int64 = 1 << 62
)

// bounded limits a sample to what the totals can hold.
func bounded(u UsageSample) UsageSample {
	clamp := func(v, limit int64) int64 { return min(max(v, 0), limit) }
	u.CPUUS = clamp(u.CPUUS, maxSampleCount)
	u.RxBytes = clamp(u.RxBytes, maxSampleCount)
	u.TxBytes = clamp(u.TxBytes, maxSampleCount)
	u.MemPeakKB = clamp(u.MemPeakKB, maxSampleMemKB)
	u.IntervalS = clamp(u.IntervalS, maxSampleIntervalS)
	return u
}

// addUpTo is the SQL that adds the inserted value to a stored total and stops at
// limit. The inserted value must lie between 0 and limit.
func addUpTo(table, col string, limit int64) string {
	return fmt.Sprintf(`%[2]s = CASE WHEN %[1]s.%[2]s > %[3]d - excluded.%[2]s THEN %[3]d ELSE %[1]s.%[2]s + excluded.%[2]s END`,
		table, col, limit)
}

type sampleKey struct {
	sandbox string
	ts      int64
}

// insertSampleChunk returns the samples that were not already stored.
func (s *sqlStore) insertSampleChunk(ctx context.Context, us []UsageSample) ([]UsageSample, error) {
	const row = `(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
	args := make([]any, 0, len(us)*11)
	byKey := make(map[sampleKey]UsageSample, len(us))
	for _, u := range us {
		args = append(args, u.SandboxID, ms(u.TS), u.CPUUS, u.MemPeakKB, u.RxBytes, u.TxBytes,
			boolInt(u.Running), u.ExternalUserID, u.ProjectID, u.OrgID, u.IntervalS)
		// Of two samples with one key the database keeps the first.
		k := sampleKey{u.SandboxID, ms(u.TS)}
		if _, dup := byKey[k]; !dup {
			byKey[k] = u
		}
	}
	rows, err := s.query(ctx, `INSERT INTO usage_samples
(sandbox_id, ts, cpu_us, mem_peak_kb, rx_bytes, tx_bytes, running, external_user_id, project_id, org_id, interval_s) VALUES `+
		strings.TrimSuffix(strings.Repeat(row+",", len(us)), ",")+
		` ON CONFLICT (sandbox_id, ts) DO NOTHING RETURNING sandbox_id, ts`, args...)
	return collect(rows, err, func(r rowScanner) (UsageSample, error) {
		var k sampleKey
		err := r.Scan(&k.sandbox, &k.ts)
		return byKey[k], err
	})
}

// attributeSamples bounds each sample and fills in the interval default and any missing org, project
// or end user. The sampler's own lookup can fail while the store is busy, and a
// sample stored without a project is usage nobody is billed for.
func (s *sqlStore) attributeSamples(ctx context.Context, in []UsageSample) ([]UsageSample, error) {
	us := append([]UsageSample(nil), in...)
	sandboxes, projects := map[string]bool{}, map[string]bool{}
	for i := range us {
		if us[i].IntervalS <= 0 {
			us[i].IntervalS = DefaultSampleIntervalS
		}
		us[i] = bounded(us[i])
		switch {
		case us[i].ProjectID == "":
			sandboxes[us[i].SandboxID] = true
		case us[i].OrgID == "":
			projects[us[i].ProjectID] = true
		}
	}

	type owner struct{ org, project, user string }
	bySandbox := map[string]owner{}
	err := s.lookupIn(ctx, `SELECT id, org_id, project_id, external_user_id FROM sandboxes WHERE id IN `, sandboxes,
		func(r rowScanner) error {
			var id string
			var o owner
			err := r.Scan(&id, &o.org, &o.project, &o.user)
			bySandbox[id] = o
			return err
		})
	if err != nil {
		return nil, err
	}
	orgByProject := map[string]string{}
	err = s.lookupIn(ctx, `SELECT id, org_id FROM projects WHERE id IN `, projects,
		func(r rowScanner) error {
			var id, org string
			err := r.Scan(&id, &org)
			orgByProject[id] = org
			return err
		})
	if err != nil {
		return nil, err
	}

	for i := range us {
		if us[i].ProjectID == "" {
			o := bySandbox[us[i].SandboxID]
			us[i].OrgID, us[i].ProjectID, us[i].ExternalUserID = o.org, o.project, o.user
		} else if us[i].OrgID == "" {
			us[i].OrgID = orgByProject[us[i].ProjectID]
		}
	}
	return us, nil
}

// lookupIn runs "<q> (?,?,...)" over keys in chunks.
func (s *sqlStore) lookupIn(ctx context.Context, q string, keys map[string]bool, scan func(rowScanner) error) error {
	args := make([]any, 0, len(keys))
	for k := range keys {
		args = append(args, k)
	}
	for start := 0; start < len(args); start += sqlChunk {
		batch := args[start:min(start+sqlChunk, len(args))]
		rows, err := s.query(ctx, q+`(`+placeholders(len(batch))+`)`, batch...)
		if _, err := collect(rows, err, func(r rowScanner) (struct{}, error) {
			return struct{}{}, scan(r)
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqlStore) addToHourly(ctx context.Context, us []UsageSample) error {
	type total struct {
		attr                                UsageSample
		cpu, memKBs, peak, rx, tx, runningS int64
	}
	totals := map[sampleKey]*total{}
	for _, u := range us {
		k := sampleKey{u.SandboxID, floorHour(ms(u.TS))}
		t := totals[k]
		if t == nil {
			t = &total{attr: u}
			totals[k] = t
		}
		t.cpu = min(t.cpu+u.CPUUS, maxHourlyTotal)
		t.rx = min(t.rx+u.RxBytes, maxHourlyTotal)
		t.tx = min(t.tx+u.TxBytes, maxHourlyTotal)
		t.peak = max(t.peak, u.MemPeakKB)
		if u.Running {
			t.memKBs = min(t.memKBs+u.MemPeakKB*u.IntervalS, maxHourlyTotal)
			t.runningS = min(t.runningS+u.IntervalS, maxHourlyTotal)
		}
	}
	keys := make([]sampleKey, 0, len(totals))
	for k := range totals {
		keys = append(keys, k)
	}
	// Fixed order, so concurrent writers cannot deadlock on Postgres row locks.
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].sandbox != keys[j].sandbox {
			return keys[i].sandbox < keys[j].sandbox
		}
		return keys[i].ts < keys[j].ts
	})
	for start := 0; start < len(keys); start += sqlChunk {
		batch := keys[start:min(start+sqlChunk, len(keys))]
		args := make([]any, 0, len(batch)*11)
		for _, k := range batch {
			t := totals[k]
			args = append(args, k.sandbox, k.ts, t.attr.OrgID, t.attr.ProjectID, t.attr.ExternalUserID,
				t.cpu, t.memKBs, t.peak, t.rx, t.tx, t.runningS)
		}
		if _, err := s.exec(ctx, `INSERT INTO usage_hourly
(sandbox_id, hour, org_id, project_id, external_user_id, cpu_us, mem_kb_seconds, mem_peak_kb, rx_bytes, tx_bytes, running_s) VALUES `+
			strings.TrimSuffix(strings.Repeat(`(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?),`, len(batch)), ",")+`
ON CONFLICT (sandbox_id, hour) DO UPDATE SET
  org_id = CASE WHEN usage_hourly.org_id = '' THEN excluded.org_id ELSE usage_hourly.org_id END,
  project_id = CASE WHEN usage_hourly.project_id = '' THEN excluded.project_id ELSE usage_hourly.project_id END,
  external_user_id = CASE WHEN usage_hourly.external_user_id = '' THEN excluded.external_user_id ELSE usage_hourly.external_user_id END,
  `+addUpTo("usage_hourly", "cpu_us", maxHourlyTotal)+`,
  `+addUpTo("usage_hourly", "mem_kb_seconds", maxHourlyTotal)+`,
  mem_peak_kb = CASE WHEN excluded.mem_peak_kb > usage_hourly.mem_peak_kb THEN excluded.mem_peak_kb ELSE usage_hourly.mem_peak_kb END,
  `+addUpTo("usage_hourly", "rx_bytes", maxHourlyTotal)+`,
  `+addUpTo("usage_hourly", "tx_bytes", maxHourlyTotal)+`,
  `+addUpTo("usage_hourly", "running_s", maxHourlyTotal), args...); err != nil {
			return err
		}
	}
	return nil
}

func (s *sqlStore) UsageRollup(ctx context.Context, f UsageFilter) ([]UsageRow, error) {
	col := map[string]string{
		"external_user_id": "external_user_id",
		"sandbox_id":       "sandbox_id",
		"project_id":       "project_id",
	}[f.GroupBy]
	if col == "" {
		col = "external_user_id"
	}
	var from int64
	if !f.From.IsZero() {
		from = max(0, ms(f.From))
	}
	to := floorHour(math.MaxInt64 / 2)
	if !f.To.IsZero() {
		to = ms(f.To)
	}

	var scope string
	var scopeArgs []any
	if f.ProjectID != "" {
		scope += ` AND project_id = ?`
		scopeArgs = append(scopeArgs, f.ProjectID)
	}
	if f.OrgID != "" {
		// Org scoping is mandatory, not a hosted-mode nicety: without this
		// clause an org key grouping by external_user_id or sandbox_id
		// receives EVERY org's rows. The org is on the row itself, so deleting a
		// project does not take its usage off the bill.
		scope += ` AND org_id = ?`
		scopeArgs = append(scopeArgs, f.OrgID)
	}
	if f.After != "" {
		// Keyset pagination on the group column: cheaper than OFFSET, which
		// re-scans every skipped group.
		scope += ` AND ` + col + ` > ?`
		scopeArgs = append(scopeArgs, f.After)
	}

	var out []UsageRow
	err := s.readTx(ctx, func(t *sqlStore) error {
		rawFloor, err := t.metaInt(ctx, metaRawUsageFloor)
		if err != nil {
			return err
		}
		hourly, raw := splitUsageWindow(from, to, rawFloor)
		var parts []string
		var args []any
		if hourly.from < hourly.to {
			parts = append(parts, `SELECT `+col+` AS grp, cpu_us, mem_peak_kb, mem_kb_seconds AS mem, rx_bytes, tx_bytes, running_s
FROM usage_hourly WHERE hour >= ? AND hour < ?`+scope)
			args = append(append(args, hourly.from, hourly.to), scopeArgs...)
		}
		for _, w := range raw {
			parts = append(parts, `SELECT `+col+` AS grp, cpu_us, mem_peak_kb,
CASE WHEN running = 1 THEN mem_peak_kb * interval_s ELSE 0 END AS mem, rx_bytes, tx_bytes,
CASE WHEN running = 1 THEN interval_s ELSE 0 END AS running_s
FROM usage_samples WHERE ts >= ? AND ts < ?`+scope)
			args = append(append(args, w.from, w.to), scopeArgs...)
		}
		if len(parts) == 0 {
			return nil
		}
		// SUM(BIGINT) is NUMERIC on Postgres, hence the casts.
		q := `SELECT grp, CAST(SUM(cpu_us) AS BIGINT), MAX(mem_peak_kb), CAST(SUM(mem) AS BIGINT),
CAST(SUM(rx_bytes) AS BIGINT), CAST(SUM(tx_bytes) AS BIGINT), CAST(SUM(running_s) AS BIGINT)
FROM (` + strings.Join(parts, ` UNION ALL `) + `) u GROUP BY grp ORDER BY grp`
		if f.Limit > 0 {
			q += ` LIMIT ?`
			args = append(args, f.Limit)
		}
		rows, err := t.query(ctx, q, args...)
		out, err = collect(rows, err, func(r rowScanner) (UsageRow, error) {
			var u UsageRow
			var cpuUS, runningS int64
			err := r.Scan(&u.Group, &cpuUS, &u.MemPeakKB, &u.MemKBSeconds, &u.RxBytes, &u.TxBytes, &runningS)
			u.CPUSeconds = float64(cpuUS) / 1e6
			u.RunningSeconds = float64(runningS)
			return u, err
		})
		return err
	})
	return out, err
}

type msWindow struct{ from, to int64 }

// splitUsageWindow divides [from, to) into the whole hours read from the ledger
// and the partial hours at its ends, read from raw samples.
//
// Raw samples before rawFloor are gone. A partial hour there cannot be split,
// so the whole hour goes to the period that contains its start. Adjacent
// periods still add up exactly: no hour is billed twice or dropped.
func splitUsageWindow(from, to, rawFloor int64) (hourly msWindow, raw []msWindow) {
	if from >= to {
		return msWindow{}, nil
	}
	first, last := floorHour(from), floorHour(to) // the hours the bounds fall in
	hourly = msWindow{ceilHour(from), last}

	if from > first && first >= rawFloor {
		raw = append(raw, msWindow{from, min(hourly.from, to)})
	}
	sameHour := from > first && first == last // already covered by the head above
	if to > last && !sameHour {
		if last >= rawFloor {
			raw = append(raw, msWindow{last, to})
		} else {
			hourly.to = last + hourMS
		}
	}
	return hourly, raw
}

// ---- retention floors ----

const (
	metaRawUsageFloor = "raw_usage_floor_ms"
	metaUsageFloor    = "usage_floor_ms"
)

// metaInt reads an integer from meta; an absent key is 0.
func (s *sqlStore) metaInt(ctx context.Context, key string) (int64, error) {
	var v string
	err := mapErr(s.queryRow(ctx, `SELECT v FROM meta WHERE k = ?`, key).Scan(&v))
	if err == ErrNotFound {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(v, 10, 64)
}

// raiseMetaInt stores v unless a higher value is already there: a retention
// floor must not move back, because the rows below it no longer exist.
func (s *sqlStore) raiseMetaInt(ctx context.Context, key string, v int64) error {
	return s.inTx(ctx, func(t *sqlStore) error {
		cur, err := t.metaInt(ctx, key)
		if err != nil || cur >= v {
			return err
		}
		_, err = t.exec(ctx, `INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v = excluded.v`,
			key, strconv.FormatInt(v, 10))
		return err
	})
}

func (s *sqlStore) UsageRetainedSince(ctx context.Context) (time.Time, error) {
	floor, err := s.metaInt(ctx, metaUsageFloor)
	return fromMS(floor), err
}
