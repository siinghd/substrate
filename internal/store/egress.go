package store

import (
	"context"
	"fmt"
	"sort"
	"time"
)

// UnlimitedEgress as a quota means "no limit".
const UnlimitedEgress int64 = -1

type EgressLevel string

const (
	EgressWarning  EgressLevel = "warning"
	EgressExceeded EgressLevel = "exceeded"
)

// EgressState is an org's outbound traffic in one calendar month (UTC).
type EgressState struct {
	OrgID   string `json:"org_id"`
	Period  string `json:"period"` // YYYY-MM
	TxBytes int64  `json:"tx_bytes"`
	// QuotaBytes is the effective quota: the org's override if set, otherwise
	// its current plan's, otherwise UnlimitedEgress.
	QuotaBytes int64 `json:"quota_bytes"`
}

// Exceeded reports whether the org has used up its quota.
func (e *EgressState) Exceeded() bool { return e.QuotaBytes >= 0 && e.TxBytes >= e.QuotaBytes }

// Warning reports whether the org has used at least 80% of its quota.
func (e *EgressState) Warning() bool {
	return e.QuotaBytes >= 0 && float64(e.TxBytes) >= 0.8*float64(e.QuotaBytes)
}

func egressPeriod(t time.Time) string { return t.UTC().Format("2006-01") }

func (s *sqlStore) addToEgress(ctx context.Context, us []UsageSample) error {
	type key struct{ org, period string }
	totals := map[key]int64{}
	for _, u := range us {
		if u.OrgID != "" && u.TxBytes > 0 {
			k := key{u.OrgID, egressPeriod(u.TS)}
			totals[k] = min(totals[k]+u.TxBytes, maxEgressTotal)
		}
	}
	keys := make([]key, 0, len(totals))
	for k := range totals {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].org != keys[j].org {
			return keys[i].org < keys[j].org
		}
		return keys[i].period < keys[j].period
	})
	for _, k := range keys {
		if _, err := s.exec(ctx, `INSERT INTO egress_usage (org_id, period, tx_bytes) VALUES (?, ?, ?)
ON CONFLICT (org_id, period) DO UPDATE SET `+addUpTo("egress_usage", "tx_bytes", maxEgressTotal),
			k.org, k.period, totals[k]); err != nil {
			return err
		}
	}
	return nil
}

// SetOrgEgressQuota sets an org's override: 0 returns to the plan's quota,
// UnlimitedEgress removes the limit. The thresholds are measured against a new
// number from here on, so this month's notifications are re-armed.
func (s *sqlStore) SetOrgEgressQuota(ctx context.Context, orgID string, bytes int64) error {
	if bytes < UnlimitedEgress {
		return fmt.Errorf("invalid egress quota %d", bytes)
	}
	return s.inTx(ctx, func(t *sqlStore) error {
		n, err := t.execAffected(ctx, `UPDATE orgs SET egress_quota_bytes = ? WHERE id = ?`, bytes, orgID)
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		_, err = t.exec(ctx, `UPDATE egress_usage SET warned_at = 0, exceeded_at = 0 WHERE org_id = ? AND period = ?`,
			orgID, egressPeriod(time.Now()))
		return err
	})
}

// egressSelect resolves the quota in SQL so that one query covers every org.
// Its arguments are the period and the instant the plan must be in force.
// A plan quota of 0 means the plan sets none.
const egressSelect = `SELECT o.id, COALESCE(e.tx_bytes, 0),
  CASE WHEN o.egress_quota_bytes <> 0 THEN o.egress_quota_bytes ELSE COALESCE(
    (SELECT CASE WHEN p.egress_quota_bytes = 0 THEN -1 ELSE p.egress_quota_bytes END
       FROM org_plans op JOIN plans p ON p.id = op.plan_id AND p.version = op.plan_version
      WHERE op.org_id = o.id AND op.effective_from <= ?
      ORDER BY op.effective_from DESC LIMIT 1), -1) END
FROM orgs o LEFT JOIN egress_usage e ON e.org_id = o.id AND e.period = ? `

func scanEgress(period string) func(rowScanner) (EgressState, error) {
	return func(row rowScanner) (EgressState, error) {
		e := EgressState{Period: period}
		err := mapErr(row.Scan(&e.OrgID, &e.TxBytes, &e.QuotaBytes))
		return e, err
	}
}

func (s *sqlStore) EgressStates(ctx context.Context, at time.Time) ([]EgressState, error) {
	period := egressPeriod(at)
	rows, err := s.query(ctx, egressSelect+`WHERE e.tx_bytes > 0 ORDER BY o.id`, ms(at), period)
	return collect(rows, err, scanEgress(period))
}

func (s *sqlStore) OrgEgressState(ctx context.Context, orgID string, at time.Time) (*EgressState, error) {
	period := egressPeriod(at)
	e, err := scanEgress(period)(s.queryRow(ctx, egressSelect+`WHERE o.id = ?`, ms(at), period, orgID))
	if err != nil {
		return nil, err
	}
	return &e, nil
}

func (s *sqlStore) MarkEgressNotified(ctx context.Context, orgID string, at time.Time, level EgressLevel) (bool, error) {
	var col string
	switch level {
	case EgressWarning:
		col = `warned_at`
	case EgressExceeded:
		col = `exceeded_at`
	default:
		return false, fmt.Errorf("unknown egress level %q", level)
	}
	n, err := s.execAffected(ctx, `UPDATE egress_usage SET `+col+` = ? WHERE org_id = ? AND period = ? AND `+col+` = 0`,
		ms(time.Now()), orgID, egressPeriod(at))
	return n == 1, err
}
