package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Plan is one immutable version of a price list. Prices is the JSON array that
// the billing package defines.
type Plan struct {
	ID               string          `json:"id"`
	Version          int             `json:"version"`
	Name             string          `json:"name"`
	Currency         string          `json:"currency"`
	Prices           json.RawMessage `json:"prices"`
	IncludedCents    int64           `json:"included_cents"`
	MinimumCents     int64           `json:"minimum_cents"`
	EgressQuotaBytes int64           `json:"egress_quota_bytes"` // per month; 0 = none
	CreatedAt        time.Time       `json:"created_at"`
}

// PlanAssignment puts an org on a plan version from an instant onwards.
type PlanAssignment struct {
	OrgID         string    `json:"org_id"`
	PlanID        string    `json:"plan_id"`
	PlanVersion   int       `json:"plan_version"`
	EffectiveFrom time.Time `json:"effective_from"`
	// Plan is filled in by PlansForPeriod.
	Plan *Plan `json:"plan,omitempty"`
}

const (
	InvoiceFinalized = "finalized"
	InvoiceCharged   = "charged"
	InvoiceFailed    = "failed"
)

// Invoice is a finalised bill. Body is the rendered invoice and never changes.
type Invoice struct {
	ID          string          `json:"id"`
	OrgID       string          `json:"org_id"`
	PeriodStart time.Time       `json:"period_start"`
	PeriodEnd   time.Time       `json:"period_end"`
	Status      string          `json:"status"`
	Body        json.RawMessage `json:"body"`
	ProviderRef string          `json:"provider_ref,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
}

var (
	// ErrPeriodInvoiced refuses a plan change that would contradict an invoice
	// already finalised.
	ErrPeriodInvoiced = errors.New("period is already invoiced")
	// ErrCurrencyChange refuses a currency change inside a billing month.
	ErrCurrencyChange = errors.New("currency can only change at the start of a month (UTC)")
)

const planCols = `p.id, p.version, p.name, p.currency, p.prices, p.included_cents, p.minimum_cents, p.egress_quota_bytes, p.created_at`

func planDest(p *Plan, prices *string, created *int64) []any {
	return []any{&p.ID, &p.Version, &p.Name, &p.Currency, prices, &p.IncludedCents, &p.MinimumCents, &p.EgressQuotaBytes, created}
}

func scanPlan(row rowScanner) (*Plan, error) {
	var p Plan
	var prices string
	var created int64
	if err := row.Scan(planDest(&p, &prices, &created)...); err != nil {
		return nil, mapErr(err)
	}
	p.Prices, p.CreatedAt = json.RawMessage(prices), fromMS(created)
	return &p, nil
}

// PutPlanVersion stores p as the next version of its plan and sets p.Version.
// Existing versions are never modified.
func (s *sqlStore) PutPlanVersion(ctx context.Context, p *Plan) error {
	if p.ID == "" || p.Currency == "" || !json.Valid(p.Prices) {
		return fmt.Errorf("plan needs an id, a currency and valid prices")
	}
	if p.IncludedCents < 0 || p.MinimumCents < 0 || p.EgressQuotaBytes < UnlimitedEgress {
		return fmt.Errorf("plan %s has a negative amount", p.ID)
	}
	return s.inTx(ctx, func(t *sqlStore) error {
		var last int
		if err := t.queryRow(ctx, `SELECT COALESCE(MAX(version), 0) FROM plans WHERE id = ?`, p.ID).Scan(&last); err != nil {
			return err
		}
		// Two writers racing for the same number: the primary key refuses one of
		// them with ErrConflict.
		if _, err := t.exec(ctx, `INSERT INTO plans (id, version, name, currency, prices, included_cents, minimum_cents, egress_quota_bytes, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, p.ID, last+1, p.Name, strings.ToUpper(p.Currency), string(p.Prices),
			p.IncludedCents, p.MinimumCents, p.EgressQuotaBytes, ms(p.CreatedAt)); err != nil {
			return mapErr(err)
		}
		p.Version = last + 1
		p.Currency = strings.ToUpper(p.Currency)
		return nil
	})
}

// GetPlan returns one version of a plan; version 0 means the latest.
func (s *sqlStore) GetPlan(ctx context.Context, id string, version int) (*Plan, error) {
	if version == 0 {
		return scanPlan(s.queryRow(ctx, `SELECT `+planCols+` FROM plans p WHERE p.id = ? ORDER BY p.version DESC LIMIT 1`, id))
	}
	return scanPlan(s.queryRow(ctx, `SELECT `+planCols+` FROM plans p WHERE p.id = ? AND p.version = ?`, id, version))
}

// ListPlans returns every version of every plan.
func (s *sqlStore) ListPlans(ctx context.Context) ([]*Plan, error) {
	rows, err := s.query(ctx, `SELECT `+planCols+` FROM plans p ORDER BY p.id, p.version`)
	return collect(rows, err, scanPlan)
}

// AssignPlan puts an org on a plan version (0 = latest) from a.EffectiveFrom.
// Assigning the same instant again replaces that assignment.
func (s *sqlStore) AssignPlan(ctx context.Context, a PlanAssignment) error {
	at := a.EffectiveFrom.UTC()
	return s.inTx(ctx, func(t *sqlStore) error {
		if _, err := t.GetOrg(ctx, a.OrgID); err != nil {
			return fmt.Errorf("org %s: %w", a.OrgID, err)
		}
		plan, err := t.GetPlan(ctx, a.PlanID, a.PlanVersion)
		if err != nil {
			return fmt.Errorf("plan %s: %w", a.PlanID, err)
		}
		var invoiced int
		if err := t.queryRow(ctx, `SELECT COUNT(*) FROM invoices WHERE org_id = ? AND period_end > ?`,
			a.OrgID, ms(at)).Scan(&invoiced); err != nil {
			return err
		}
		if invoiced > 0 {
			return ErrPeriodInvoiced
		}
		all, err := t.PlansForPeriod(ctx, a.OrgID, time.Time{}, at.AddDate(100, 0, 0))
		if err != nil {
			return err
		}
		if err := checkCurrencyChange(all, at, plan.Currency); err != nil {
			return err
		}
		// Before its first assignment an org is on the default plan. An assignment
		// at this very instant is being replaced and says nothing about the time
		// before it.
		if first := len(all) == 0 || !all[0].EffectiveFrom.Before(at); first && !isMonthStart(at) {
			defaults, err := t.DefaultPlans(ctx)
			if err != nil {
				return err
			}
			for _, d := range slices.Backward(defaults) {
				if d.EffectiveFrom.Before(at) {
					if d.Plan.Currency != plan.Currency {
						return ErrCurrencyChange
					}
					break
				}
			}
		}
		_, err = t.exec(ctx, `INSERT INTO org_plans (org_id, plan_id, plan_version, effective_from) VALUES (?, ?, ?, ?)
ON CONFLICT (org_id, effective_from) DO UPDATE SET plan_id = excluded.plan_id, plan_version = excluded.plan_version`,
			a.OrgID, plan.ID, plan.Version, ms(at))
		return err
	})
}

// checkCurrencyChange decides whether currency may take effect at an instant,
// given an org's other assignments in time order. Amounts in two currencies
// cannot be summed, so a change of currency has to fall on a month boundary.
func checkCurrencyChange(others []PlanAssignment, at time.Time, currency string) error {
	for i, o := range others {
		changesAt := at // o is before the new assignment
		if o.EffectiveFrom.After(at) {
			changesAt = o.EffectiveFrom
		}
		// Only the neighbours matter: the last one before at and the first after.
		neighbour := o.EffectiveFrom.After(at) ||
			(o.EffectiveFrom.Before(at) && (i+1 == len(others) || !others[i+1].EffectiveFrom.Before(at)))
		if neighbour && o.Plan.Currency != currency && !isMonthStart(changesAt) {
			return ErrCurrencyChange
		}
		if o.EffectiveFrom.After(at) {
			break
		}
	}
	return nil
}

func isMonthStart(t time.Time) bool {
	t = t.UTC()
	return t.Equal(time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC))
}

// PlansForPeriod returns the assignments that apply in [from, to), oldest
// first: the one already in force at from, if any, and each later change.
func (s *sqlStore) PlansForPeriod(ctx context.Context, orgID string, from, to time.Time) ([]PlanAssignment, error) {
	rows, err := s.query(ctx, `SELECT op.org_id, op.plan_id, op.plan_version, op.effective_from, `+planCols+`
FROM org_plans op JOIN plans p ON p.id = op.plan_id AND p.version = op.plan_version
WHERE op.org_id = ? AND op.effective_from < ? AND op.effective_from >= COALESCE(
  (SELECT MAX(effective_from) FROM org_plans WHERE org_id = ? AND effective_from <= ?), ?)
ORDER BY op.effective_from`, orgID, ms(to), orgID, ms(from), ms(from))
	return collect(rows, err, func(row rowScanner) (PlanAssignment, error) {
		var a PlanAssignment
		var p Plan
		var prices string
		var effective, created int64
		dest := append([]any{&a.OrgID, &a.PlanID, &a.PlanVersion, &effective}, planDest(&p, &prices, &created)...)
		if err := row.Scan(dest...); err != nil {
			return a, err
		}
		p.Prices, p.CreatedAt = json.RawMessage(prices), fromMS(created)
		a.EffectiveFrom, a.Plan = fromMS(effective), &p
		return a, nil
	})
}

func (s *sqlStore) RecordDefaultPlan(ctx context.Context, p *Plan, now time.Time) (*PlanAssignment, error) {
	if p.ID == "" || p.Currency == "" || !json.Valid(p.Prices) {
		return nil, fmt.Errorf("default plan needs an id, a currency and valid prices")
	}
	var out *PlanAssignment
	record := func(t *sqlStore) error {
		next := *p
		next.Currency, next.Version, next.EgressQuotaBytes = strings.ToUpper(p.Currency), 0, 0
		all, err := t.DefaultPlans(ctx)
		if err != nil {
			return err
		}
		if len(all) > 0 {
			last := all[len(all)-1]
			// Either now or then the clock was wrong. Usage from after now tells that
			// it is now, and that later prices are in force already.
			if ahead := last.Plan.CreatedAt; ms(ahead) > ms(now) {
				var used int
				if err := t.queryRow(ctx, `SELECT COUNT(*) FROM usage_hourly WHERE hour > ?`, ms(now)).Scan(&used); err != nil {
					return err
				}
				if used > 0 && samePrices(last.Plan, &next) {
					out = &last
					return nil
				}
				if used > 0 {
					return fmt.Errorf("the clock says %s, but prices were recorded at %s and there is usage from after now: "+
						"set the clock and start again; if it is right, see 'Prices recorded with a wrong clock' in docs/OPERATING.md",
						now.UTC().Format(time.RFC3339), ahead.UTC().Format(time.RFC3339))
				}
				if _, err := t.exec(ctx, `UPDATE default_plans SET created_at = ? WHERE created_at > ?`, ms(now), ms(now)); err != nil {
					return err
				}
			} else if samePrices(last.Plan, &next) {
				out = &last
				return nil
			}
		}
		// A price list that has not taken effect yet has priced nothing, so the
		// operator may still take it back.
		if _, err := t.exec(ctx, `DELETE FROM default_plans WHERE effective_from >= ?`, ms(now)); err != nil {
			return err
		}
		if all, err = t.DefaultPlans(ctx); err != nil {
			return err
		}
		out = &PlanAssignment{PlanID: next.ID, PlanVersion: 1, Plan: &next} // from the beginning of time
		if len(all) > 0 {
			last := all[len(all)-1]
			if samePrices(last.Plan, &next) {
				out = &last
				// Plans may have been assigned to fit the change that is taken back.
				return t.checkLeavingDefaultLater(ctx, now, next.Currency)
			}
			out.PlanVersion, out.EffectiveFrom = last.PlanVersion+1, fromMS(ms(now))
			if last.Plan.Currency != next.Currency && !isMonthStart(now) {
				u := now.UTC()
				out.EffectiveFrom = time.Date(u.Year(), u.Month()+1, 1, 0, 0, 0, 0, time.UTC)
			}
			if err := t.checkLeavingDefaultLater(ctx, out.EffectiveFrom, next.Currency); err != nil {
				return err
			}
		}
		_, err = t.exec(ctx, `INSERT INTO default_plans (version, effective_from, id, name, currency, prices, included_cents, minimum_cents, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, out.PlanVersion, ms(out.EffectiveFrom), next.ID, next.Name, next.Currency, string(next.Prices),
			next.IncludedCents, next.MinimumCents, ms(now))
		return mapErr(err)
	}
	err := s.inTx(ctx, record)
	if errors.Is(err, ErrConflict) && s.tx == nil {
		// Another replica recorded a version at the same moment; compare with that.
		err = s.inTx(ctx, record)
	}
	if err != nil {
		return nil, fmt.Errorf("record default plan: %w", err)
	}
	return out, nil
}

// checkLeavingDefaultLater refuses a currency for the default plan from an
// instant on, if an org is due to leave that plan later, in the middle of a month
// and for another currency. AssignPlan accepted that while the currencies matched;
// afterwards that month could never be invoiced.
func (s *sqlStore) checkLeavingDefaultLater(ctx context.Context, from time.Time, currency string) error {
	rows, err := s.query(ctx, `SELECT op.org_id, op.effective_from FROM org_plans op
JOIN plans p ON p.id = op.plan_id AND p.version = op.plan_version
WHERE op.effective_from > ? AND p.currency <> ? AND NOT EXISTS
  (SELECT 1 FROM org_plans o WHERE o.org_id = op.org_id AND o.effective_from < op.effective_from)
ORDER BY op.org_id`, ms(from), currency)
	split, err := collect(rows, err, func(row rowScanner) (string, error) {
		var org string
		var at int64
		if err := row.Scan(&org, &at); err != nil || isMonthStart(fromMS(at)) {
			return "", err
		}
		return fmt.Sprintf("%s (%s)", org, fromMS(at).UTC().Format(time.RFC3339)), nil
	})
	split = slices.DeleteFunc(split, func(s string) bool { return s == "" })
	if err != nil || len(split) == 0 {
		return err
	}
	return fmt.Errorf("%w: with %s as the default, these organisations would change currency within a month; "+
		"assign their first plan from the first of a month instead, or keep the currency as it was: %s",
		ErrCurrencyChange, currency, strings.Join(split, ", "))
}

func samePrices(a, b *Plan) bool {
	return a.ID == b.ID && a.Name == b.Name && a.Currency == b.Currency && string(a.Prices) == string(b.Prices) &&
		a.IncludedCents == b.IncludedCents && a.MinimumCents == b.MinimumCents
}

func (s *sqlStore) DefaultPlans(ctx context.Context) ([]PlanAssignment, error) {
	rows, err := s.query(ctx, `SELECT version, effective_from, id, name, currency, prices, included_cents, minimum_cents, created_at
FROM default_plans ORDER BY effective_from`)
	return collect(rows, err, func(row rowScanner) (PlanAssignment, error) {
		var a PlanAssignment
		var p Plan
		var prices string
		var effective, created int64
		err := row.Scan(&a.PlanVersion, &effective, &p.ID, &p.Name, &p.Currency, &prices, &p.IncludedCents, &p.MinimumCents, &created)
		p.Prices, p.CreatedAt = json.RawMessage(prices), fromMS(created)
		a.PlanID, a.EffectiveFrom, a.Plan = p.ID, fromMS(effective), &p
		return a, err
	})
}

const invoiceCols = `id, org_id, period_start, period_end, status, body, provider_ref, created_at`

func scanInvoice(row rowScanner) (*Invoice, error) {
	var inv Invoice
	var start, end, created int64
	var body string
	if err := row.Scan(&inv.ID, &inv.OrgID, &start, &end, &inv.Status, &body, &inv.ProviderRef, &created); err != nil {
		return nil, mapErr(err)
	}
	inv.PeriodStart, inv.PeriodEnd, inv.CreatedAt = fromMS(start), fromMS(end), fromMS(created)
	inv.Body = json.RawMessage(body)
	return &inv, nil
}

func (s *sqlStore) PutInvoice(ctx context.Context, inv *Invoice) (*Invoice, error) {
	if _, err := s.exec(ctx, `INSERT INTO invoices (`+invoiceCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT DO NOTHING`, inv.ID, inv.OrgID, ms(inv.PeriodStart), ms(inv.PeriodEnd), inv.Status, string(inv.Body), inv.ProviderRef, ms(inv.CreatedAt)); err != nil {
		return nil, err
	}
	return s.GetInvoice(ctx, inv.OrgID, inv.PeriodStart)
}

func (s *sqlStore) GetInvoice(ctx context.Context, orgID string, periodStart time.Time) (*Invoice, error) {
	return scanInvoice(s.queryRow(ctx, `SELECT `+invoiceCols+` FROM invoices WHERE org_id = ? AND period_start = ?`, orgID, ms(periodStart)))
}

func (s *sqlStore) ListInvoices(ctx context.Context, orgID string, limit int) ([]*Invoice, error) {
	if limit <= 0 || limit > maxPageLimit {
		limit = defaultPageLimit
	}
	rows, err := s.query(ctx, `SELECT `+invoiceCols+` FROM invoices WHERE org_id = ? ORDER BY period_start DESC LIMIT ?`, orgID, limit)
	return collect(rows, err, scanInvoice)
}

// SetInvoiceStatus moves an invoice from one status to another. ErrConflict
// means someone else moved it first, which is what stops two billing jobs from
// both charging it.
func (s *sqlStore) SetInvoiceStatus(ctx context.Context, id, from, to, providerRef string) error {
	n, err := s.execAffected(ctx, `UPDATE invoices SET status = ?, provider_ref = ? WHERE id = ? AND status = ?`, to, providerRef, id, from)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrConflict
	}
	return nil
}
