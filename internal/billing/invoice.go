package billing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

var (
	// ErrMixedCurrencies: amounts in two currencies cannot be added up.
	ErrMixedCurrencies = errors.New("plans in this period use different currencies")
	// ErrPeriodNotRetained: part of the usage has been deleted, so any total
	// would be too low without saying so.
	ErrPeriodNotRetained = errors.New("usage for this period is no longer retained")
	// ErrMonthNotOver refuses to finalise an invoice whose usage can still grow.
	ErrMonthNotOver = errors.New("month is not over yet")
)

// FinalizeDelay is how long after the end of a month its invoice is written.
// Nodes buffer samples through a store outage, so the last ones arrive late.
const FinalizeDelay = 24 * time.Hour

// Source is the part of store.Store that invoicing reads.
type Source interface {
	UsageRollup(ctx context.Context, f store.UsageFilter) ([]store.UsageRow, error)
	UsageRetainedSince(ctx context.Context) (time.Time, error)
	PlansForPeriod(ctx context.Context, orgID string, from, to time.Time) ([]store.PlanAssignment, error)
	DefaultPlans(ctx context.Context) ([]store.PlanAssignment, error)
}

// ToStore validates a plan and converts it for storage.
func (p Plan) ToStore() (*store.Plan, error) {
	if p.ID == "" || p.Currency == "" {
		return nil, fmt.Errorf("plan needs an id and a currency")
	}
	seen := map[Unit]bool{}
	for _, pr := range p.Prices {
		switch pr.Unit {
		case UnitSandboxSecond, UnitCPUSecond, UnitGiBHour, UnitEgressGB:
		default:
			// It would price at zero for ever, and nobody would notice.
			return nil, fmt.Errorf("plan %s: unknown unit %q", p.ID, pr.Unit)
		}
		if seen[pr.Unit] {
			return nil, fmt.Errorf("plan %s: unit %q is priced twice", p.ID, pr.Unit)
		}
		if pr.NanoCents < 0 {
			return nil, fmt.Errorf("plan %s: negative price for %q", p.ID, pr.Unit)
		}
		seen[pr.Unit] = true
	}
	prices := p.Prices
	if prices == nil {
		prices = []Price{}
	}
	b, err := json.Marshal(prices)
	if err != nil {
		return nil, err
	}
	return &store.Plan{ID: p.ID, Version: p.Version, Name: p.Name, Currency: p.Currency, Prices: b,
		IncludedCents: p.IncludedCents, MinimumCents: p.MinimumCents}, nil
}

// PlanFromStore converts a stored plan version.
func PlanFromStore(p *store.Plan) (Plan, error) {
	out := Plan{ID: p.ID, Version: p.Version, Name: p.Name, Currency: p.Currency,
		IncludedCents: p.IncludedCents, MinimumCents: p.MinimumCents}
	if err := json.Unmarshal(p.Prices, &out.Prices); err != nil {
		return Plan{}, fmt.Errorf("plan %s v%d: prices: %w", p.ID, p.Version, err)
	}
	return out, nil
}

// InvoiceRequest selects what to invoice.
type InvoiceRequest struct {
	OrgID string
	// ProjectID limits the invoice to one project. Credit and minimum belong to
	// the org, so a project's invoice shows neither.
	ProjectID string
	// Fallback applies while the org has no plan assigned, if no default plan has
	// been recorded; see RecordDefaultPlan.
	Fallback Plan
	From, To time.Time // [From, To)
}

// BuildInvoice prices an org's usage. The period is split wherever the org's
// plan changed.
func BuildInvoice(ctx context.Context, src Source, req InvoiceRequest) (Invoice, error) {
	since, err := src.UsageRetainedSince(ctx)
	if err != nil {
		return Invoice{}, err
	}
	if req.From.Before(since) {
		return Invoice{}, fmt.Errorf("%w: complete from %s", ErrPeriodNotRetained, since.Format(time.RFC3339))
	}
	spans, err := planSpans(ctx, src, req)
	if err != nil {
		return Invoice{}, err
	}
	var segs []Segment
	for _, sp := range spans {
		u, err := CollectUsage(ctx, src, store.UsageFilter{OrgID: req.OrgID, ProjectID: req.ProjectID,
			GroupBy: "project_id", From: sp.from, To: sp.to})
		if err != nil {
			return Invoice{}, err
		}
		if req.ProjectID != "" {
			sp.plan.IncludedCents, sp.plan.MinimumCents = 0, 0
		}
		segs = append(segs, Segment{Plan: sp.plan, Usage: u, From: sp.from, To: sp.to})
	}
	return RateSegments(req.OrgID, segs, req.From, req.To)
}

// span is a part of a period with one plan, [from, to).
type span struct {
	plan     Plan
	from, to time.Time
}

// planSpans divides a period by the plan in force. Until its first assignment an
// org is on the default price list, as recorded for that time.
//
// A change inside an hour counts from the next full hour. The ledger keeps whole
// hours, so an invoice split any finer could not be recomputed from it later.
func planSpans(ctx context.Context, src Source, req InvoiceRequest) ([]span, error) {
	assigned, err := src.PlansForPeriod(ctx, req.OrgID, req.From, req.To)
	if err != nil {
		return nil, err
	}
	defaults, err := src.DefaultPlans(ctx)
	if err != nil {
		return nil, err
	}

	var spans []span
	// add puts plan in force from an instant on, in place of what was before.
	add := func(plan Plan, from time.Time) {
		if !from.After(req.From) {
			spans = []span{{plan, req.From, req.To}}
			return
		}
		if hour := from.Truncate(time.Hour); hour.Before(from) {
			from = hour.Add(time.Hour)
		}
		if from.After(req.To) {
			from = req.To
		}
		if n := len(spans) - 1; n >= 0 {
			spans[n].to = from
			if !spans[n].from.Before(from) {
				spans = spans[:n]
			}
		}
		spans = append(spans, span{plan, from, req.To})
	}

	if len(defaults) == 0 {
		add(req.Fallback, req.From)
	}
	for _, d := range defaults {
		if !d.EffectiveFrom.Before(req.To) || len(assigned) > 0 && !d.EffectiveFrom.Before(assigned[0].EffectiveFrom) {
			break // not in force yet, or no longer
		}
		plan, err := PlanFromStore(d.Plan)
		if err != nil {
			return nil, err
		}
		add(plan, d.EffectiveFrom)
	}
	for _, a := range assigned {
		plan, err := PlanFromStore(a.Plan)
		if err != nil {
			return nil, err
		}
		add(plan, a.EffectiveFrom)
	}
	return spans, nil
}

// RecordDefaultPlan notes the price list from the config file, so that changing
// the file does not re-price usage from before the change. Call it at startup,
// before invoices are built. It returns when the plan takes effect, which for a
// change of currency is the start of the next month.
func RecordDefaultPlan(ctx context.Context, st store.Store, plan Plan, now time.Time) (time.Time, error) {
	p, err := plan.ToStore()
	if err != nil {
		return time.Time{}, err
	}
	rec, err := st.RecordDefaultPlan(ctx, p, now)
	if err != nil {
		return time.Time{}, err
	}
	return rec.EffectiveFrom, nil
}

const usagePage = 1000

// CollectUsage totals a rollup, following its pages to the end. Reading one
// page billed only an org's first 1000 projects.
func CollectUsage(ctx context.Context, src Source, f store.UsageFilter) (Usage, error) {
	var all []store.UsageRow
	f.Limit = usagePage
	for {
		rows, err := src.UsageRollup(ctx, f)
		if err != nil {
			return Usage{}, err
		}
		all = append(all, rows...)
		if len(rows) < usagePage {
			return FromRows(all), nil
		}
		f.After = rows[len(rows)-1].Group
	}
}

// FinalizeMonth stores the invoice of every org for the calendar month (UTC)
// containing month, and returns how many it wrote. Usage that has arrived for
// months already invoiced is charged on it as an adjustment. Existing invoices are left
// as they are, so it can run on a timer and be repeated after a failure.
func FinalizeMonth(ctx context.Context, st store.Store, fallback Plan, month, now time.Time) (int, error) {
	return FinalizeMonthExcept(ctx, st, fallback, month, now, nil)
}

// FinalizeMonthExcept is FinalizeMonth without the orgs in waiting, some of whose
// usage has yet to arrive. They get no invoice until a later call leaves them
// out of it, so the month is not complete before that.
func FinalizeMonthExcept(ctx context.Context, st store.Store, fallback Plan, month, now time.Time, waiting map[string]bool) (int, error) {
	month = month.UTC()
	from := time.Date(month.Year(), month.Month(), 1, 0, 0, 0, 0, time.UTC)
	to := from.AddDate(0, 1, 0)
	if now.Before(to.Add(FinalizeDelay)) {
		return 0, ErrMonthNotOver
	}
	orgs, err := st.ListOrgs(ctx)
	if err != nil {
		return 0, err
	}
	written := 0
	var errs []error
	for _, org := range orgs {
		if !org.CreatedAt.Before(to) || waiting[org.ID] {
			continue
		}
		ok, err := finalizeOrg(ctx, st, fallback, org.ID, from, to, now)
		if err != nil {
			// One org's broken plan must not stop everyone else's invoice.
			errs = append(errs, fmt.Errorf("org %s: %w", org.ID, err))
		}
		if ok {
			written++
		}
	}
	return written, errors.Join(errs...)
}

// finalizeOrg reports whether it wrote the invoice. It can do so and still
// return an error, about late usage that can no longer be charged for.
func finalizeOrg(ctx context.Context, st store.Store, fallback Plan, orgID string, from, to, now time.Time) (bool, error) {
	if _, err := st.GetInvoice(ctx, orgID, from); err == nil {
		return false, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	inv, err := BuildInvoice(ctx, st, InvoiceRequest{OrgID: orgID, Fallback: fallback, From: from, To: to})
	if err != nil {
		return false, err
	}
	adjustments, lost, err := lateUsage(ctx, st, orgID, from)
	if err != nil {
		return false, err
	}
	inv.addAdjustments(adjustments)
	body, err := json.Marshal(inv)
	if err != nil {
		return false, err
	}
	// The id is also the payment idempotency key, so it is derived from what is
	// being billed: two jobs racing here cannot produce two chargeable invoices.
	id := "inv_" + orgID + "_" + from.Format("200601")
	stored, err := st.PutInvoice(ctx, &store.Invoice{ID: id, OrgID: orgID, PeriodStart: from, PeriodEnd: to,
		Status: store.InvoiceFinalized, Body: body, CreatedAt: now})
	if err != nil {
		return false, err
	}
	return stored.CreatedAt.Equal(now.Truncate(time.Millisecond)), lost
}

// lateUsage finds usage that arrived for a month after its invoice was final,
// for example from a node that was cut off over the end of the month. It
// compares every earlier invoice with what the ledger holds now, so nothing has
// to notice the usage when it arrives, and repeating it charges nothing twice.
//
// lost names what can no longer be compared. It must not hold back the invoice.
func lateUsage(ctx context.Context, st store.Store, orgID string, before time.Time) (out []Adjustment, lost, err error) {
	stored, err := st.ListInvoices(ctx, orgID, maxInvoices)
	if err != nil {
		return nil, nil, err
	}
	since, err := st.UsageRetainedSince(ctx)
	if err != nil {
		return nil, nil, err
	}
	var earlier []Invoice
	charged := map[int64][]Adjustment{} // by the month they belong to
	for _, s := range slices.Backward(stored) {
		var inv Invoice
		if err := json.Unmarshal(s.Body, &inv); err != nil {
			lost = errors.Join(lost, fmt.Errorf("invoice %s cannot be read, late usage was not charged: %w", s.ID, err))
			continue
		}
		for _, a := range inv.Adjustments {
			charged[a.PeriodStart.Unix()] = append(charged[a.PeriodStart.Unix()], a)
		}
		if s.PeriodStart.Before(before) {
			earlier = append(earlier, inv)
		}
	}
	for _, inv := range earlier {
		if inv.PeriodStart.Before(since) {
			// Older months were compared when they were still retained.
			if inv.PeriodEnd.Equal(before) {
				lost = errors.Join(lost, fmt.Errorf("late usage of %s was not charged: %w: complete from %s",
					inv.PeriodStart.Format("2006-01"), ErrPeriodNotRetained, since.Format(time.RFC3339)))
			}
			continue
		}
		adj, changed, err := compareWithLedger(ctx, st, inv, charged[inv.PeriodStart.Unix()])
		if err != nil {
			return nil, nil, err
		}
		if changed {
			out = append(out, adj)
		}
	}
	return out, lost, nil
}

// maxInvoices is more months than usage is ever kept for.
const maxInvoices = 1000

// compareWithLedger prices what an invoiced month holds now and returns what is
// missing from its invoice and the adjustments already made to it. The prices
// come from the invoice itself.
func compareWithLedger(ctx context.Context, src Source, inv Invoice, charged []Adjustment) (Adjustment, bool, error) {
	adj := Adjustment{PeriodStart: inv.PeriodStart, PeriodEnd: inv.PeriodEnd, Currency: inv.Currency}
	type period struct{ from, to int64 }
	usage := map[period]Usage{}
	var subtotal int64
	for _, line := range inv.Lines {
		p := period{line.From.Unix(), line.To.Unix()}
		u, ok := usage[p]
		if !ok {
			var err error
			u, err = CollectUsage(ctx, src, store.UsageFilter{OrgID: inv.OrgID, GroupBy: "project_id", From: line.From, To: line.To})
			if err != nil {
				return Adjustment{}, false, err
			}
			usage[p] = u
		}
		quantity := max(0, u.quantity(line.Unit))
		amount := price(quantity, line.NanoCents)
		subtotal = addNano(subtotal, amount)

		late := line
		late.Quantity, late.AmountNanoCents = quantity-line.Quantity, amount-line.AmountNanoCents
		for _, a := range charged {
			for _, l := range a.Lines {
				if l.Unit == line.Unit && l.From.Equal(line.From) && l.To.Equal(line.To) {
					late.Quantity -= l.Quantity
					late.AmountNanoCents -= l.AmountNanoCents
				}
			}
		}
		if late.AmountNanoCents != 0 {
			late.AmountCents = nanoToCents(late.AmountNanoCents)
			adj.Lines = append(adj.Lines, late)
		}
	}
	// Through the month's own terms: usage that its credit would have covered
	// stays free, although it arrived late.
	_, total := applyTerms(nanoToCents(subtotal), inv.IncludedCents, inv.MinimumCents)
	adj.AmountCents = total - (inv.TotalCents - inv.AdjustmentCents)
	for _, a := range charged {
		adj.AmountCents -= a.AmountCents
	}
	return adj, len(adj.Lines) > 0 || adj.AmountCents != 0, nil
}

func (inv *Invoice) addAdjustments(adjustments []Adjustment) {
	for _, a := range adjustments {
		if !strings.EqualFold(a.Currency, inv.Currency) {
			a.Separate = true
			inv.Adjustments = append(inv.Adjustments, a)
			continue
		}
		// An invoice never goes below zero. The rest of a credit stays a
		// difference, which the next invoice finds again.
		a.AmountCents = max(a.AmountCents, -inv.TotalCents)
		inv.AdjustmentCents += a.AmountCents
		inv.TotalCents += a.AmountCents
		inv.Adjustments = append(inv.Adjustments, a)
	}
}
