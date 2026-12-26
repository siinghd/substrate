// Package billing turns measured usage into money.
//
// Usage was measured well and stopped there: per-sandbox CPU, memory and
// bytes, interval-stamped and bounded, with no way to price any of it. You
// could bill; you could not charge.
//
// MONEY IS INTEGER MINOR UNITS EVERYWHERE. Not float64. A cent is exact; a
// float is not, and the error compounds across every line of every invoice
// until totals disagree with the sum of their parts and no one can say which
// is right.
package billing

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

// Unit is a billable dimension.
type Unit string

const (
	// UnitSandboxSecond is wall-clock residency: the sandbox existed and held
	// resources, whether or not it burned CPU.
	UnitSandboxSecond Unit = "sandbox_second"
	// UnitCPUSecond is CPU actually consumed.
	UnitCPUSecond Unit = "cpu_second"
	// UnitGiBHour is resident memory over time: each sample's size multiplied by
	// the time that sample covers, summed over all sandboxes.
	UnitGiBHour Unit = "gib_hour"
	// UnitEgressGB is outbound bytes, the dimension that costs real money to
	// a host and is the usual vector for abuse.
	UnitEgressGB Unit = "egress_gb"
)

// Price is the cost of one unit, in NANO minor units (1e-9 of a cent).
//
// Per-unit prices are tiny -- a sandbox-second might be 0.0003 cents -- so a
// price expressed in whole cents would round every rate to zero. Nanos keep
// the arithmetic exact in int64 and are converted to cents once, at the end,
// where the rounding rule is stated.
type Price struct {
	Unit      Unit  `json:"unit"`
	NanoCents int64 `json:"nano_cents"`
}

// Plan is what an org is charged on.
type Plan struct {
	ID string `json:"id"`
	// Version is 0 for the plan built from the node's config file.
	Version  int     `json:"version,omitempty"`
	Name     string  `json:"name"`
	Currency string  `json:"currency"`
	Prices   []Price `json:"prices"`
	// IncludedCents is a credit applied to the total (a free tier).
	IncludedCents int64 `json:"included_cents"`
	// MinimumCents floors a non-zero invoice, e.g. a payment processor's own
	// minimum charge. Applied only when there is something to charge.
	MinimumCents int64 `json:"minimum_cents"`
}

// Line is one priced dimension on an invoice.
type Line struct {
	Unit      Unit    `json:"unit"`
	Quantity  float64 `json:"quantity"`
	NanoCents int64   `json:"unit_nano_cents"`
	// AmountNanoCents is kept unrounded so the total is the sum of exact line
	// values, rounded once. Rounding each line and summing produces a total
	// that disagrees with an independently computed one.
	AmountNanoCents int64 `json:"amount_nano_cents"`
	AmountCents     int64 `json:"amount_cents"`
	// The plan that set the price. A plan change inside the period gives one
	// line per unit and plan.
	PlanID      string `json:"plan_id,omitempty"`
	PlanVersion int    `json:"plan_version,omitempty"`
	// The part of the period this line covers. Usage that arrives after the
	// invoice is final is priced from it.
	From time.Time `json:"from,omitzero"`
	To   time.Time `json:"to,omitzero"`
}

// Adjustment charges for usage of an earlier month that arrived after that
// month's invoice was final, at that month's prices. The earlier invoice itself
// never changes.
type Adjustment struct {
	PeriodStart time.Time `json:"period_start"`
	PeriodEnd   time.Time `json:"period_end"`
	Currency    string    `json:"currency"`
	// Lines hold only what was not billed before.
	Lines []Line `json:"lines"`
	// AmountCents is the difference the late usage makes to the earlier month's
	// total, after its credit and minimum.
	AmountCents int64 `json:"amount_cents"`
	// Separate marks an amount in another currency than the invoice. It is not
	// part of the total and has to be collected on its own.
	Separate bool `json:"separate,omitempty"`
}

// Invoice is one org's charge for one period.
type Invoice struct {
	OrgID         string    `json:"org_id"`
	PlanID        string    `json:"plan_id"` // in force at the end of the period
	PlanVersion   int       `json:"plan_version,omitempty"`
	Currency      string    `json:"currency"`
	PeriodStart   time.Time `json:"period_start"`
	PeriodEnd     time.Time `json:"period_end"`
	Lines         []Line    `json:"lines"`
	SubtotalCents int64     `json:"subtotal_cents"`
	CreditCents   int64     `json:"credit_cents"`
	// The plan's terms, kept so that late usage can be priced the same way.
	IncludedCents int64 `json:"included_cents,omitempty"`
	MinimumCents  int64 `json:"minimum_cents,omitempty"`
	// Adjustments are included in TotalCents, except those marked Separate.
	Adjustments     []Adjustment `json:"adjustments,omitempty"`
	AdjustmentCents int64        `json:"adjustment_cents,omitempty"`
	TotalCents      int64        `json:"total_cents"`
}

// Usage is the metered input for one period, already aggregated.
type Usage struct {
	RunningSeconds float64
	CPUSeconds     float64
	// MemPeakKB is for display. It must not be used to compute a price.
	MemPeakKB int64
	// MemKBSeconds is sampled resident memory integrated over running time.
	MemKBSeconds int64
	RxBytes      int64
	TxBytes      int64
}

// FromRows folds a rollup into a single period total.
func FromRows(rows []store.UsageRow) Usage {
	var u Usage
	for _, r := range rows {
		u.RunningSeconds += max(0, r.RunningSeconds)
		u.CPUSeconds += max(0, r.CPUSeconds)
		u.RxBytes = addUsage(u.RxBytes, r.RxBytes)
		u.TxBytes = addUsage(u.TxBytes, r.TxBytes)
		u.MemKBSeconds = addUsage(u.MemKBSeconds, r.MemKBSeconds)
		// The peak is a MAXIMUM, not a sum: adding peaks across sandboxes would
		// report memory that never existed at the same time.
		if r.MemPeakKB > u.MemPeakKB {
			u.MemPeakKB = r.MemPeakKB
		}
	}
	return u
}

// addUsage stops at the largest total instead of wrapping to a negative one,
// which would be billed as nothing. A negative row counts as zero for the same
// reason: it must not cancel out another project's usage.
func addUsage(total, v int64) int64 {
	if v = max(0, v); total > math.MaxInt64-v {
		return math.MaxInt64
	}
	return total + v
}

// quantity returns how many of `unit` this usage represents.
func (u Usage) quantity(unit Unit) float64 {
	switch unit {
	case UnitSandboxSecond:
		return u.RunningSeconds
	case UnitCPUSecond:
		return u.CPUSeconds
	case UnitGiBHour:
		return float64(u.MemKBSeconds) / (1024 * 1024 * 3600)
	case UnitEgressGB:
		// EGRESS only. Charging for inbound bytes lets anyone on the internet
		// run up a tenant's bill by sending them traffic.
		return float64(u.TxBytes) / 1e9
	}
	return 0
}

// Rate prices usage against a single plan.
func Rate(orgID string, plan Plan, u Usage, from, to time.Time) (Invoice, error) {
	return RateSegments(orgID, []Segment{{Plan: plan, Usage: u}}, from, to)
}

// Segment is the part of a period during which one plan was in force.
type Segment struct {
	Plan  Plan
	Usage Usage
	// Zero bounds mean those of the whole period.
	From, To time.Time
}

// RateSegments prices a period in which the plan may have changed. Each segment
// is priced by its own plan. The credit and the minimum belong to the invoice
// as a whole, are applied once, and come from the last plan.
//
// Negative quantities are clamped to zero: a corrupt or backwards sample must
// never produce a credit that silently reduces a real bill.
func RateSegments(orgID string, segs []Segment, from, to time.Time) (Invoice, error) {
	if len(segs) == 0 {
		return Invoice{}, fmt.Errorf("no plan for org %s", orgID)
	}
	if to.Before(from) {
		return Invoice{}, fmt.Errorf("period ends (%s) before it starts (%s)", to, from)
	}
	last := segs[len(segs)-1].Plan
	inv := Invoice{
		OrgID: orgID, PlanID: last.ID, PlanVersion: last.Version, Currency: strings.ToUpper(last.Currency),
		PeriodStart: from, PeriodEnd: to,
		IncludedCents: last.IncludedCents, MinimumCents: last.MinimumCents,
	}

	var subtotalNano int64
	for _, seg := range segs {
		if seg.From.IsZero() && seg.To.IsZero() {
			seg.From, seg.To = from, to
		}
		plan := seg.Plan
		if plan.Currency == "" {
			return Invoice{}, fmt.Errorf("plan %q has no currency", plan.ID)
		}
		if !strings.EqualFold(plan.Currency, last.Currency) {
			return Invoice{}, fmt.Errorf("%w: %s and %s", ErrMixedCurrencies, plan.Currency, last.Currency)
		}
		// Deterministic line order: an invoice that reorders between renders
		// looks like it changed.
		prices := append([]Price(nil), plan.Prices...)
		sort.Slice(prices, func(i, j int) bool { return prices[i].Unit < prices[j].Unit })
		for _, p := range prices {
			q := max(0, seg.Usage.quantity(p.Unit))
			if q == 0 && p.NanoCents == 0 {
				continue
			}
			amountNano := price(q, p.NanoCents)
			subtotalNano = addNano(subtotalNano, amountNano)
			inv.Lines = append(inv.Lines, Line{
				Unit: p.Unit, Quantity: q, NanoCents: p.NanoCents,
				AmountNanoCents: amountNano,
				AmountCents:     nanoToCents(amountNano),
				PlanID:          plan.ID, PlanVersion: plan.Version,
				From: seg.From, To: seg.To,
			})
		}
	}
	// ROUND ONCE, at the subtotal. Half-up, and only here.
	inv.SubtotalCents = nanoToCents(subtotalNano)
	inv.CreditCents, inv.TotalCents = applyTerms(inv.SubtotalCents, last.IncludedCents, last.MinimumCents)
	return inv, nil
}

// applyTerms takes the plan's credit off a subtotal and applies its minimum.
func applyTerms(subtotal, included, minimum int64) (credit, total int64) {
	credit = max(0, min(included, subtotal))
	total = subtotal - credit
	// A minimum applies only to a bill that exists. Applying it to a zero
	// invoice charges idle customers.
	if total > 0 && total < minimum {
		total = minimum
	}
	return credit, total
}

// maxNano bounds every amount, so that neither a sum of them nor rounding can
// overflow int64 and turn a large bill into a credit. It is 46 million dollars.
const maxNano = math.MaxInt64 / 2

// price is what a quantity costs. Converting a float beyond int64 is undefined.
func price(quantity float64, nanoCents int64) int64 {
	return int64(min(quantity*float64(nanoCents), maxNano))
}

// addNano adds two amounts of at most maxNano each.
func addNano(a, b int64) int64 { return min(a+b, maxNano) }

// nanoToCents converts nano-cents to cents, rounding half away from zero.
func nanoToCents(nano int64) int64 {
	const scale = 1_000_000_000
	if nano >= 0 {
		return (nano + scale/2) / scale
	}
	return -((-nano + scale/2) / scale)
}

// PaymentProvider charges an invoice. Substrate never stores a card: the
// provider holds the customer record and substrate holds only its id.
//
// Deliberately an interface with a no-op default. Wiring a real processor means
// live credentials and real money movement; that is an explicit, operator-made
// decision, not something a service should acquire by being deployed.
type PaymentProvider interface {
	// Charge submits an invoice. It MUST be idempotent on idempotencyKey:
	// substrate retries, and a retry that charges twice is the worst bug this
	// package can have.
	Charge(ctx Context, customerRef string, inv Invoice, idempotencyKey string) (string, error)
	Name() string
}

// Context is the minimal context the provider needs; kept local so this
// package does not force a dependency on callers' context type.
type Context interface {
	Deadline() (time.Time, bool)
	Done() <-chan struct{}
	Err() error
	Value(any) any
}

// NoopProvider records invoices without moving money. It is the default so a
// deployment that has not chosen a processor still produces correct invoices
// and simply does not charge for them.
type NoopProvider struct{}

func (NoopProvider) Name() string { return "noop" }
func (NoopProvider) Charge(_ Context, customerRef string, inv Invoice, idem string) (string, error) {
	return "noop_" + idem, nil
}
