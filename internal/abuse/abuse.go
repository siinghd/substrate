// Package abuse enforces the monthly egress quota and watches for sandboxes
// that behave like abuse: sustained CPU use with nobody around (mining),
// sustained egress, and packet floods.
//
// The two are separate on purpose. A quota is a rule the customer agreed to, so
// it is applied automatically and only cuts the network. Abuse signals are
// guesses that hurt a paying customer when wrong, so by default they only alert.
package abuse

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/store"
)

// Mode is what a rule does when it matches.
type Mode string

const (
	Off   Mode = "off"
	Alert Mode = "alert"
	// Suspend also suspends the organisation, which stops its sandboxes. A
	// tier that cannot keep a disk loses the files, so it is never the default.
	Suspend Mode = "suspend"
)

// Rule matches when a value has been at or above Threshold for all of Window.
type Rule struct {
	Mode      Mode // empty means Alert
	Threshold float64
	Window    time.Duration
}

type Config struct {
	// CPU: share of the sandbox's vCPUs in use (0..1), counted only while the
	// sandbox had no API or preview activity for the whole window.
	CPU Rule
	// Egress: average Mbit/s sent.
	Egress Rule
	// Packets: packets per second sent. Needs Deps.PacketsSent.
	Packets Rule
	// ExemptOrgs are never alerted on or suspended. Quotas still apply.
	ExemptOrgs []string
	// MaxSuspensionsPerHour stops automation from suspending many customers
	// because of one bad threshold or one bad measurement.
	MaxSuspensionsPerHour int
}

func DefaultConfig() Config {
	return Config{
		CPU:                   Rule{Mode: Alert, Threshold: 0.9, Window: time.Hour},
		Egress:                Rule{Mode: Alert, Threshold: 80, Window: 30 * time.Minute},
		Packets:               Rule{Mode: Off, Window: 5 * time.Minute},
		MaxSuspensionsPerHour: 3,
	}
}

// Store is the part of store.Store the controller uses.
type Store interface {
	Tx(ctx context.Context, fn func(store.Store) error) error
	EgressStates(ctx context.Context, at time.Time) ([]store.EgressState, error)
	SandboxIDsForOrgs(ctx context.Context, orgIDs []string) ([]string, error)
	UsageRollup(ctx context.Context, f store.UsageFilter) ([]store.UsageRow, error)
	GetSandbox(ctx context.Context, id string) (*store.Sandbox, error)
	GetOrg(ctx context.Context, id string) (*store.Org, error)
	AppendEvent(ctx context.Context, e *store.Event) error
	ListEvents(ctx context.Context, f store.EventFilter) ([]*store.Event, error)
}

// Deps are the controller's connections to the rest of the node.
type Deps struct {
	Store Store
	// SetBlocked replaces the set of sandboxes without network access
	// (netns.Manager.SetBlocked). Nil on tiers without per-sandbox networking,
	// where a quota can only be reported.
	SetBlocked func(ctx context.Context, sandboxIDs map[string]bool) error
	// SuspendOrg is required if any rule is in Suspend mode.
	SuspendOrg func(ctx context.Context, orgID, reason string) error
	// PacketsSent returns running totals by sandbox id. It must not consume
	// readings that billing depends on, which netns.Manager.Counters does.
	PacketsSent func(ctx context.Context) (map[string]uint64, error)
	// Warn is optional.
	Warn func(msg string, kv ...any)
}

// Event types. Quota events belong to the organisation and are visible to it.
// Abuse events carry their subject only in Data, so that no tenant can list
// them and learn where the thresholds are.
const (
	EventQuotaWarning  = "egress_quota_warning"
	EventQuotaExceeded = "egress_quota_exceeded"
	EventSignal        = "abuse_signal"
	EventSuspended     = "abuse_suspended"
	EventWithheld      = "abuse_suspension_withheld"
)

const (
	// memory is how long one signal is not repeated, and how long an operator's
	// decision to lift a suspension is left alone.
	memory = 24 * time.Hour
	// The usage queries read an hour of samples for every sandbox, so they run
	// less often than the quota check.
	usageEvery = 5 * time.Minute
	// minCoverage is how much of a window must have been sampled. Without it a
	// sandbox that has run for a minute would be judged on that minute.
	minCoverage = 0.9
)

var (
	signals = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "substrate", Name: "abuse_signals_total",
		Help: "Abuse rule matches by rule; a sandbox counts once a day per rule",
	}, []string{"rule"})
	suspensions = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "substrate", Name: "abuse_suspensions_total",
		Help: "Automatic suspensions by outcome (done | failed | withheld)",
	}, []string{"outcome"})
	blockedGauge = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "substrate", Name: "egress_blocked_sandboxes",
		Help: "Sandboxes cut off because their organisation used up its egress quota",
	})
)

type signalKey struct{ sandboxID, rule string }

type Controller struct {
	cfg Config
	d   Deps

	mu        sync.Mutex // one Tick at a time; guards everything below
	restored  bool
	signalled map[signalKey]time.Time
	suspended map[string]time.Time // org -> when automation suspended it
	withheld  map[string]time.Time
	lastUsage time.Time
	packets   map[string]packetState
}

type packetState struct {
	total uint64
	at    time.Time
	since time.Time // start of the current run above the threshold; zero = below
}

func New(cfg Config, d Deps) (*Controller, error) {
	if d.Store == nil {
		return nil, errors.New("abuse: a store is required")
	}
	if d.Warn == nil {
		d.Warn = func(string, ...any) {}
	}
	for name, r := range map[string]*Rule{"cpu": &cfg.CPU, "egress": &cfg.Egress, "packets": &cfg.Packets} {
		switch r.Mode {
		case "":
			r.Mode = Alert
		case Off, Alert, Suspend:
		default:
			return nil, fmt.Errorf("abuse: %s: unknown mode %q; use off, alert or suspend", name, r.Mode)
		}
		if r.Mode == Off {
			continue
		}
		if r.Threshold <= 0 || r.Window <= 0 {
			return nil, fmt.Errorf("abuse: %s: needs a positive threshold and window", name)
		}
		if r.Mode == Suspend && d.SuspendOrg == nil {
			return nil, fmt.Errorf("abuse: %s: mode suspend needs a way to suspend", name)
		}
	}
	if cfg.Packets.Mode != Off && d.PacketsSent == nil {
		return nil, errors.New("abuse: packets: this node has no packet counters")
	}
	return &Controller{
		cfg: cfg, d: d,
		signalled: map[signalKey]time.Time{},
		suspended: map[string]time.Time{},
		withheld:  map[string]time.Time{},
		packets:   map[string]packetState{},
	}, nil
}

// Run ticks once a minute until ctx ends.
func (c *Controller) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if err := c.Tick(ctx, time.Now()); err != nil && ctx.Err() == nil {
			c.d.Warn("egress and abuse check incomplete; retrying next minute", "err", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tick makes one pass. The parts are independent: a failure in one does not
// stop the others, and everything unfinished is attempted again next time.
func (c *Controller) Tick(ctx context.Context, now time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return errors.Join(c.enforceQuotas(ctx, now), c.detect(ctx, now))
}

// enforceQuotas derives the whole blocked set from the store every time, so a
// raised quota, a new month and a new sandbox all take effect by themselves.
func (c *Controller) enforceQuotas(ctx context.Context, now time.Time) error {
	states, err := c.d.Store.EgressStates(ctx, now)
	if err != nil {
		// The blocks already in place stay.
		return fmt.Errorf("read egress quotas: %w", err)
	}
	var over []string
	var errs []error
	for _, s := range states {
		level, event := store.EgressWarning, EventQuotaWarning
		switch {
		case s.Exceeded():
			over = append(over, s.OrgID)
			level, event = store.EgressExceeded, EventQuotaExceeded
		case s.Warning():
		default:
			continue
		}
		errs = append(errs, c.notifyQuota(ctx, now, s, level, event))
	}
	return errors.Join(append(errs, c.block(ctx, over))...)
}

func (c *Controller) block(ctx context.Context, orgs []string) error {
	if c.d.SetBlocked == nil {
		return nil
	}
	blocked := map[string]bool{}
	if len(orgs) > 0 {
		sandboxes, err := c.d.Store.SandboxIDsForOrgs(ctx, orgs)
		if err != nil {
			return fmt.Errorf("list sandboxes over quota: %w", err)
		}
		for _, id := range sandboxes {
			blocked[id] = true
		}
	}
	if err := c.d.SetBlocked(ctx, blocked); err != nil {
		return fmt.Errorf("apply egress blocks: %w", err)
	}
	blockedGauge.Set(float64(len(blocked)))
	return nil
}

// notifyQuota records an event once per organisation, month and level. The mark
// and the event are one transaction, so neither can exist without the other.
func (c *Controller) notifyQuota(ctx context.Context, now time.Time, s store.EgressState, level store.EgressLevel, event string) error {
	err := c.d.Store.Tx(ctx, func(tx store.Store) error {
		first, err := tx.MarkEgressNotified(ctx, s.OrgID, now, level)
		if err != nil || !first {
			return err
		}
		return tx.AppendEvent(ctx, newEvent(now, s.OrgID, event, s))
	})
	if err != nil {
		return fmt.Errorf("record %s for %s: %w", event, s.OrgID, err)
	}
	return nil
}

func newEvent(now time.Time, orgID, typ string, data any) *store.Event {
	raw, _ := json.Marshal(data) // plain structs of strings and numbers cannot fail
	return &store.Event{ID: ids.Event(), TS: now, OrgID: orgID, Type: typ, Data: raw}
}

// Signal is one rule matching one sandbox. It is also the data of the events.
type Signal struct {
	Rule      string  `json:"rule"`
	SandboxID string  `json:"sandbox_id"`
	OrgID     string  `json:"org_id"`
	Value     float64 `json:"value"`
	Threshold float64 `json:"threshold"`
	WindowS   int     `json:"window_secs"`

	mode Mode
}

func (r Rule) signal(name string, sb *store.Sandbox, value float64) Signal {
	return Signal{Rule: name, SandboxID: sb.ID, OrgID: sb.OrgID, Value: value,
		Threshold: r.Threshold, WindowS: int(r.Window / time.Second), mode: r.Mode}
}

func (c *Controller) detect(ctx context.Context, now time.Time) error {
	if !c.restored {
		// Acting before knowing what was done already could suspend an
		// organisation that an operator has just let back in.
		if err := c.restore(ctx, now); err != nil {
			return fmt.Errorf("read earlier abuse events: %w", err)
		}
		c.restored = true
	}
	c.forget(now)

	found, err := c.packetSignals(ctx, now)
	errs := []error{err}
	if now.Sub(c.lastUsage) >= usageEvery {
		cpu, cpuErr := c.usageSignals(ctx, now, "cpu", c.cfg.CPU, cpuShare)
		egress, egressErr := c.usageSignals(ctx, now, "egress", c.cfg.Egress, egressMbit)
		found = append(append(found, cpu...), egress...)
		errs = append(errs, cpuErr, egressErr)
		if cpuErr == nil && egressErr == nil {
			c.lastUsage = now
		}
	}
	for _, s := range found {
		if !slices.Contains(c.cfg.ExemptOrgs, s.OrgID) {
			errs = append(errs, c.act(ctx, now, s))
		}
	}
	return errors.Join(errs...)
}

// measure turns a window of usage into the value a rule compares. sb is nil
// for a first estimate, which must not be lower than the real value.
type measure func(r Rule, u store.UsageRow, sb *store.Sandbox, now time.Time) float64

func cpuShare(r Rule, u store.UsageRow, sb *store.Sandbox, now time.Time) float64 {
	if u.RunningSeconds < minCoverage*r.Window.Seconds() {
		return 0
	}
	cores := u.CPUSeconds / u.RunningSeconds
	if sb == nil {
		return cores
	}
	active := sb.CreatedAt
	if sb.LastActivityMS > 0 {
		active = time.UnixMilli(sb.LastActivityMS)
	}
	if now.Sub(active) < r.Window {
		return 0 // someone is using it; heavy work is what sandboxes are for
	}
	return cores / float64(max(sb.VCPUs, 1))
}

func egressMbit(r Rule, u store.UsageRow, _ *store.Sandbox, _ time.Time) float64 {
	return float64(u.TxBytes) * 8 / 1e6 / r.Window.Seconds()
}

func (c *Controller) usageSignals(ctx context.Context, now time.Time, name string, r Rule, value measure) ([]Signal, error) {
	if r.Mode == Off {
		return nil, nil
	}
	rows, err := c.d.Store.UsageRollup(ctx, store.UsageFilter{GroupBy: "sandbox_id", From: now.Add(-r.Window), To: now})
	if err != nil {
		return nil, fmt.Errorf("%s: read usage: %w", name, err)
	}
	var out []Signal
	var errs []error
	for _, u := range rows {
		// The estimate avoids reading every sandbox's row to judge a few.
		if value(r, u, nil, now) < r.Threshold {
			continue
		}
		sb, err := c.liveSandbox(ctx, u.Group)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if sb == nil {
			continue
		}
		if v := value(r, u, sb, now); v >= r.Threshold {
			out = append(out, r.signal(name, sb, v))
		}
	}
	return out, errors.Join(errs...)
}

// liveSandbox returns nil for one that no longer exists.
func (c *Controller) liveSandbox(ctx context.Context, id string) (*store.Sandbox, error) {
	sb, err := c.d.Store.GetSandbox(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read sandbox %s: %w", id, err)
	}
	if sb.State == store.StateDestroyed || sb.State == store.StateDestroying {
		return nil, nil
	}
	return sb, nil
}

func (c *Controller) packetSignals(ctx context.Context, now time.Time) ([]Signal, error) {
	r := c.cfg.Packets
	if r.Mode == Off {
		return nil, nil
	}
	totals, err := c.d.PacketsSent(ctx)
	if err != nil {
		return nil, fmt.Errorf("packets: read counters: %w", err)
	}
	next := make(map[string]packetState, len(totals))
	var out []Signal
	var errs []error
	for id, total := range totals {
		st := packetState{total: total, at: now}
		prev, seen := c.packets[id]
		elapsed := now.Sub(prev.at).Seconds()
		// A lower total means that the counter was recreated.
		if seen && elapsed > 0 && total >= prev.total {
			if pps := float64(total-prev.total) / elapsed; pps >= r.Threshold {
				st.since = prev.since
				if st.since.IsZero() {
					st.since = prev.at
				}
				if now.Sub(st.since) >= r.Window {
					sb, err := c.liveSandbox(ctx, id)
					if err != nil {
						errs = append(errs, err)
					} else if sb != nil {
						out = append(out, r.signal("packets", sb, pps))
					}
				}
			}
		}
		next[id] = st
	}
	c.packets = next
	return out, errors.Join(errs...)
}

// act records a signal and, if its rule says so, suspends the organisation.
func (c *Controller) act(ctx context.Context, now time.Time, s Signal) error {
	key := signalKey{s.SandboxID, s.Rule}
	if _, done := c.signalled[key]; !done {
		if err := c.d.Store.AppendEvent(ctx, newEvent(now, "", EventSignal, s)); err != nil {
			return fmt.Errorf("record %s signal for %s: %w", s.Rule, s.SandboxID, err)
		}
		c.signalled[key] = now
		signals.WithLabelValues(s.Rule).Inc()
		c.d.Warn("possible abuse", "rule", s.Rule, "sandbox", s.SandboxID, "org", s.OrgID,
			"value", s.Value, "threshold", s.Threshold)
	}
	if s.mode != Suspend {
		return nil
	}
	return c.suspend(ctx, now, s)
}

func (c *Controller) suspend(ctx context.Context, now time.Time, s Signal) error {
	if _, recent := c.suspended[s.OrgID]; recent {
		// Either still suspended, or an operator looked at it and disagreed.
		return nil
	}
	org, err := c.d.Store.GetOrg(ctx, s.OrgID)
	if err != nil {
		return fmt.Errorf("read organisation %s: %w", s.OrgID, err)
	}
	if org.SuspendedAt != nil {
		return nil
	}
	lastHour := 0
	for _, at := range c.suspended {
		if now.Sub(at) < time.Hour {
			lastHour++
		}
	}
	if lastHour >= c.cfg.MaxSuspensionsPerHour {
		return c.withhold(ctx, now, s)
	}
	// The tenant sees the reason. The rule stays in the operator's event.
	if err := c.d.SuspendOrg(ctx, s.OrgID, "automatic: unusual activity"); err != nil {
		suspensions.WithLabelValues("failed").Inc()
		return fmt.Errorf("suspend organisation %s: %w", s.OrgID, err)
	}
	c.suspended[s.OrgID] = now
	suspensions.WithLabelValues("done").Inc()
	c.d.Warn("organisation suspended automatically", "org", s.OrgID, "rule", s.Rule, "sandbox", s.SandboxID)
	if err := c.d.Store.AppendEvent(ctx, newEvent(now, "", EventSuspended, s)); err != nil {
		return fmt.Errorf("record suspension of %s: %w", s.OrgID, err)
	}
	return nil
}

// withhold reports a suspension the hourly limit prevented. It is attempted
// again on later passes, so this needs saying only once.
func (c *Controller) withhold(ctx context.Context, now time.Time, s Signal) error {
	if _, done := c.withheld[s.OrgID]; done {
		return nil
	}
	if err := c.d.Store.AppendEvent(ctx, newEvent(now, "", EventWithheld, s)); err != nil {
		return fmt.Errorf("record withheld suspension of %s: %w", s.OrgID, err)
	}
	c.withheld[s.OrgID] = now
	suspensions.WithLabelValues("withheld").Inc()
	c.d.Warn("automatic suspension withheld: too many in the last hour; check the rules",
		"org", s.OrgID, "rule", s.Rule, "sandbox", s.SandboxID)
	return nil
}

func (c *Controller) forget(now time.Time) {
	expired := func(at time.Time) bool { return now.Sub(at) >= memory }
	for k, at := range c.signalled {
		if expired(at) {
			delete(c.signalled, k)
		}
	}
	for _, m := range []map[string]time.Time{c.suspended, c.withheld} {
		for k, at := range m {
			if expired(at) {
				delete(m, k)
			}
		}
	}
}

// restore rebuilds the state from the event log, so that a restart neither
// repeats alerts nor resets the suspension limit.
func (c *Controller) restore(ctx context.Context, now time.Time) error {
	for _, typ := range []string{EventSignal, EventSuspended, EventWithheld} {
		f := store.EventFilter{Type: typ, After: now.Add(-memory), Limit: 1000}
		for {
			events, err := c.d.Store.ListEvents(ctx, f)
			if err != nil {
				return err
			}
			for _, e := range events {
				var s Signal
				if err := json.Unmarshal(e.Data, &s); err != nil {
					return fmt.Errorf("event %s: %w", e.ID, err)
				}
				switch typ {
				case EventSignal:
					keepLatest(c.signalled, signalKey{s.SandboxID, s.Rule}, e.TS)
				case EventSuspended:
					keepLatest(c.suspended, s.OrgID, e.TS)
				case EventWithheld:
					keepLatest(c.withheld, s.OrgID, e.TS)
				}
			}
			if len(events) < f.Limit {
				break
			}
			last := events[len(events)-1]
			cursor := store.NewCursor(last.TS, last.ID)
			f.Cursor = &cursor
		}
	}
	return nil
}

func keepLatest[K comparable](m map[K]time.Time, k K, at time.Time) {
	if at.After(m[k]) {
		m[k] = at
	}
}
