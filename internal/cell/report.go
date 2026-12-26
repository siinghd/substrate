package cell

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

// What a node reports ends up on bills and in the database that all tenants
// share, and a customer's machine reports whatever its owner likes. So a record
// has to be possible, and there is a limit to what one sandbox adds per hour.
// The limits are far above what an honest node sends. Records beyond them are
// dropped rather than refused: a node repeats a refused report for ever.
const (
	// maxFuture is how far ahead of the cell a record may be dated.
	maxFuture = 5 * time.Minute
	// maxRecordAge bounds it the other way, where the retention settings do not
	// already. Every hour in the past would be a new set of rows.
	maxRecordAge = 32 * 24 * time.Hour

	// A node sends at most 2000 samples and 500 events at a time.
	maxReportUsage  = 5000
	maxReportEvents = 2000
	// A sandbox is sampled 240 times an hour.
	maxHourSamples = 600
	maxHourEvents  = 600
	maxEventData   = 4 << 10

	// maxInterval is the longest time that one sample may stand for, in seconds.
	maxInterval = 300
	// catchUp is what a sample may cover beyond its interval, in seconds, because
	// counters that could not be read are caught up with later. It also allows
	// for the samples at both ends of an hour.
	catchUp = 300
	// lineRate is 10 Gbit/s, in bytes.
	lineRate = 10_000_000_000 / 8
	// cpuHeadroom: not every tier holds a sandbox strictly to its vcpus.
	cpuHeadroom = 4
	// The size of a sandbox comes from its node, too.
	maxMemMiB = 4 << 20
	maxVCPUs  = 1024

	// What a customer's machine may report per second on average, in bytes, and
	// how much it may save up. It is ten times what 500 sandboxes need, so that a
	// backlog can be caught up with. Each replica of the cell counts for itself.
	reportRate  = 64 << 10
	reportBurst = 32 << 20
)

var (
	recordsDropped = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "substrate_cell_node_records_dropped_total", Help: "Usage samples and events of nodes that were not stored, by reason.",
	}, []string{"reason"})
	usageAfterLoss = promauto.NewCounter(prometheus.CounterOpts{
		Name: "substrate_cell_usage_after_loss_seconds_total", Help: "Running time of sandboxes after they had been reported as lost. It is not billed.",
	})
	usageAfterInvoice = promauto.NewCounter(prometheus.CounterOpts{
		Name: "substrate_cell_usage_after_invoice_seconds_total", Help: "Running time that arrived after the invoice of its month was finalised. The next invoice charges it as an adjustment.",
	})
)

// eventName is what the id and the type of an event may look like.
var eventName = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,128}$`)

// reported is the cell's own record of a sandbox that a report is about.
type reported struct {
	orgID, projectID string
	memMiB, vcpus    int64
	lostAt           time.Time // zero unless it was lost
}

// reportedSandboxes looks up those of the sandboxes that are placed on the node.
func (r *Registry) reportedSandboxes(ctx context.Context, nodeID string, sandboxIDs []string) (map[string]reported, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT p.sandbox_id, p.org_id, p.project_id, p.mem_mib, COALESCE(sb.vcpus, 1), p.lost_at
FROM placements p LEFT JOIN sandboxes sb ON sb.id = p.sandbox_id WHERE p.node_id = $1 AND p.sandbox_id = ANY($2::text[])`, nodeID, sandboxIDs)
	out := map[string]reported{}
	_, err = collect(rows, err, func(row scanner) (struct{}, error) {
		var id string
		var sb reported
		var lostAt int64
		err := row.Scan(&id, &sb.orgID, &sb.projectID, &sb.memMiB, &sb.vcpus, &lostAt)
		if lostAt > 0 {
			sb.lostAt = time.UnixMilli(lostAt)
		}
		sb.memMiB, sb.vcpus = min(max(sb.memMiB, 0), maxMemMiB), min(max(sb.vcpus, 1), maxVCPUs)
		out[id] = sb
		return struct{}{}, err
	})
	return out, err
}

// cpuLimit is the CPU time, in microseconds, that the sandbox can use in seconds.
func (sb reported) cpuLimit(seconds int64) int64 {
	return cpuHeadroom * sb.vcpus * (seconds + catchUp) * 1_000_000
}

func (sb reported) possible(u link.Usage) bool {
	// Twice the size and 1 GiB leave room for the machine around the guest.
	maxMemKB := 2*sb.memMiB<<10 + 1<<20
	maxNet := (u.IntervalS + catchUp) * lineRate
	return min(u.CPUUS, u.MemPeakKB, u.RxBytes, u.TxBytes) >= 0 && u.IntervalS >= 1 && u.IntervalS <= maxInterval &&
		u.CPUUS <= sb.cpuLimit(u.IntervalS) && u.MemPeakKB <= maxMemKB && max(u.RxBytes, u.TxBytes) <= maxNet
}

// oldestRecord is the date from which records are taken. What is older than the
// retention would only be deleted again.
func oldestRecord(now time.Time, retentionDays int) time.Time {
	age := maxRecordAge
	if keep := time.Duration(retentionDays) * 24 * time.Hour; keep > 0 && keep < age {
		age = keep
	}
	return now.Add(-age)
}

// NodeReport handles POST /v1/node/report: usage and events, which the cell
// bills from and shows to tenants. Repeating a report changes nothing.
func (s *Server) NodeReport(w http.ResponseWriter, r *http.Request, n *Node) {
	now := time.Now()
	if n.OrgID != "" && !s.reportBytes.left(n.ID, now) {
		metrics.WriteRateLimited(w) // it keeps its records and sends them later
		return
	}
	body, e := readBody(w, r, messageLimit(n))
	if n.OrgID != "" {
		s.reportBytes.spend(n.ID, len(body))
	}
	var rep link.Report
	if e == nil {
		e = decode(body, &rep)
	}
	if e != nil {
		writeErr(w, e)
		return
	}
	reply, err := s.takeReport(r.Context(), n, rep, now)
	if err != nil {
		writeErr(w, s.storeErr("usage", fmt.Errorf("report of %s: %w", n.ID, err)))
		return
	}
	writeJSON(w, http.StatusOK, reply)
}

func (s *Server) takeReport(ctx context.Context, n *Node, rep link.Report, now time.Time) (reply link.ReportReply, err error) {
	books, ok := s.st.(store.ReportStore)
	if !ok {
		return reply, errors.New("this store cannot take reports")
	}
	dropped := map[string]int{}
	if over := len(rep.Usage) - maxReportUsage; over > 0 {
		dropped["too_many"] += over
		rep.Usage = rep.Usage[:maxReportUsage]
	}
	if over := len(rep.Events) - maxReportEvents; over > 0 {
		dropped["too_many"] += over
		rep.Events = rep.Events[:maxReportEvents]
	}

	// Whom a record is about comes from the cell's own books. A node cannot put
	// anything on the bill of a sandbox it does not have.
	asked := map[string]bool{}
	for _, u := range rep.Usage {
		asked[u.SandboxID] = true
	}
	for _, ev := range rep.Events {
		asked[ev.SandboxID] = true
	}
	var valid []string
	for id := range asked {
		if ids.ValidSandboxID(id) {
			valid = append(valid, id)
		}
	}
	sandboxes, err := s.reg.reportedSandboxes(ctx, n.ID, valid)
	if err != nil {
		return reply, err
	}
	for id := range asked {
		if _, ok := sandboxes[id]; !ok {
			reply.Unknown = append(reply.Unknown, id)
		}
	}

	latest := now.Add(maxFuture)
	limits := store.ReportLimits{Samples: maxHourSamples, Events: maxHourEvents, Seconds: 3600 + catchUp,
		NetBytes: (3600 + catchUp) * lineRate, CPUUS: map[string]int64{}}
	for id, sb := range sandboxes {
		limits.CPUUS[id] = sb.cpuLimit(3600)
	}

	var usage []store.UsageSample
	var through int64
	oldest := oldestRecord(now, s.cfg.Limits.RawUsageRetentionDays)
	for _, u := range rep.Usage {
		sb, ok := sandboxes[u.SandboxID]
		if !ok {
			continue
		}
		if u.IntervalS == 0 {
			u.IntervalS = store.DefaultSampleIntervalS // as the store does
		}
		at := time.UnixMilli(u.TSMillis)
		switch {
		case at.After(latest) || !sb.possible(u):
			dropped["impossible_usage"]++
			continue
		case at.Before(oldest):
			dropped["old_usage"]++
			continue
		}
		through = max(through, min(u.TSMillis, now.UnixMilli()))
		if !sb.lostAt.IsZero() && at.After(sb.lostAt) {
			// The tenant has been told that it is gone, and could not reach it.
			dropped["usage_after_loss"]++
			if u.Running {
				usageAfterLoss.Add(float64(u.IntervalS))
			}
			continue
		}
		usage = append(usage, store.UsageSample{SandboxID: u.SandboxID, TS: at, CPUUS: u.CPUUS, MemPeakKB: u.MemPeakKB,
			RxBytes: u.RxBytes, TxBytes: u.TxBytes, Running: u.Running, IntervalS: u.IntervalS})
	}

	var events []*store.Event
	oldest = oldestRecord(now, s.cfg.Limits.RetentionDays)
	for _, ev := range rep.Events {
		sb, ok := sandboxes[ev.SandboxID]
		if !ok {
			continue
		}
		at := time.UnixMilli(ev.TSMillis)
		switch {
		case !eventName.MatchString(ev.ID), !eventName.MatchString(ev.Type), len(ev.Data) > maxEventData, at.After(latest),
			// The first to use an id keeps it, so with this one a node could keep
			// another tenant from hearing of a loss.
			strings.HasPrefix(ev.ID, lostEventPrefix),
			len(ev.Data) > 0 && !json.Valid(ev.Data):
			dropped["bad_event"]++
			continue
		case at.Before(oldest):
			dropped["old_event"]++
			continue
		}
		events = append(events, &store.Event{ID: ev.ID, TS: at, OrgID: sb.orgID, ProjectID: sb.projectID,
			SandboxID: ev.SandboxID, Type: ev.Type, Data: ev.Data})
	}

	res, err := books.InsertReport(ctx, n.ID, usage, events, limits)
	if err != nil {
		return reply, err
	}
	// Nodes send the oldest records first. What the cell does not know the owner
	// of is still with the node.
	if through > 0 && len(reply.Unknown) == 0 {
		if err := s.reg.usageDelivered(ctx, n, through); err != nil {
			return reply, err
		}
	}
	dropped["hourly_usage_limit"] += res.SamplesOver
	dropped["hourly_event_limit"] += res.EventsOver
	s.noteDropped(n, dropped)
	s.noteLateUsage(ctx, n, sandboxes, res.Stored, now)
	return reply, nil
}

// noteDropped writes one line per report: a line per record would let a node
// fill the log instead of the database.
func (s *Server) noteDropped(n *Node, dropped map[string]int) {
	total := 0
	for reason, count := range dropped {
		if count == 0 {
			delete(dropped, reason)
			continue
		}
		total += count
		recordsDropped.WithLabelValues(reason).Add(float64(count))
	}
	if total > 0 {
		s.log.Error("records of a node were dropped", "node", n.ID, "count", total, "reasons", fmt.Sprint(dropped))
	}
}

// noteLateUsage makes usage visible that is not on the invoice of its month,
// because that one has been written. billing.FinalizeMonth charges it on the
// organisation's next invoice, as an adjustment, so nobody has to bill it by
// hand. A failed lookup only costs the note.
func (s *Server) noteLateUsage(ctx context.Context, n *Node, sandboxes map[string]reported, stored []store.UsageSample, now time.Time) {
	type bill struct {
		org   string
		month time.Time
	}
	this := monthOf(now)
	late := map[bill]int64{}
	for _, u := range stored {
		if month := monthOf(u.TS); u.Running && month.Before(this) {
			late[bill{sandboxes[u.SandboxID].orgID, month}] += u.IntervalS
		}
	}
	for b, seconds := range late {
		if _, err := s.st.GetInvoice(ctx, b.org, b.month); err != nil {
			continue // usually there is none yet
		}
		usageAfterInvoice.Add(float64(seconds))
		s.log.Warn("usage arrived after its month was invoiced; the next invoice charges it as an adjustment", "node", n.ID, "org", b.org,
			"month", b.month.Format("2006-01"), "running_seconds", seconds)
	}
}

func monthOf(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

func (r *Registry) usageDelivered(ctx context.Context, n *Node, through int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE nodes SET usage_through = $3 WHERE id = $1 AND credential_epoch = $2 AND usage_through < $3`,
		n.ID, n.Epoch, through)
	return err
}

// UsageOutstanding returns the nodes that may still have usage of [from, to)
// which the cell has not got, each with the organisations it may be of: those
// with a sandbox there in that time. What a sandbox used after it was lost is
// not billed, so one that was lost before has none.
func (s *Server) UsageOutstanding(ctx context.Context, from, to time.Time) (map[string][]string, error) {
	type pair struct{ node, org string }
	rows, err := s.reg.db.QueryContext(ctx, `SELECT DISTINCT n.id, p.org_id FROM nodes n JOIN placements p ON p.node_id = n.id
WHERE n.status <> 'removed' AND n.usage_through < $2 AND p.placed_at < $2
 AND (p.state <> 'destroyed' OR p.updated_at >= $1) AND (p.lost_at = 0 OR p.lost_at >= $1)
ORDER BY n.id, p.org_id`, from.UnixMilli(), to.UnixMilli())
	pairs, err := collect(rows, err, func(row scanner) (pair, error) {
		var p pair
		err := row.Scan(&p.node, &p.org)
		return p, err
	})
	if err != nil {
		return nil, err
	}
	out := map[string][]string{}
	for _, p := range pairs {
		out[p.node] = append(out[p.node], p.org)
	}
	return out, nil
}

// byteBudget limits what each node may send. A message is let in as long as
// anything is left, so that one that is larger than the rest still gets through.
type byteBudget struct {
	mu    sync.Mutex
	nodes map[string]*byteBucket // as many as there are enrolled machines
}

type byteBucket struct {
	bytes float64
	at    time.Time
}

func (b *byteBudget) left(id string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.nodes[id]
	if c == nil {
		if b.nodes == nil {
			b.nodes = map[string]*byteBucket{}
		}
		c = &byteBucket{bytes: reportBurst, at: now}
		b.nodes[id] = c
	}
	c.bytes = min(reportBurst, c.bytes+now.Sub(c.at).Seconds()*reportRate)
	c.at = now
	return c.bytes > 0
}

func (b *byteBudget) spend(id string, n int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nodes[id].bytes -= float64(n)
}
