package main

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/http"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/reconcile"
	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/version"
)

var lastHeartbeat = promauto.NewGauge(prometheus.GaugeOpts{
	Name: "substrate_node_cell_heartbeat_timestamp_seconds",
	Help: "When the cell last accepted a heartbeat of this node. Only set in mode node.",
})

const (
	usageBatch = 2000
	eventBatch = 500
	// giveUpAfter is how long records of a sandbox are offered that the cell does
	// not know. It takes over unknown sandboxes after 10 minutes.
	giveUpAfter = time.Hour
)

// shipFor is how long usage and events may go on being sent before the next
// heartbeat. After an outage there can be hours of them, and a node that sends no
// heartbeat meanwhile counts as down, and in the end as lost. Tests shorten it.
var shipFor = link.HeartbeatEvery

// reportToCell keeps the cell informed until ctx ends: heartbeats, usage and
// events. What the cell answers is applied at once.
func (n *node) reportToCell(ctx context.Context) {
	for {
		if err := n.heartbeat(ctx); err != nil && ctx.Err() == nil {
			n.log.Warn("heartbeat failed", "err", err.Error())
		}
		more, err := true, error(nil)
		for began := time.Now(); more && err == nil && time.Since(began) < shipFor; {
			more, err = n.shipBatch(ctx)
		}
		if err != nil && ctx.Err() == nil {
			n.log.Warn("usage and events not delivered; they are kept and sent again", "err", err.Error())
		}
		if err := n.cell.renewIfDue(ctx, time.Now()); err != nil && ctx.Err() == nil {
			n.log.Error("certificate not renewed; will retry", "err", err.Error())
		}
		// Jitter keeps a fleet that started together from reporting in step.
		wait := time.Duration(float64(link.HeartbeatEvery) * (0.9 + 0.2*rand.Float64()))
		if more && err == nil {
			wait = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (n *node) heartbeat(ctx context.Context) error {
	hb, err := n.describe(ctx)
	if err != nil {
		return err
	}
	var reply link.HeartbeatReply
	if err := n.cell.call(ctx, "/v1/node/heartbeat", hb, &reply); err != nil {
		return err
	}
	lastHeartbeat.SetToCurrentTime()
	return n.obey(ctx, hb, reply)
}

func (n *node) describe(ctx context.Context) (*link.Heartbeat, error) {
	hb := &link.Heartbeat{
		APIAddr: n.cfg.Node.AdvertiseAddr, Tier: n.sup.Tier(), Version: version.Version,
		MemTotalMiB: n.sup.SchedulableMiB(), MemAllocMiB: n.sup.ReservedMiB(), MemAvailableMiB: -1,
		LiveSandboxes: n.sup.LiveCount(),
	}
	if mem, err := reconcile.ReadMemory(); err == nil {
		hb.MemAvailableMiB = mem.AvailableMiB
	}
	orgs, err := n.st.ListOrgs(ctx)
	if err != nil {
		return nil, err
	}
	for _, o := range orgs {
		hb.Orgs = append(hb.Orgs, o.ID)
	}
	images, err := n.st.ListImages(ctx)
	if err != nil {
		return nil, err
	}
	for _, img := range images {
		hb.Images = append(hb.Images, img.Name)
	}
	if hb.Templates, err = n.st.DistinctTemplateIDs(ctx); err != nil {
		return nil, err
	}
	// Without a complete list the cell would take what is missing for destroyed,
	// so a failed read fails the heartbeat.
	if hb.Sandboxes, err = inventory(ctx, n.st); err != nil {
		return nil, err
	}
	through, err := n.usageThrough(ctx)
	if err != nil {
		return nil, err
	}
	hb.UsageThrough = through.UnixMilli()
	return hb, nil
}

// usageThrough returns a time up to which the cell has all usage of this node.
// Invoices wait for it, also when there has been no sandbox to report on.
func (n *node) usageThrough(ctx context.Context) (time.Time, error) {
	box, ok := n.st.(store.Outbox)
	if !ok {
		return time.Time{}, errNoOutbox
	}
	// The sampler first: a sample it hands over in between is then seen in the
	// store, not missed in both.
	through := n.usage.StoredThrough()
	unsent, err := box.UnshippedUsage(ctx, 1)
	if err != nil {
		return time.Time{}, err
	}
	if len(unsent) > 0 && !unsent[0].TS.After(through) {
		through = unsent[0].TS.Add(-time.Millisecond)
	}
	return through, nil
}

var errNoOutbox = errors.New("this store cannot hand over usage")

const inventoryPage = 1000

func inventory(ctx context.Context, st store.Store) ([]link.Sandbox, error) {
	out := []link.Sandbox{}
	f := store.SandboxFilter{ExcludeDestroyed: true, Limit: inventoryPage}
	for {
		page, err := st.ListSandboxes(ctx, f)
		if err != nil {
			return nil, err
		}
		for _, sb := range page {
			out = append(out, link.Sandbox{
				ID: sb.ID, OrgID: sb.OrgID, ProjectID: sb.ProjectID, TemplateID: sb.TemplateID, ExternalUserID: sb.ExternalUserID,
				State: string(sb.State), Error: sb.Error, MemMiB: sb.MemMiB, VCPUs: sb.VCPUs,
				TTLIdleSecs: sb.TTLIdleSecs, TTLAbsoluteSecs: sb.TTLAbsoluteSecs, CreatedAt: sb.CreatedAt,
				Spec: link.Fingerprint(sb.ProjectID, sb.TemplateID, sb.ExternalUserID, sb.MemMiB, sb.VCPUs, sb.Env),
			})
		}
		if len(page) < inventoryPage {
			return out, nil
		}
		last := page[len(page)-1]
		cursor := store.NewCursor(last.CreatedAt, last.ID)
		f.Cursor = &cursor
	}
}

// obey applies what the cell decided.
func (n *node) obey(ctx context.Context, hb *link.Heartbeat, reply link.HeartbeatReply) error {
	var errs []error
	destroying := store.StateDestroying
	for _, id := range reply.Destroy {
		err := n.st.TransitionSandbox(ctx, id, nil, store.SandboxPatch{State: &destroying})
		if errors.Is(err, store.ErrDestroyed) || errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		n.log.Info("destroying a sandbox on the cell's order", "sandbox", id)
		if n.gw != nil {
			n.gw.InvalidateSandbox(id)
		}
		// The reconciler does the rest.
	}
	for _, id := range hb.Orgs {
		reason, suspended := reply.Suspended[id]
		org, err := n.st.GetOrg(ctx, id)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		switch {
		case suspended && org.SuspendedAt == nil:
			n.log.Info("suspending an organisation on the cell's order", "org", id)
			errs = append(errs, n.suspendOrg(ctx, id, reason))
		case !suspended && org.SuspendedAt != nil:
			n.log.Info("the cell lifted the suspension of an organisation", "org", id)
			if err := n.st.SetOrgSuspended(ctx, id, false, ""); err != nil {
				errs = append(errs, err)
				continue
			}
			n.api.OrgSuspensionChanged(ctx, id)
		}
	}
	return errors.Join(errs...)
}

// shipRecords sends everything that the cell has not got yet.
func (n *node) shipRecords(ctx context.Context) error {
	for {
		if more, err := n.shipBatch(ctx); err != nil || !more {
			return err
		}
	}
}

// shipBatch sends some of what the cell bills from, and reports whether there may
// be more. A record counts as sent only once the cell has confirmed it, and
// sending it twice does no harm.
func (n *node) shipBatch(ctx context.Context) (more bool, err error) {
	box, ok := n.st.(store.Outbox)
	if !ok {
		return false, errNoOutbox
	}
	usage, err := box.UnshippedUsage(ctx, usageBatch)
	if err != nil {
		return false, err
	}
	events, err := box.UnshippedEvents(ctx, eventBatch)
	if err != nil {
		return false, err
	}
	if len(usage) == 0 && len(events) == 0 {
		return false, nil
	}
	var rep link.Report
	for _, u := range usage {
		rep.Usage = append(rep.Usage, link.Usage{SandboxID: u.SandboxID, TSMillis: u.TS.UnixMilli(), CPUUS: u.CPUUS,
			MemPeakKB: u.MemPeakKB, RxBytes: u.RxBytes, TxBytes: u.TxBytes, Running: u.Running, IntervalS: u.IntervalS})
	}
	for _, e := range events {
		if forCell(e) {
			rep.Events = append(rep.Events, link.Event{ID: e.ID, TSMillis: e.TS.UnixMilli(), SandboxID: e.SandboxID, Type: e.Type, Data: e.Data})
		}
	}
	var reply link.ReportReply
	if err := n.cell.call(ctx, "/v1/node/report", rep, &reply); err != nil {
		return false, err
	}

	unknown := map[string]bool{}
	for _, id := range reply.Unknown {
		unknown[id] = true
	}
	old := time.Now().Add(-giveUpAfter)
	var sentUsage []store.UsageSample
	for _, u := range usage {
		if !unknown[u.SandboxID] || u.TS.Before(old) {
			sentUsage = append(sentUsage, u)
		}
	}
	var sentEvents []string
	for _, e := range events {
		if !forCell(e) || !unknown[e.SandboxID] || e.TS.Before(old) {
			sentEvents = append(sentEvents, e.ID)
		}
	}
	if err := errors.Join(box.MarkUsageShipped(ctx, sentUsage), box.MarkEventsShipped(ctx, sentEvents)); err != nil {
		return false, err
	}
	full := len(usage) == usageBatch || len(events) == eventBatch
	return full && len(sentUsage)+len(sentEvents) > 0, nil
}

// forCell leaves out diagnostics, and events that are about no sandbox.
func forCell(e *store.Event) bool {
	return e.SandboxID != "" && !strings.HasPrefix(e.Type, "stage.") && !strings.Contains(e.Type, ".stage.")
}

// cellHandler puts the cell's own checks in front of the API: whoever speaks in
// the cell's name must show its certificate, and previews that the cell's
// gateway passes on go to this node's gateway.
func (n *node) cellHandler(api http.Handler) http.Handler {
	var previews http.Handler
	if n.gw != nil {
		previews = n.gatewayHandler()
	}
	return n.cell.guard(api, previews)
}
