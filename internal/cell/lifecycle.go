package cell

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/substrate-sh/substrate/internal/cell/link"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/store"
)

var (
	heartbeatAge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "substrate_cell_node_heartbeat_age_seconds", Help: "Time since a node was last heard of.",
	}, []string{"node"})
	nodesByStatus = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "substrate_cell_nodes", Help: "Nodes by status: active, down, draining or lost.",
	}, []string{"status"})
	sandboxesLost = promauto.NewCounter(prometheus.CounterOpts{
		Name: "substrate_cell_sandboxes_lost_total", Help: "Sandboxes lost with their node.",
	})
	lossesWithheld = promauto.NewGauge(prometheus.GaugeOpts{
		Name: "substrate_cell_node_losses_withheld", Help: "Silent nodes that are not given up because too much of the fleet is silent, or was until just now.",
	})
)

const (
	// orphanAge is when a sandbox on a node that the cell knows nothing about is
	// taken over. It exists after the cell's database was restored from a backup;
	// destroying it would destroy a tenant's data.
	orphanAge = 10 * time.Minute
	// unconfirmedAge is when a create cannot be in flight any more, so that a
	// sandbox without a placement is not about to get one.
	unconfirmedAge = createBudget + 15*time.Second
	// clockSkew is what cell and node clocks may differ by.
	clockSkew = 15 * time.Second
)

// nodeStates are what a node may report. Any other value would escape the quota,
// which counts by state.
var nodeStates = []string{"creating", "running", "paused", "archived", "error", StateDestroying}

// reconcile compares what is on a node with what the cell believes, and returns
// the sandboxes that the node has to destroy.
func (s *Server) reconcile(ctx context.Context, n *Node, inventory []link.Sandbox, now time.Time) (destroy []string, err error) {
	placements, err := s.reg.nodePlacements(ctx, n.ID)
	if err != nil {
		return nil, err
	}
	known := make(map[string]*Placement, len(placements))
	for _, p := range placements {
		known[p.SandboxID] = p
	}
	present := make(map[string]bool, len(inventory))
	var strangers []link.Sandbox
	for _, sb := range inventory {
		present[sb.ID] = true
		if !ids.ValidSandboxID(sb.ID) || !slices.Contains(nodeStates, sb.State) {
			s.log.Error("a node reports a sandbox that makes no sense", "node", n.ID, "sandbox", sb.ID, "state", sb.State)
			continue
		}
		p := known[sb.ID]
		if p != nil && p.ProjectID == "" {
			s.warnUnclaimed(n, p)
		}
		switch {
		case p == nil:
			gone, err := s.reg.Placement(ctx, sb.ID)
			if errors.Is(err, store.ErrNotFound) {
				strangers = append(strangers, sb)
				continue
			}
			if err != nil {
				return nil, err
			}
			if gone.NodeID == n.ID { // recorded as destroyed
				destroy = append(destroy, sb.ID)
			} else {
				s.log.Error("a node reports a sandbox that is placed on another", "node", n.ID, "sandbox", sb.ID, "placed_on", gone.NodeID)
			}
		case p.State == StateLost || p.State == StateDestroying:
			destroy = append(destroy, sb.ID)
		case p.State != sb.State:
			// The placement goes last: while it differs, the next heartbeat repeats
			// this. The other way round a failure in between would never be noticed.
			if err := s.mirrorState(ctx, sb.ID, sb.State, sb.Error); err != nil {
				return nil, err
			}
			if err := s.reg.SetPlacementState(ctx, sb.ID, sb.State); err != nil {
				return nil, err
			}
		}
	}

	var unsettled []*Placement
	for _, p := range placements {
		switch {
		case !ids.ValidSandboxID(p.SandboxID):
			unsettled = append(unsettled, p)
		case present[p.SandboxID]:
		case p.State == StateLost, p.State == StateDestroying, now.Sub(p.PlacedAt) > settleAfter:
			// In this order for the same reason as above.
			if err := s.mirrorState(ctx, p.SandboxID, StateDestroyed, ""); err != nil {
				return nil, err
			}
			if err := s.reg.confirmDestroyed(ctx, p.SandboxID); err != nil {
				return nil, err
			}
		}
	}
	for _, p := range unsettled {
		if p.State == StateReserved && now.Sub(p.PlacedAt) < settleAfter {
			continue // a retry may still be under way
		}
		var doomed string
		if strangers, doomed, err = s.settle(ctx, n, p, strangers, now); err != nil {
			return nil, err
		}
		if doomed != "" {
			destroy = append(destroy, doomed)
		}
	}
	for _, sb := range strangers {
		if now.Sub(sb.CreatedAt) > orphanAge {
			s.adoptStranger(ctx, n, sb)
		}
	}
	return destroy, nil
}

// warnUnclaimed tells the operator, once per process, about a sandbox from a
// cell that did not record projects yet. No tenant can reach it, and what its
// node says about its owner is not the truth either: old cells created
// everything there under one key. AdminListNodes lists them too.
func (s *Server) warnUnclaimed(n *Node, p *Placement) {
	if _, told := s.unclaimed.LoadOrStore(p.SandboxID, true); told {
		return
	}
	s.log.Error("a sandbox from before the upgrade runs without a project: it is neither listed nor billed, and project keys cannot reach it",
		"node", n.ID, "sandbox", p.SandboxID, "org", p.OrgID,
		"fix", "see 'Upgrading a fleet' in docs/CELL.md; it ends when the node is removed with --force and enrolled again")
}

// settle finds out what became of a create that was never confirmed. It returns
// the strangers that are left, and a sandbox to destroy, if any.
func (s *Server) settle(ctx context.Context, n *Node, p *Placement, strangers []link.Sandbox, now time.Time) (rest []link.Sandbox, destroy string, err error) {
	i := slices.IndexFunc(strangers, func(sb link.Sandbox) bool {
		return sb.Spec == p.Spec && sb.OrgID == p.OrgID && sb.ProjectID == p.ProjectID &&
			sb.CreatedAt.After(p.PlacedAt.Add(-clockSkew)) && sb.CreatedAt.Before(p.PlacedAt.Add(settleAfter))
	})
	if i < 0 {
		s.log.Info("an unconfirmed create had no effect", "node", n.ID, "reservation", p.SandboxID)
		return strangers, "", s.reg.dropReservation(ctx, p.SandboxID)
	}
	sb := strangers[i]
	if now.Sub(sb.CreatedAt) < unconfirmedAge {
		return strangers, "", nil // it may belong to an identical create that is under way
	}
	rest = slices.Delete(slices.Clone(strangers), i, i+1)
	if p.State == StateLost {
		// The client has been told, and may have created another one since.
		return rest, sb.ID, s.reg.dropReservation(ctx, p.SandboxID)
	}
	s.log.Info("recovered an unconfirmed create", "node", n.ID, "reservation", p.SandboxID, "sandbox", sb.ID)
	return rest, "", s.adopt(ctx, n, p, sb)
}

func (s *Server) adoptStranger(ctx context.Context, n *Node, sb link.Sandbox) {
	refuse := func(why string) {
		s.log.Error("a node has a sandbox that the cell cannot take over", "node", n.ID, "sandbox", sb.ID, "org", sb.OrgID, "why", why)
	}
	// A customer's machine may only speak for its owner.
	if n.OrgID != "" && n.OrgID != sb.OrgID {
		refuse("the machine belongs to another organisation")
		return
	}
	proj, err := s.st.GetProject(ctx, sb.ProjectID)
	if err != nil || proj.OrgID != sb.OrgID {
		refuse("no such project")
		return
	}
	if err := s.adopt(ctx, n, nil, sb); err != nil {
		refuse(err.Error())
		return
	}
	s.log.Warn("took over a sandbox that the cell had no record of", "node", n.ID, "sandbox", sb.ID, "org", sb.OrgID)
}

// mirrorState updates the cell's own row of a sandbox, from which listings and
// bills are made. The end of a sandbox is final, so later news are ignored.
func (s *Server) mirrorState(ctx context.Context, sandboxID, state, errText string) error {
	st := store.SandboxState(state)
	patch := store.SandboxPatch{State: &st}
	if errText != "" || state != StateDestroyed && state != StateDestroying {
		patch.Error = &errText
	}
	err := s.st.TransitionSandbox(ctx, sandboxID, nil, patch)
	if errors.Is(err, store.ErrDestroyed) || errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

// ---- nodes that stay silent ----

const (
	sweepEvery = 10 * time.Second
	// steadyFor is how long the loop must have run without trouble before it
	// believes that a silent node is at fault. After an outage of the cell or its
	// database every node looks silent.
	steadyFor = 2 * time.Minute
	// maxClockStep is how far the wall clock may move against the monotonic one
	// between two sweeps. Correcting a clock gradually stays far below it.
	maxClockStep = 5 * time.Second
	repairEvery  = time.Minute
)

// WatchNodes runs until ctx ends. Every replica of the cell may run it.
func (s *Server) WatchNodes(ctx context.Context) {
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	seen := outages{}
	for {
		if err := s.sweepNodes(ctx, time.Now(), seen); err != nil && ctx.Err() == nil {
			s.log.Error("node check failed", "err", err.Error())
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// sweepNodes is one round of WatchNodes, which keeps seen from one to the next.
func (s *Server) sweepNodes(ctx context.Context, now time.Time, seen outages) error {
	// Heartbeats carry wall clock times, so that is the clock to watch. Go's Sub
	// prefers the monotonic one, which stands still while the machine is
	// suspended and does not see the wall clock being set: Round strips it.
	wall := now.Round(0)
	passed := wall.Sub(s.lastSweep.Round(0))
	step := passed - now.Sub(s.lastSweep)
	if passed < 0 || passed > 3*sweepEvery || step.Abs() > maxClockStep || wall.Before(s.steadySince) {
		s.steadySince = wall
		// Their times may now lie in the future, where they would never expire.
		// Nobody is given up for steadyFor from here anyway.
		clear(seen)
	}
	s.lastSweep = now
	err := s.sweep(ctx, now, wall.Sub(s.steadySince) >= steadyFor, seen)
	if err != nil {
		s.steadySince = wall
	}
	return err
}

// silence counts nodes that the cell still counts on.
type silence struct{ active, silent int }

// most reports whether so many are silent at once that the cause is more likely
// something they share than the machines themselves.
func (c silence) most() bool { return c.silent > 1 && 2*c.silent > c.active }

// outages holds, by owner ("" being the operator), when most of the owner's
// machines, or all of the fleet, were last silent at once. Their silence is not
// held against them then, nor for steadyFor afterwards: when a network returns,
// the first nodes to report must not cost the others their sandboxes.
//
// Owners are judged apart, or a customer who turns off many machines would keep
// the dead nodes of everybody else from being noticed.
type outages map[string]time.Time

func (o outages) update(nodes []*Node, now time.Time) {
	var all silence
	owners := map[string]silence{}
	for _, n := range nodes {
		if n.Status != NodeActive {
			continue
		}
		c := owners[n.OrgID]
		all.active, c.active = all.active+1, c.active+1
		if n.Silent(now, downAfter) {
			all.silent, c.silent = all.silent+1, c.silent+1
		}
		owners[n.OrgID] = c
	}
	for owner, c := range owners {
		if all.silent > 1 && all.silent == all.active || c.most() {
			o[owner] = now
		}
	}
	// The outage may have ended just before this sweep, a whole sweepEvery after
	// it was last seen. The nodes are to have all of steadyFor from its end.
	maps.DeleteFunc(o, func(_ string, last time.Time) bool { return now.Sub(last) >= steadyFor+sweepEvery })
}

func (o outages) excuse(n *Node) bool {
	_, ok := o[n.OrgID]
	return ok
}

func (s *Server) sweep(ctx context.Context, now time.Time, steady bool, seen outages) error {
	nodes, err := s.reg.nodesBrief(ctx)
	if err != nil {
		return err
	}
	lostAfter := time.Duration(s.cfg.Cell.NodeLostAfterMins) * time.Minute
	count := map[string]int{"active": 0, "down": 0, "draining": 0, "lost": 0}
	heartbeatAge.Reset()
	now = now.Round(0) // compared with stored times only
	seen.update(nodes, now)
	var kept []string
	for _, n := range nodes {
		if n.LastHeartbeat.UnixMilli() > 0 {
			heartbeatAge.WithLabelValues(n.ID).Set(now.Sub(n.LastHeartbeat).Seconds())
		}
		switch {
		case n.Status == NodeLost:
			count["lost"]++
		case n.Silent(now, lostAfter) && now.Sub(n.EnrolledAt) > lostAfter && steady && seen.excuse(n):
			kept = append(kept, n.ID)
			count["down"]++
		case n.Silent(now, lostAfter) && now.Sub(n.EnrolledAt) > lostAfter && steady:
			if err := s.reg.endNode(ctx, n); err != nil {
				return err
			}
			s.log.Error("a node is lost with its sandboxes", "node", n.ID, "last_heartbeat", n.LastHeartbeat.UTC().Format(time.RFC3339))
			count["lost"]++
		case n.Silent(now, downAfter):
			count["down"]++
		case n.Draining:
			count["draining"]++
		default:
			count["active"]++
		}
	}
	for status, c := range count {
		nodesByStatus.WithLabelValues(status).Set(float64(c))
	}
	lossesWithheld.Set(float64(len(kept)))
	if len(kept) > 0 && !s.withholding {
		s.log.Error("most of the fleet is silent, or was until just now: no node is given up until others have been heard of for a while", "silent", kept,
			"fix", "check the network and the address the nodes reach the cell on; remove nodes that are really gone with 'subctl admin nodes remove --force'")
	}
	s.withholding = len(kept) > 0
	if now.Sub(s.lastRepair) >= repairEvery {
		if err := s.repairMirrors(ctx); err != nil {
			return err
		}
		s.lastRepair = now
	}
	return s.announceLosses(ctx)
}

// repairMirrors brings the sandboxes table in line with the placements. A crash
// between the two writes used to leave a destroyed sandbox listed as running
// for good. Lost placements are announceLosses' business.
func (s *Server) repairMirrors(ctx context.Context) error {
	type pair struct{ id, state string }
	rows, err := s.reg.db.QueryContext(ctx, `SELECT p.sandbox_id, p.state FROM placements p JOIN sandboxes sb ON sb.id = p.sandbox_id
WHERE p.state <> sb.state AND sb.state <> 'destroyed' AND p.state NOT IN ('lost', 'reserved') LIMIT 1000`)
	wrong, err := collect(rows, err, func(row scanner) (pair, error) {
		var p pair
		err := row.Scan(&p.id, &p.state)
		return p, err
	})
	if err != nil {
		return err
	}
	for _, p := range wrong {
		st := store.SandboxState(p.state)
		// Without touching the error text, which is not known here.
		err := s.st.TransitionSandbox(ctx, p.id, nil, store.SandboxPatch{State: &st})
		if err != nil && !errors.Is(err, store.ErrDestroyed) && !errors.Is(err, store.ErrNotFound) {
			return err
		}
	}
	return nil
}

// endNode gives up a silent node: everything on it is lost. Nothing happens if
// it has just been heard of again.
func (r *Registry) endNode(ctx context.Context, n *Node) error {
	return r.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE nodes SET status = 'lost' WHERE id = $1 AND status = 'active' AND last_heartbeat_ms = $2`,
			n.ID, n.LastHeartbeat.UnixMilli())
		if err != nil {
			return err
		}
		if c, err := res.RowsAffected(); err != nil || c == 0 {
			return err
		}
		return losePlacements(ctx, tx, n.ID)
	})
}

// removeNode returns store.ErrConflict if the node has sandboxes and force is
// not set. The row stays, for its credential epoch.
func (r *Registry) removeNode(ctx context.Context, n *Node, force bool) error {
	return r.inTx(ctx, func(tx *sql.Tx) error {
		// Keeps new sandboxes from being placed on it meanwhile.
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, placementLock); err != nil {
			return err
		}
		var used bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM placements WHERE node_id = $1 AND state NOT IN ('destroyed', 'lost'))`,
			n.ID).Scan(&used); err != nil {
			return err
		}
		if used && !force {
			return store.ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `UPDATE nodes SET status = 'removed' WHERE id = $1`, n.ID); err != nil {
			return err
		}
		return losePlacements(ctx, tx, n.ID)
	})
}

func losePlacements(ctx context.Context, tx *sql.Tx, nodeID string) error {
	_, err := tx.ExecContext(ctx, `UPDATE placements SET state = 'lost', updated_at = $2, lost_at = $2
WHERE node_id = $1 AND state NOT IN ('destroyed', 'lost')`, nodeID, time.Now().UnixMilli())
	return err
}

// lostEventPrefix starts the ids of the cell's own events. Nodes cannot use it.
const lostEventPrefix = "ev_lost_"

const lostText = "the sandbox was lost with the machine it ran on"

// announceLosses tells tenants about lost sandboxes. It works from what is not
// yet announced, so a crash half-way leaves nothing out.
func (s *Server) announceLosses(ctx context.Context) error {
	rows, err := s.reg.db.QueryContext(ctx, `SELECT p.sandbox_id, p.org_id, p.project_id FROM placements p
JOIN sandboxes sb ON sb.id = p.sandbox_id WHERE p.state = 'lost' AND sb.state <> 'destroyed' LIMIT 1000`)
	lost, err := collect(rows, err, func(row scanner) (*Placement, error) {
		var p Placement
		return &p, row.Scan(&p.SandboxID, &p.OrgID, &p.ProjectID)
	})
	if err != nil {
		return err
	}
	for _, p := range lost {
		// The fixed id makes a second announcement a no-op.
		err := s.st.AppendEvent(ctx, &store.Event{ID: lostEventPrefix + p.SandboxID, TS: time.Now(), OrgID: p.OrgID, ProjectID: p.ProjectID,
			SandboxID: p.SandboxID, Type: "lost", Data: []byte(`{"reason":"node_lost"}`)})
		if err != nil && !errors.Is(err, store.ErrConflict) {
			return err
		}
		if err := s.mirrorState(ctx, p.SandboxID, StateDestroyed, lostText); err != nil {
			return err
		}
		sandboxesLost.Inc()
	}
	return nil
}
