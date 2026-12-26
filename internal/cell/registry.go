// Package cell implements the hosted control plane (plan §5.4–5.6): nodes join
// it, it decides on which of them a sandbox runs, and it passes tenant requests
// on to them.
//
//	registry.go    nodes and where each sandbox is, in Postgres
//	enroll.go      enrolment tokens and node credentials
//	schedule.go    capacity: choosing a node and reserving room on it
//	server.go      errors, authentication, idempotency
//	create.go      creating a sandbox exactly once
//	templates.go   templates, which belong to the cell
//	proxy.go       requests about existing sandboxes
//	preview.go     preview URLs
//	nodeplane.go   what nodes call: enrol, renew, heartbeat
//	report.go      usage and events that nodes report
//	lifecycle.go   dead nodes, and the sandboxes that were on them
//	admin.go       the operator's view of the fleet
package cell

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

// States of a placement beyond those a node reports for its sandboxes
// (creating, running, paused, archived, error).
const (
	// StateReserved: a node was chosen and the memory is set aside, but the node
	// has not confirmed the sandbox. The id is provisional.
	StateReserved = "reserved"
	// StateLost: the node died, or was removed, with the sandbox on it.
	StateLost       = "lost"
	StateDestroying = string(store.StateDestroying)
	StateDestroyed  = string(store.StateDestroyed)
)

// The states a tenant's quota counts, and those that hold memory on the node.
// The latter must match CreateSandboxWithinLimits, by which the node admits.
const (
	liveStates   = `('reserved','creating','running','paused','archived','error')`
	memoryStates = `('reserved','creating','running','destroying')`
)

// Node states. A node that is merely silent stays active; see Node.Silent.
const (
	NodeActive  = "active"
	NodeLost    = "lost"
	NodeRemoved = "removed"
)

const (
	// staleAfter takes a node out of scheduling: it missed two heartbeats.
	staleAfter = 45 * time.Second
	// downAfter makes requests for its sandboxes fail at once.
	downAfter = 60 * time.Second
)

// Registry holds the nodes and placements. Its tables are created by the store's
// migrations.
type Registry struct{ db *sql.DB }

func NewRegistry(db *sql.DB) *Registry { return &Registry{db: db} }

type Node struct {
	ID      string `json:"id"`
	OrgID   string `json:"org_id,omitempty"`
	Name    string `json:"name"`
	Region  string `json:"region"`
	Tier    string `json:"tier"`
	BYO     bool   `json:"byo"`
	Status  string `json:"status"`
	Version string `json:"version"`
	APIAddr string `json:"-"`
	// Epoch is that of the node's credentials.
	Epoch           int64     `json:"-"`
	MemTotalMiB     int       `json:"mem_total_mib"`
	MemAllocMiB     int       `json:"mem_alloc_mib"`
	MemAvailableMiB int       `json:"mem_available_mib"`
	LiveSandboxes   int       `json:"live_sandboxes"`
	SnapshotCache   []string  `json:"snapshot_cache"`
	Images          []string  `json:"images"`
	Draining        bool      `json:"draining"`
	EnrolledAt      time.Time `json:"enrolled_at"`
	LastHeartbeat   time.Time `json:"last_heartbeat"`
}

// Silent reports whether the node has not been heard of for d.
func (n *Node) Silent(now time.Time, d time.Duration) bool { return now.Sub(n.LastHeartbeat) > d }

const nodeCols = nodeColsHead + `snapshot_cache, images` + nodeColsTail

// nodeColsBrief leaves both lists empty. They can be long, and a node writes
// them itself.
const nodeColsBrief = nodeColsHead + `'[]', '[]'` + nodeColsTail

const (
	nodeColsHead = `id, org_id, name, region, tier, byo, status, version, api_addr, credential_epoch,
 mem_total_mib, mem_alloc_mib, mem_available_mib, live_sandboxes, `
	nodeColsTail = `, draining, enrolled_at, last_heartbeat_ms`
)

type scanner interface{ Scan(...any) error }

func scanNode(row scanner, more ...any) (*Node, error) {
	var n Node
	var byo, draining int
	var cache, images string
	var enrolled, heartbeat int64
	err := row.Scan(append([]any{&n.ID, &n.OrgID, &n.Name, &n.Region, &n.Tier, &byo, &n.Status, &n.Version, &n.APIAddr, &n.Epoch,
		&n.MemTotalMiB, &n.MemAllocMiB, &n.MemAvailableMiB, &n.LiveSandboxes, &cache, &images, &draining, &enrolled, &heartbeat}, more...)...)
	if err != nil {
		return nil, notFound(err)
	}
	if err := errors.Join(json.Unmarshal([]byte(cache), &n.SnapshotCache), json.Unmarshal([]byte(images), &n.Images)); err != nil {
		return nil, fmt.Errorf("node %s: %w", n.ID, err)
	}
	n.BYO, n.Draining = byo == 1, draining == 1
	n.EnrolledAt, n.LastHeartbeat = time.UnixMilli(enrolled), time.UnixMilli(heartbeat)
	return &n, nil
}

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}

// Node returns store.ErrNotFound for an unknown id.
func (r *Registry) Node(ctx context.Context, id string) (*Node, error) {
	return scanNode(r.db.QueryRowContext(ctx, `SELECT `+nodeCols+` FROM nodes WHERE id = $1`, id))
}

// Nodes lists every node that has not been removed.
func (r *Registry) Nodes(ctx context.Context) ([]*Node, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+nodeCols+` FROM nodes WHERE status <> 'removed' ORDER BY id`)
	return collect(rows, err, func(row scanner) (*Node, error) { return scanNode(row) })
}

// nodesBrief is Nodes without the templates and images on each.
func (r *Registry) nodesBrief(ctx context.Context) ([]*Node, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+nodeColsBrief+` FROM nodes WHERE status <> 'removed' ORDER BY id`)
	return collect(rows, err, func(row scanner) (*Node, error) { return scanNode(row) })
}

func (r *Registry) SetDraining(ctx context.Context, id string, draining bool) error {
	return r.updateOne(ctx, `UPDATE nodes SET draining = $2 WHERE id = $1 AND status <> 'removed'`, id, boolInt(draining))
}

func (r *Registry) updateOne(ctx context.Context, q string, args ...any) error {
	res, err := r.db.ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return err
	}
	return store.ErrNotFound
}

// Placement says where a sandbox is and whose it is.
type Placement struct {
	SandboxID      string
	NodeID         string
	OrgID          string
	ProjectID      string
	ExternalUserID string
	MemMiB         int
	State          string
	PlacedAt       time.Time

	// How the sandbox came to be. IdemKey names the create request, ReqHash is
	// what it asked for, and Spec is how its sandbox can be recognised on the node.
	IdemKey string
	ReqHash string
	Spec    string
}

const placementCols = `sandbox_id, node_id, org_id, project_id, external_user_id, mem_mib, state, placed_at, idem_key, req_hash, spec`

func scanPlacement(row scanner) (*Placement, error) {
	var p Placement
	var placed int64
	err := row.Scan(&p.SandboxID, &p.NodeID, &p.OrgID, &p.ProjectID, &p.ExternalUserID, &p.MemMiB, &p.State, &placed,
		&p.IdemKey, &p.ReqHash, &p.Spec)
	p.PlacedAt = time.UnixMilli(placed)
	return &p, notFound(err)
}

// Placement returns store.ErrNotFound if the sandbox is not known.
func (r *Registry) Placement(ctx context.Context, sandboxID string) (*Placement, error) {
	return scanPlacement(r.db.QueryRowContext(ctx, `SELECT `+placementCols+` FROM placements WHERE sandbox_id = $1`, sandboxID))
}

func (r *Registry) placementByKey(ctx context.Context, idemKey string) (*Placement, error) {
	return scanPlacement(r.db.QueryRowContext(ctx, `SELECT `+placementCols+` FROM placements WHERE idem_key = $1`, idemKey))
}

// nodePlacements lists what the cell believes to be on a node, or to have been.
func (r *Registry) nodePlacements(ctx context.Context, nodeID string) ([]*Placement, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+placementCols+` FROM placements WHERE node_id = $1 AND state <> 'destroyed'`, nodeID)
	return collect(rows, err, scanPlacement)
}

// unclaimed lists, by node, the sandboxes of an old cell that have no project.
func (r *Registry) unclaimed(ctx context.Context) (map[string][]string, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT node_id, sandbox_id FROM placements
WHERE project_id = '' AND state NOT IN ('destroyed', 'lost') ORDER BY sandbox_id LIMIT 1000`)
	out := map[string][]string{}
	_, err = collect(rows, err, func(row scanner) (struct{}, error) {
		var node, sandbox string
		err := row.Scan(&node, &sandbox)
		out[node] = append(out[node], sandbox)
		return struct{}{}, err
	})
	return out, err
}

// SetPlacementState leaves a placement alone that is destroyed or lost: both are
// final.
func (r *Registry) SetPlacementState(ctx context.Context, sandboxID, state string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE placements SET state = $2, updated_at = $3
WHERE sandbox_id = $1 AND state NOT IN ('destroyed', 'lost')`, sandboxID, state, time.Now().UnixMilli())
	return err
}

// confirmDestroyed ends a placement whose sandbox is no longer on its node,
// including one that had been declared lost.
func (r *Registry) confirmDestroyed(ctx context.Context, sandboxID string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE placements SET state = 'destroyed', updated_at = $2 WHERE sandbox_id = $1`,
		sandboxID, time.Now().UnixMilli())
	return err
}

// dropReservation gives the memory back. It cannot touch a confirmed sandbox.
func (r *Registry) dropReservation(ctx context.Context, reservationID string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM placements WHERE sandbox_id = $1 AND state IN ('reserved', 'lost')`, reservationID)
	return err
}

// forgetKey lets an idempotency key be used for a new sandbox.
func (r *Registry) forgetKey(ctx context.Context, idemKey string) error {
	_, err := r.db.ExecContext(ctx, `UPDATE placements SET idem_key = '' WHERE idem_key = $1`, idemKey)
	return err
}

// confirm replaces a reservation by the sandbox that came of it. The row of an
// already known sandbox must agree on node and tenant.
func (r *Registry) confirm(ctx context.Context, reservationID string, p Placement) error {
	return r.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM placements WHERE sandbox_id = $1`, reservationID); err != nil {
			return err
		}
		now := time.Now().UnixMilli()
		res, err := tx.ExecContext(ctx, `INSERT INTO placements (`+placementCols+`, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
ON CONFLICT (sandbox_id) DO UPDATE SET idem_key = excluded.idem_key, req_hash = excluded.req_hash
WHERE placements.node_id = excluded.node_id AND placements.org_id = excluded.org_id AND placements.project_id = excluded.project_id`,
			p.SandboxID, p.NodeID, p.OrgID, p.ProjectID, p.ExternalUserID, p.MemMiB, p.State, p.PlacedAt.UnixMilli(),
			p.IdemKey, p.ReqHash, p.Spec, now)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 1 {
			return err
		}
		return fmt.Errorf("sandbox %s is already placed for somebody else", p.SandboxID)
	})
}

// RecordExec remembers which sandbox an exec belongs to: requests about it name
// only the exec.
func (r *Registry) RecordExec(ctx context.Context, execID, sandboxID string) error {
	_, err := r.db.ExecContext(ctx, `INSERT INTO exec_placements (exec_id, sandbox_id, created_at) VALUES ($1, $2, $3)
ON CONFLICT (exec_id) DO NOTHING`, execID, sandboxID, time.Now().UnixMilli())
	return err
}

func (r *Registry) ExecSandbox(ctx context.Context, execID string) (sandboxID string, err error) {
	err = r.db.QueryRowContext(ctx, `SELECT sandbox_id FROM exec_placements WHERE exec_id = $1`, execID).Scan(&sandboxID)
	return sandboxID, notFound(err)
}

// Prune forgets sandboxes that ended before cutoff, their execs, and enrolment
// tokens that expired before it.
func (r *Registry) Prune(ctx context.Context, cutoff time.Time) (int64, error) {
	var total int64
	for _, q := range []string{
		`DELETE FROM exec_placements WHERE created_at < $1 AND NOT EXISTS (
			SELECT 1 FROM placements p WHERE p.sandbox_id = exec_placements.sandbox_id AND p.state NOT IN ('destroyed', 'lost'))`,
		// A lost sandbox stays listed until its node has destroyed it or is removed.
		`DELETE FROM placements WHERE updated_at < $1 AND (state = 'destroyed' OR state = 'lost' AND NOT EXISTS (
			SELECT 1 FROM nodes n WHERE n.id = placements.node_id AND n.status <> 'removed'))`,
		`DELETE FROM enroll_tokens WHERE expires_at < $1`,
	} {
		n, err := r.prune(ctx, q, cutoff)
		if err != nil {
			return total, err
		}
		total += n
	}
	// Kept for as long as a node may still add to the hour.
	if keep := time.Now().Add(-maxRecordAge - time.Hour); keep.Before(cutoff) {
		cutoff = keep
	}
	n, err := r.prune(ctx, `DELETE FROM report_hours WHERE hour < $1`, cutoff)
	return total + n, err
}

func (r *Registry) prune(ctx context.Context, q string, cutoff time.Time) (int64, error) {
	res, err := r.db.ExecContext(ctx, q, cutoff.UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (r *Registry) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func collect[T any](rows *sql.Rows, err error, scan func(scanner) (T, error)) ([]T, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func jsonList(v []string) string {
	b, err := json.Marshal(slices.Concat([]string{}, v)) // [] rather than null
	if err != nil {
		panic(err) // strings always encode
	}
	return string(b)
}

func jsonString(v string) string {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err) // strings always encode
	}
	return string(b)
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
