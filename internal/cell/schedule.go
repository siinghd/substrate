package cell

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/store"
)

// placementLock serialises reservations. The capacity of the fleet is one shared
// quantity, and a reservation takes a few milliseconds.
const placementLock int64 = 0x5355425354504c43

var ErrNoCapacity = errors.New("no node has room for the sandbox")

// Request is a sandbox that needs a node.
type Request struct {
	OrgID, ProjectID, ExternalUserID string
	Region, Tier, TemplateID, Image  string
	MemMiB                           int
	IdemKey, ReqHash, Spec           string
	// PerUser limits the live sandboxes of one end user; 0 means no limit.
	PerUser int
	// PerProject is the operator's ceiling for every project; 0 means none.
	PerProject int
	// Skip lists nodes that have already refused this sandbox.
	Skip []string
}

// Reserve chooses a node and sets the memory aside in one step, so that any
// number of parallel creates cannot promise the same memory twice. Errors:
// ErrNoCapacity, *store.QuotaError, store.ErrOrgSuspended.
func (r *Registry) Reserve(ctx context.Context, req Request) (*Placement, *Node, error) {
	var chosen *Node
	p := &Placement{
		SandboxID: ids.New("rsv"), OrgID: req.OrgID, ProjectID: req.ProjectID, ExternalUserID: req.ExternalUserID,
		MemMiB: req.MemMiB, State: StateReserved, IdemKey: req.IdemKey, ReqHash: req.ReqHash, Spec: req.Spec,
	}
	err := r.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, placementLock); err != nil {
			return err
		}
		if err := checkQuota(ctx, tx, req); err != nil {
			return err
		}
		// Everybody's creates wait for this query, so it reads only nodes that may
		// be chosen, and of their lists only whether they have what is wanted.
		now := time.Now()
		rows, err := tx.QueryContext(ctx, `SELECT `+nodeColsHead+listHas("snapshot_cache", "$5")+`, `+listHas("images", "$6")+nodeColsTail+`,
 (SELECT CAST(COALESCE(SUM(p.mem_mib), 0) AS BIGINT) FROM placements p WHERE p.node_id = nodes.id AND p.state IN `+memoryStates+`)
FROM nodes WHERE status = 'active' AND draining = 0 AND org_id IN ('', $1) AND tier = $2 AND ($3 = '' OR region = $3)
 AND last_heartbeat_ms >= $4`, req.OrgID, req.Tier, req.Region, now.Add(-staleAfter).UnixMilli(),
			jsonString(req.TemplateID), jsonString(req.Image))
		candidates, err := collect(rows, err, func(row scanner) (candidate, error) {
			var c candidate
			n, err := scanNode(row, &c.usedMiB)
			c.node = n
			return c, err
		})
		if err != nil {
			return err
		}
		if chosen = choose(candidates, req, now); chosen == nil {
			return ErrNoCapacity
		}
		p.NodeID, p.PlacedAt = chosen.ID, time.Now()
		_, err = tx.ExecContext(ctx, `INSERT INTO placements (`+placementCols+`, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $8)`,
			p.SandboxID, p.NodeID, p.OrgID, p.ProjectID, p.ExternalUserID, p.MemMiB, p.State, p.PlacedAt.UnixMilli(),
			p.IdemKey, p.ReqHash, p.Spec)
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return p, chosen, nil
}

// listHas is an SQL expression for a list column of nodes, reduced to the one
// entry in the parameter, or to nothing if the list does not have it. A quote
// inside an entry is escaped, so the text of one entry never matches in another.
func listHas(column, param string) string {
	return `CASE WHEN strpos(` + column + `, ` + param + `::text) > 0 THEN '[' || ` + param + `::text || ']' ELSE '[]' END`
}

func checkQuota(ctx context.Context, tx *sql.Tx, req Request) error {
	var suspendedAt int64
	var perProject int
	// The share lock keeps a suspension from committing before the reservation.
	err := tx.QueryRowContext(ctx, `SELECT o.suspended_at, p.max_sandboxes FROM orgs o JOIN projects p ON p.org_id = o.id
WHERE o.id = $1 AND p.id = $2 FOR SHARE`, req.OrgID, req.ProjectID).Scan(&suspendedAt, &perProject)
	if err != nil {
		return fmt.Errorf("project %s: %w", req.ProjectID, notFound(err))
	}
	if suspendedAt > 0 {
		return store.ErrOrgSuspended
	}
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM placements WHERE project_id = $1 AND state IN `+liveStates,
		req.ProjectID).Scan(&n); err != nil {
		return err
	}
	if limit := store.ProjectLimit(perProject, req.PerProject); limit > 0 && n >= limit {
		return &store.QuotaError{Scope: "project", Limit: limit}
	}
	if req.PerUser == 0 || req.ExternalUserID == "" {
		return nil
	}
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM placements WHERE project_id = $1 AND external_user_id = $2 AND state IN `+liveStates,
		req.ProjectID, req.ExternalUserID).Scan(&n); err != nil {
		return err
	}
	if n >= req.PerUser {
		return &store.QuotaError{Scope: "user", Limit: req.PerUser}
	}
	return nil
}

type candidate struct {
	node *Node
	// usedMiB is what placements hold, including those made since the last heartbeat.
	usedMiB int
}

// choose applies the hard rules and then prefers a node that has the template
// ready, and among equals the fullest one (plan §5.2).
func choose(candidates []candidate, req Request, now time.Time) *Node {
	var best *Node
	bestScore := 0.0
	for _, c := range candidates {
		n := c.node
		if !eligible(n, req.OrgID, req.Image, now) || n.Draining || n.Tier != req.Tier ||
			(req.Region != "" && n.Region != req.Region) || slices.Contains(req.Skip, n.ID) {
			continue
		}
		// The node may also run sandboxes that the cell does not know of yet.
		used := max(c.usedMiB, n.MemAllocMiB)
		if used+req.MemMiB > n.MemTotalMiB || (n.MemAvailableMiB >= 0 && n.MemAvailableMiB < req.MemMiB) {
			continue
		}
		score := 1 + 20*float64(used)/float64(n.MemTotalMiB)
		if slices.Contains(n.SnapshotCache, req.TemplateID) {
			score += 100
		}
		if score > bestScore {
			best, bestScore = n, score
		}
	}
	return best
}

// eligible reports whether the node may run sandboxes of the organisation at all.
func eligible(n *Node, orgID, image string, now time.Time) bool {
	switch {
	case n.Status != NodeActive || n.Silent(now, staleAfter):
		return false
	case n.BYO != (n.OrgID != ""):
		// A customer's machine without a known owner, from before nodes were bound
		// to one. It must not get anybody's sandboxes.
		return false
	case n.OrgID != "" && n.OrgID != orgID:
		return false
	}
	return image == "" || slices.Contains(n.Images, image)
}
