package cell

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/store"
)

var (
	// ErrBadToken covers unknown, expired and used tokens alike.
	ErrBadToken = errors.New("the enrolment token is not valid: it is unknown, expired or already used")
	// ErrNodeTaken refuses to hand an existing node's identity to a machine that
	// only claims it.
	ErrNodeTaken = errors.New("this node id is taken; to replace the machine, use a token issued for this node id")
	ErrTokenNode = errors.New("the enrolment token was issued for a different node id")
	// ErrOwnerChange keeps a node, and the sandboxes on it, with its owner.
	ErrOwnerChange = errors.New("the node belongs to a different owner than the token; remove it and enrol under a new id")
)

// EnrollToken lets one machine join. The token itself is shown once and stored
// only as a hash.
type EnrollToken struct {
	ID string `json:"id"`
	// OrgID owns the machine, which then only runs that organisation's
	// sandboxes. Empty means a node of the operator's shared fleet.
	OrgID string `json:"org_id,omitempty"`
	// NodeID, when set, is the only id the token can be used for. It is required
	// to replace the credentials of an existing node.
	NodeID    string    `json:"node_id,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	UsedAt    time.Time `json:"used_at,omitzero"`
	UsedBy    string    `json:"used_by,omitempty"`
	usedKey   string
	// usedEpoch is the credential epoch that the token produced.
	usedEpoch int64
}

const tokenCols = `id, org_id, node_id, created_at, expires_at, used_at, used_by, used_key, used_epoch`

func scanToken(row scanner) (*EnrollToken, error) {
	var t EnrollToken
	var created, expires, used int64
	err := row.Scan(&t.ID, &t.OrgID, &t.NodeID, &created, &expires, &used, &t.UsedBy, &t.usedKey, &t.usedEpoch)
	t.CreatedAt, t.ExpiresAt = time.UnixMilli(created), time.UnixMilli(expires)
	if used > 0 {
		t.UsedAt = time.UnixMilli(used)
	}
	return &t, notFound(err)
}

// CreateToken returns the token's secret, which cannot be read again.
func (r *Registry) CreateToken(ctx context.Context, orgID, nodeID string, ttl time.Duration) (*EnrollToken, string, error) {
	secret, err := auth.NewAPIKey("et")
	if err != nil {
		return nil, "", err
	}
	now := time.Now()
	t := &EnrollToken{ID: ids.New("etk"), OrgID: orgID, NodeID: nodeID, CreatedAt: now, ExpiresAt: now.Add(ttl)}
	_, err = r.db.ExecContext(ctx, `INSERT INTO enroll_tokens (id, token_hash, org_id, node_id, created_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6)`, t.ID, auth.HashKey(secret), t.OrgID, t.NodeID, now.UnixMilli(), t.ExpiresAt.UnixMilli())
	return t, secret, err
}

func (r *Registry) Tokens(ctx context.Context) ([]*EnrollToken, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT `+tokenCols+` FROM enroll_tokens ORDER BY created_at DESC, id LIMIT 500`)
	return collect(rows, err, scanToken)
}

func (r *Registry) DeleteToken(ctx context.Context, id string) error {
	return r.updateOne(ctx, `DELETE FROM enroll_tokens WHERE id = $1`, id)
}

// Machine is what a machine says about itself when it joins.
type Machine struct {
	NodeID, Name, Region, Tier, APIAddr, Version string
	// KeyHash identifies the machine's private key.
	KeyHash string
}

// repeatWindow is how long a machine may repeat an enrolment whose answer it
// did not get. It must show the same key.
const repeatWindow = time.Hour

// usable reports whether the token admits the machine, and whether it already has.
func (t *EnrollToken) usable(m Machine, now time.Time) (repeat bool, err error) {
	switch {
	case !t.UsedAt.IsZero():
		if t.UsedBy != m.NodeID || t.usedKey != m.KeyHash || now.Sub(t.UsedAt) > repeatWindow {
			return false, ErrBadToken
		}
		return true, nil
	case !now.Before(t.ExpiresAt):
		return false, ErrBadToken
	case t.NodeID != "" && t.NodeID != m.NodeID:
		return false, ErrTokenNode
	}
	return false, nil
}

// CheckToken tells whether Enroll would accept the token, without using it up.
func (r *Registry) CheckToken(ctx context.Context, secret string, m Machine) error {
	t, err := tokenBySecret(ctx, r.db, secret, "")
	if err != nil {
		return err
	}
	repeat, err := t.usable(m, time.Now())
	if repeat {
		_, err = t.enrolled(ctx, r.db, "")
	}
	return err
}

// enrolled returns the node that the token was used for, as long as it has the
// credentials that the token produced. Otherwise the machine has been replaced
// or removed, and repeating its enrolment would hand it its successor's.
func (t *EnrollToken) enrolled(ctx context.Context, q rowQuerier, lock string) (*Node, error) {
	n, err := scanNode(q.QueryRowContext(ctx, `SELECT `+nodeCols+` FROM nodes WHERE id = $1`+lock, t.UsedBy))
	if errors.Is(err, store.ErrNotFound) || err == nil && (n.Status == NodeRemoved || n.Epoch != t.usedEpoch) {
		return nil, ErrBadToken
	}
	return n, err
}

type rowQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func tokenBySecret(ctx context.Context, q rowQuerier, secret, lock string) (*EnrollToken, error) {
	t, err := scanToken(q.QueryRowContext(ctx, `SELECT `+tokenCols+` FROM enroll_tokens WHERE token_hash = $1`+lock, auth.HashKey(secret)))
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrBadToken
	}
	return t, err
}

// Enroll uses up the token and gives the machine the node's identity. Whom the
// node belongs to comes from the token alone. Every enrolment raises the
// credential epoch, so a machine that is being replaced is locked out.
func (r *Registry) Enroll(ctx context.Context, secret string, m Machine) (*Node, error) {
	// Read inside the transaction: by the time it has ended, the node may already
	// have been given to another machine.
	var node *Node
	err := r.inTx(ctx, func(tx *sql.Tx) error {
		t, err := tokenBySecret(ctx, tx, secret, ` FOR UPDATE`)
		if err != nil {
			return err
		}
		now := time.Now()
		repeat, err := t.usable(m, now)
		if err != nil {
			return err
		}
		if repeat {
			node, err = t.enrolled(ctx, tx, ` FOR UPDATE`)
			return err
		}
		old, err := scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` FROM nodes WHERE id = $1 FOR UPDATE`, m.NodeID))
		switch {
		case errors.Is(err, store.ErrNotFound):
		case err != nil:
			return err
		case t.NodeID != m.NodeID:
			return ErrNodeTaken
		case old.OrgID != t.OrgID || old.BYO != (t.OrgID != ""):
			return ErrOwnerChange
		}
		// A plain insert would do for a new id. The upsert's epoch is what makes
		// the replaced machine's credentials worthless.
		if _, err := tx.ExecContext(ctx, `INSERT INTO nodes (id, org_id, byo, name, region, tier, api_addr, version, enrolled_at, last_heartbeat_ms)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 0)
ON CONFLICT (id) DO UPDATE SET name = excluded.name, region = excluded.region, tier = excluded.tier, api_addr = excluded.api_addr,
 version = excluded.version, enrolled_at = excluded.enrolled_at, status = 'active', draining = 0,
 credential_epoch = nodes.credential_epoch + 1`,
			m.NodeID, t.OrgID, boolInt(t.OrgID != ""), m.Name, m.Region, m.Tier, m.APIAddr, m.Version, now.UnixMilli()); err != nil {
			return err
		}
		if node, err = scanNode(tx.QueryRowContext(ctx, `SELECT `+nodeCols+` FROM nodes WHERE id = $1`, m.NodeID)); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `UPDATE enroll_tokens SET used_at = $2, used_by = $3, used_key = $4, used_epoch = $5 WHERE id = $1`,
			t.ID, now.UnixMilli(), m.NodeID, m.KeyHash, node.Epoch)
		return err
	})
	if err != nil {
		return nil, err
	}
	return node, nil
}

// validateNodeAddr checks where a node asks to be sent traffic. Metadata
// services and other link-local addresses are refused, and so are host names,
// which could point elsewhere later. Loopback and private addresses are fine:
// a cell and its nodes usually share a private network, and TLS makes sure that
// it is the node that answers.
func validateNodeAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" || port == "0" {
		return fmt.Errorf("%q is not host:port", addr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("%q is not an IP address", host)
	}
	if ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("%s cannot be the address of a node", ip)
	}
	return nil
}
