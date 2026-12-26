package store

import (
	"context"
	"fmt"
	"slices"
	"time"
)

// What noded needs besides the Store interface. These are functions and not
// methods of Store; they reach the database through Tx, which a wrapped Store
// passes on.

func init() {
	migrations = append(migrations, migration{
		id: 10, name: "creates that survive a crash",
		tables: `
-- Which sandbox a create with an Idempotency-Key made. Written with the sandbox,
-- so that a retry after a crash finds it. claim is a hash.
CREATE TABLE IF NOT EXISTS sandbox_claims (
  claim TEXT PRIMARY KEY, sandbox_id TEXT NOT NULL, created_at BIGINT NOT NULL);
`,
		indexes: `CREATE INDEX IF NOT EXISTS idx_sandbox_claims_created ON sandbox_claims(created_at);`,
	})
	// Other files may add steps of their own, in whatever order they are compiled.
	slices.SortFunc(migrations, func(a, b migration) int { return a.id - b.id })
}

func onSQL(ctx context.Context, st Store, fn func(*sqlStore) error) error {
	return st.Tx(ctx, func(tx Store) error {
		s, ok := tx.(*sqlStore)
		if !ok {
			return fmt.Errorf("store %T has no SQL transaction", tx)
		}
		return fn(s)
	})
}

// ---- creates that survive a crash ----

// ClaimSandbox records that the create identified by claim made sandboxID. Call
// it in the transaction that inserts the sandbox. ErrConflict means that the
// same create has already made another one that still exists.
func ClaimSandbox(ctx context.Context, tx Store, claim, sandboxID string, now time.Time) error {
	return onSQL(ctx, tx, func(s *sqlStore) error {
		// A key may be used again once its response would no longer be replayed.
		if _, err := s.exec(ctx, `DELETE FROM sandbox_claims WHERE created_at <= ?`, ms(now.Add(-IdempotencyReplayWindow))); err != nil {
			return err
		}
		n, err := s.execAffected(ctx, `INSERT INTO sandbox_claims (claim, sandbox_id, created_at) VALUES (?, ?, ?)
ON CONFLICT (claim) DO UPDATE SET sandbox_id = excluded.sandbox_id, created_at = excluded.created_at
WHERE NOT EXISTS (SELECT 1 FROM sandboxes s WHERE s.id = sandbox_claims.sandbox_id AND `+claimHolds+`)`,
			claim, sandboxID, ms(now))
		if err == nil && n == 0 {
			err = ErrConflict
		}
		return err
	})
}

// claimHolds: a sandbox on its way out does not answer a create.
const claimHolds = `s.state NOT IN ('destroying', 'destroyed') AND s.desired <> 'destroyed'`

// ClaimedSandbox returns the sandbox an earlier attempt of the same create made,
// or ErrNotFound.
func ClaimedSandbox(ctx context.Context, st Store, claim string, now time.Time) (sb *Sandbox, err error) {
	err = onSQL(ctx, st, func(s *sqlStore) error {
		var id string
		err := s.queryRow(ctx, `SELECT s.id FROM sandbox_claims c JOIN sandboxes s ON s.id = c.sandbox_id
WHERE c.claim = ? AND c.created_at > ? AND `+claimHolds, claim, ms(now.Add(-IdempotencyReplayWindow))).Scan(&id)
		if err != nil {
			return mapErr(err)
		}
		sb, err = s.GetSandbox(ctx, id)
		return err
	})
	return sb, err
}
