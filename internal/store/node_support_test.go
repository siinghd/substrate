package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestClaimSandbox: a create that crashed after inserting its row must find that
// row when it is retried, and must not get a second one.
func TestClaimSandbox(t *testing.T) { eachDialect(t, testClaimSandbox) }

func testClaimSandbox(t *testing.T, s Store) {
	ctx, now := context.Background(), time.Now()
	seedTenant(t, s, "org_1", "prj_1", 10)
	create := func(id, claim string, at time.Time) error {
		return s.Tx(ctx, func(tx Store) error {
			if err := tx.CreateSandbox(ctx, newSandbox("org_1", "prj_1", id)); err != nil {
				return err
			}
			return ClaimSandbox(ctx, tx, claim, id, at)
		})
	}

	if _, err := ClaimedSandbox(ctx, s, "c1", now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown claim: %v", err)
	}
	must(t, create("sb_1", "c1", now))
	must(t, create("sb_other", "c2", now))
	if sb, err := ClaimedSandbox(ctx, s, "c1", now); err != nil || sb.ID != "sb_1" {
		t.Fatalf("claimed: %+v %v", sb, err)
	}
	if err := create("sb_2", "c1", now); !errors.Is(err, ErrConflict) {
		t.Fatalf("same create twice: %v", err)
	}
	if _, err := s.GetSandbox(ctx, "sb_2"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the refused create left a row: %v", err)
	}

	// Past the replay window the key is free again.
	later := now.Add(IdempotencyReplayWindow + time.Minute)
	if _, err := ClaimedSandbox(ctx, s, "c2", later); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired claim: %v", err)
	}
	must(t, create("sb_3", "c2", later))

	// A sandbox that is being destroyed cannot be the answer to a create.
	must(t, create("sb_4", "c3", later))
	gone := newSandbox("org_1", "prj_1", "sb_4")
	gone.Desired = "destroyed"
	must(t, s.UpdateSandbox(ctx, gone))
	if _, err := ClaimedSandbox(ctx, s, "c3", later); !errors.Is(err, ErrNotFound) {
		t.Fatalf("destroyed sandbox answers: %v", err)
	}
	must(t, create("sb_5", "c3", later))
}
