package store

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func begin(t *testing.T, s Store, hash string) *IdempotencyClaim {
	t.Helper()
	c, err := s.BeginIdempotency(context.Background(), "k", "/p", hash)
	must(t, err)
	return c
}

// age moves the claim's clocks into the past.
func age(t *testing.T, s Store, by time.Duration) {
	t.Helper()
	db := s.(*sqlStore)
	_, err := db.exec(context.Background(), `UPDATE idempotency SET created_at = created_at - ?, heartbeat_ms = heartbeat_ms - ?`,
		by.Milliseconds(), by.Milliseconds())
	must(t, err)
}

func TestIdempotencyClaim(t *testing.T) { eachDialect(t, testIdempotencyClaim) }

func testIdempotencyClaim(t *testing.T, s Store) {
	ctx := context.Background()
	first := begin(t, s, "h1")
	if first.State != IdempotencyClaimed || first.Token == "" {
		t.Fatalf("first: %+v", first)
	}
	if c := begin(t, s, "h1"); c.State != IdempotencyInProgress {
		t.Fatalf("same request while running: %+v", c)
	}
	if c := begin(t, s, "h2"); c.State != IdempotencyKeyReused {
		t.Fatalf("different body while running: %+v", c)
	}

	// A holder that keeps heartbeating is never taken over, however long it runs.
	age(t, s, 10*time.Minute)
	must(t, s.HeartbeatIdempotency(ctx, "k", "/p", first.Token))
	if c := begin(t, s, "h1"); c.State != IdempotencyInProgress {
		t.Fatalf("a live claim was taken over: %+v", c)
	}

	// One that stopped is. From then on the old token is worthless.
	age(t, s, IdempotencyStaleAfter+time.Second)
	second := begin(t, s, "h1")
	if second.State != IdempotencyClaimed || second.Token == first.Token {
		t.Fatalf("a dead claim was not taken over: %+v", second)
	}
	for name, err := range map[string]error{
		"heartbeat": s.HeartbeatIdempotency(ctx, "k", "/p", first.Token),
		"finish":    s.FinishIdempotency(ctx, "k", "/p", first.Token, 201, "stale"),
		"release":   s.ReleaseIdempotency(ctx, "k", "/p", first.Token),
	} {
		if !errors.Is(err, ErrConflict) {
			t.Errorf("%s with a lost token: %v, want ErrConflict", name, err)
		}
	}

	must(t, s.FinishIdempotency(ctx, "k", "/p", second.Token, 201, `{"id":"sb"}`))
	if c := begin(t, s, "h1"); c.State != IdempotencyReplay || c.Record.Status != 201 || c.Record.Body != `{"id":"sb"}` {
		t.Fatalf("replay: %+v", c)
	}
	if c := begin(t, s, "h2"); c.State != IdempotencyKeyReused {
		t.Fatalf("different body after completion: %+v", c)
	}
	age(t, s, IdempotencyReplayWindow)
	third := begin(t, s, "h2")
	if third.State != IdempotencyClaimed {
		t.Fatalf("expired response still blocks the key: %+v", third)
	}
	must(t, s.ReleaseIdempotency(ctx, "k", "/p", third.Token))
	if c := begin(t, s, "h3"); c.State != IdempotencyClaimed {
		t.Fatalf("after release: %+v", c)
	}
}

func TestIdempotencyHasOneWinner(t *testing.T) { eachDialect(t, testIdempotencyHasOneWinner) }

func testIdempotencyHasOneWinner(t *testing.T, s Store) {
	for _, stage := range []string{"new key", "stale claim"} {
		var mu sync.Mutex
		var wg sync.WaitGroup
		won := 0
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c, err := s.BeginIdempotency(context.Background(), "k", "/p", "h")
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					t.Error(err)
				} else if c.State == IdempotencyClaimed {
					won++
				}
			}()
		}
		wg.Wait()
		if won != 1 {
			t.Fatalf("%s: %d winners, want 1", stage, won)
		}
		age(t, s, 2*IdempotencyStaleAfter)
	}
}
