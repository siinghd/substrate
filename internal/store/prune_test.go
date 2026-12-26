package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func TestPruneBeforeRemovesStaleRowsOnly(t *testing.T) {
	eachDialect(t, testPruneBeforeRemovesStaleRowsOnly)
}

func testPruneBeforeRemovesStaleRowsOnly(t *testing.T, s Store) {
	ctx := context.Background()

	now := time.Now()
	old := now.Add(-48 * time.Hour)

	// stale idempotency + fresh one
	s.PutIdempotency(ctx, &IdempotencyRecord{Key: "k-old", Path: "/p", ReqHash: "h", Status: 200, Body: "{}", CreatedAt: old})
	s.PutIdempotency(ctx, &IdempotencyRecord{Key: "k-new", Path: "/p", ReqHash: "h", Status: 200, Body: "{}", CreatedAt: now})

	// stale event + fresh event
	s.AppendEvent(ctx, &Event{ID: "ev_old", TS: old, Type: "created"})
	s.AppendEvent(ctx, &Event{ID: "ev_new", TS: now, Type: "created"})

	// stale usage + fresh usage
	s.InsertUsageSample(ctx, UsageSample{SandboxID: "sb_1", TS: old})
	s.InsertUsageSample(ctx, UsageSample{SandboxID: "sb_1", TS: now})

	pruned, err := s.PruneBefore(ctx, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if pruned != 3 {
		t.Fatalf("pruned %d rows, want 3", pruned)
	}

	evs, _ := s.ListEvents(ctx, EventFilter{})
	if len(evs) != 1 || evs[0].ID != "ev_new" {
		t.Fatalf("fresh events must survive: %+v", evs)
	}
	if _, err := s.GetIdempotency(ctx, "k-new", "/p"); err != nil {
		t.Fatal("fresh idempotency pruned")
	}
	if _, err := s.GetIdempotency(ctx, "k-old", "/p"); err == nil {
		t.Fatal("stale idempotency survived")
	}
}

// TestPruneInBatches: every matching row goes even when there are many more
// than one batch, and each class obeys its own cutoff.
func TestPruneInBatches(t *testing.T) { eachDialect(t, testPruneInBatches) }

func testPruneInBatches(t *testing.T, s Store) {
	ctx := context.Background()
	now := time.Now()
	old := now.Add(-8 * 24 * time.Hour)
	const n = 95
	var evs []*Event
	for i := 0; i < n; i++ {
		evs = append(evs, &Event{ID: fmt.Sprintf("ev_%d", i), TS: old, Type: "x"})
	}
	must(t, s.AppendEvents(ctx, evs))
	must(t, s.InsertUsageSample(ctx, UsageSample{SandboxID: "sb", TS: old, ProjectID: "p", Running: true}))

	got, err := s.Prune(ctx, PrunePolicy{Ops: now.Add(-7 * 24 * time.Hour)}, 10)
	if err != nil || got != n {
		t.Fatalf("pruned %d (%v), want %d", got, err, n)
	}
	if rows, err := s.UsageRollup(ctx, UsageFilter{ProjectID: "p"}); err != nil || len(rows) != 1 {
		t.Fatalf("usage was pruned with the operational data: %+v %v", rows, err)
	}
	if got, err = s.Prune(ctx, PrunePolicy{}, 10); err != nil || got != 0 {
		t.Fatalf("an empty policy pruned %d (%v)", got, err)
	}
}

func TestPruneExecsAndSandboxes(t *testing.T) { eachDialect(t, testPruneExecsAndSandboxes) }

func testPruneExecsAndSandboxes(t *testing.T, s Store) {
	ctx := context.Background()
	old := time.Now().Add(-40 * 24 * time.Hour)
	live, dead := newSandbox("o", "p", "sb_live"), newSandbox("o", "p", "sb_dead")
	dead.State, dead.UpdatedAt = StateDestroyed, old
	recent := newSandbox("o", "p", "sb_recent")
	recent.State = StateDestroyed
	for _, sb := range []*Sandbox{live, dead, recent} {
		must(t, s.CreateSandbox(ctx, sb))
	}
	must(t, s.UpsertPort(ctx, "sb_dead", PortMapping{Port: 1, Proto: "tcp"}))
	must(t, s.CreateSnapshot(ctx, &Snapshot{ID: "snp", SandboxID: "sb_dead", CreatedAt: old}))
	exec := func(id, sandbox string, finished *time.Time) {
		must(t, s.CreateExec(ctx, &Exec{ID: id, SandboxID: sandbox, State: "running", CreatedAt: old, FinishedAt: finished}))
	}
	exec("ex_server", "sb_live", nil) // a long-lived server process
	exec("ex_done", "sb_live", &old)
	exec("ex_orphan", "sb_recent", nil)

	_, err := s.Prune(ctx, PrunePolicy{Ops: time.Now().Add(-30 * 24 * time.Hour)}, 1)
	must(t, err)
	if _, err := s.GetExec(ctx, "ex_server"); err != nil {
		t.Fatalf("pruned the running exec of a live sandbox: %v", err)
	}
	for _, id := range []string{"ex_done", "ex_orphan"} {
		if _, err := s.GetExec(ctx, id); err != ErrNotFound {
			t.Errorf("%s survived: %v", id, err)
		}
	}
	if _, err := s.GetSandbox(ctx, "sb_dead"); err != ErrNotFound {
		t.Errorf("long-destroyed sandbox survived: %v", err)
	}
	if ports, _ := s.ListPorts(ctx, "sb_dead"); len(ports) != 0 {
		t.Error("ports outlived their sandbox")
	}
	if _, err := s.GetSnapshot(ctx, "snp"); err != ErrNotFound {
		t.Errorf("snapshot outlived its sandbox: %v", err)
	}
	for _, id := range []string{"sb_live", "sb_recent"} {
		if _, err := s.GetSandbox(ctx, id); err != nil {
			t.Errorf("%s: %v", id, err)
		}
	}
}

// TestReadsDoNotWaitForWrites: one connection served everything, so API
// authentication stood behind each prune and backup.
func TestReadsDoNotWaitForWrites(t *testing.T) { eachDialect(t, testReadsDoNotWaitForWrites) }

func testReadsDoNotWaitForWrites(t *testing.T, s Store) {
	ctx := context.Background()
	must(t, s.CreateOrg(ctx, &Org{ID: "org_1", CreatedAt: time.Now()}))
	must(t, s.Tx(ctx, func(tx Store) error {
		if err := tx.CreateOrg(ctx, &Org{ID: "org_2", CreatedAt: time.Now()}); err != nil {
			return err
		}
		readCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if _, err := s.GetOrg(readCtx, "org_1"); err != nil {
			t.Errorf("a read waited for an open write transaction: %v", err)
		}
		return nil
	}))
}
