package store

import (
	"context"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// A request that is cancelled while it reads must not leave its connection
// inside a read transaction. The pool hands that connection out again, and it
// then shows the database as it was at that moment, for ever: a node kept
// starting a sandbox that had been destroyed long before.
func TestCancelledCallsLeaveNoStaleConnection(t *testing.T) {
	st, err := OpenSQLite(filepath.Join(t.TempDir(), "s.db"))
	must(t, err)
	defer st.Close()
	s := st.(*sqlStore)
	ctx := context.Background()
	must(t, s.CreateOrg(ctx, &Org{ID: "org_1", Name: "before", CreatedAt: time.Now()}))

	var wg sync.WaitGroup
	for w := range 8 {
		wg.Go(func() {
			for i := range 1000 {
				// The moment that matters is between the start of the call and the
				// first row, so the delays sweep over the first 100 microseconds.
				cctx, cancel := context.WithCancel(ctx)
				timer := time.AfterFunc(time.Duration((i*7+w)%100)*time.Microsecond, cancel)
				switch {
				case w < 6:
					s.GetOrg(cctx, "org_1")
				case w == 6:
					s.readTx(cctx, func(t *sqlStore) error { _, err := t.GetOrg(cctx, "org_1"); return err })
				default:
					s.inTx(cctx, func(t *sqlStore) error { _, err := t.GetOrg(cctx, "org_1"); return err })
				}
				timer.Stop()
				cancel()
			}
		})
	}
	wg.Wait()

	if _, err := s.exec(ctx, `UPDATE orgs SET name = 'after' WHERE id = 'org_1'`); err != nil {
		t.Fatalf("the writer is stuck: %v", err)
	}
	must(t, s.inTx(ctx, func(*sqlStore) error { return nil }))
	// Hold every connection of the pool at once, so that each one is looked at.
	stale := 0
	for range 8 {
		conn, err := s.rdb.Conn(ctx)
		must(t, err)
		defer conn.Close()
		var name string
		must(t, conn.QueryRowContext(ctx, `SELECT name FROM orgs WHERE id = 'org_1'`).Scan(&name))
		if name != "after" {
			stale++
		}
	}
	if stale > 0 {
		t.Errorf("%d of 8 connections still read the old data", stale)
	}
}
