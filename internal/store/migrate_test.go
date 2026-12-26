package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// oldDatabase is a database file or schema that a test fills by hand and then
// opens with the current code.
type oldDatabase struct {
	dialect string
	raw     *sql.DB
	open    func(OpenOptions) (Store, error)
	path    string // sqlite only
}

func eachOldDatabase(t *testing.T, test func(*testing.T, *oldDatabase)) {
	t.Run("sqlite", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "old.db")
		raw, err := sql.Open("sqlite", path)
		must(t, err)
		defer raw.Close()
		test(t, &oldDatabase{"sqlite", raw, func(o OpenOptions) (Store, error) { return OpenSQLiteWith(path, o) }, path})
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := pgSchemaDSN(t)
		raw, err := sql.Open("pgx", dsn)
		must(t, err)
		defer raw.Close()
		test(t, &oldDatabase{"postgres", raw, func(o OpenOptions) (Store, error) { return OpenPostgresWith(dsn, o) }, ""})
	})
}

func (o *oldDatabase) run(t *testing.T, q string) {
	t.Helper()
	if _, err := o.raw.Exec(q); err != nil {
		t.Fatalf("%v\nin %s", err, q)
	}
}

var sqlComment = regexp.MustCompile(`--[^\n]*`)

func (o *oldDatabase) load(t *testing.T, files ...string) {
	t.Helper()
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join("testdata", f))
		must(t, err)
		// SQLite cannot DROP COLUMN from a table whose stored definition has
		// comments after the column.
		o.run(t, sqlComment.ReplaceAllString(string(b), ""))
	}
}

func (o *oldDatabase) count(t *testing.T, table string) (n int) {
	t.Helper()
	must(t, o.raw.QueryRow(`SELECT COUNT(*) FROM `+table).Scan(&n))
	return n
}

// checkUpgraded asserts that everything in seed_7ed990d.sql survived.
func checkUpgraded(t *testing.T, s Store) {
	t.Helper()
	ctx := context.Background()
	if org, err := s.GetOrg(ctx, "org_a"); err != nil || org.Name != "acme" || org.SuspendedAt != nil {
		t.Fatalf("org: %+v %v", org, err)
	}
	if k, err := s.GetAPIKeyByHash(ctx, "hash-a"); err != nil || k.ID != "key_a" || !k.Active(time.Now()) {
		t.Fatalf("api key stopped working after the upgrade: %+v %v", k, err)
	}
	if rec, err := s.GetIdempotency(ctx, "k", "/v1/sandboxes"); err != nil || rec.Status != 201 {
		t.Fatalf("idempotency record: %+v %v", rec, err)
	}
	sb, err := s.GetSandbox(ctx, "sb_started")
	if err != nil || sb.PauseRef != "/p/mem|/p/snap" || sb.Env["A"] != "b" {
		t.Fatalf("sandbox: %+v %v", sb, err)
	}
	if !sb.DiskInitialised {
		t.Fatal("a sandbox that has run is not marked disk_initialised: its next start would erase its disk")
	}
	if fresh, err := s.GetSandbox(ctx, "sb_never"); err != nil || fresh.DiskInitialised {
		t.Fatalf("a sandbox that never started must still get its template: %+v %v", fresh, err)
	}
	due, err := s.SandboxesForReconcile(ctx)
	if err != nil || !hasID(due, "sb_started") {
		t.Fatalf("the expired absolute TTL of a paused sandbox was not backfilled: %+v %v", due, err)
	}

	// Three distinct samples of 15s: the duplicate must be gone.
	rows, err := s.UsageRollup(ctx, UsageFilter{OrgID: "org_a", GroupBy: "sandbox_id"})
	if err != nil || len(rows) != 1 {
		t.Fatalf("rollup: %+v %v", rows, err)
	}
	const gib = 1 << 20
	want := UsageRow{Group: "sb_started", RunningSeconds: 45, CPUSeconds: 7, MemPeakKB: 2 * gib, MemKBSeconds: 4 * gib * 15}
	if rows[0] != want {
		t.Fatalf("usage after upgrade\n got %+v\nwant %+v", rows[0], want)
	}
}

// TestUpgradeFrom7ed990d is the promise that matters to anyone running the
// first commit: opening their database keeps their data and their bill.
func TestUpgradeFrom7ed990d(t *testing.T) {
	eachOldDatabase(t, func(t *testing.T, old *oldDatabase) {
		old.load(t, "schema_7ed990d.sql", "seed_7ed990d.sql")
		s, err := old.open(OpenOptions{})
		if err != nil {
			t.Fatalf("upgrade: %v", err)
		}
		checkUpgraded(t, s)
		must(t, s.Close())

		if n := old.count(t, "schema_migrations"); n != len(migrations) {
			t.Fatalf("%d migrations recorded, want %d", n, len(migrations))
		}
		// A second start must change nothing.
		s, err = old.open(OpenOptions{})
		must(t, err)
		defer s.Close()
		checkUpgraded(t, s)
	})
}

// TestUpgradeFromBeforeAddedColumns: the indexes used to be created together
// with the tables, before the ALTERs that add the columns they name, so opening
// any older database failed with "no such column: ttl_deadline_ms".
func TestUpgradeFromBeforeAddedColumns(t *testing.T) {
	eachOldDatabase(t, func(t *testing.T, old *oldDatabase) {
		old.load(t, "schema_7ed990d.sql")
		old.run(t, `DROP INDEX idx_sb_ttl_deadline`)
		for _, c := range baselineColumns {
			old.run(t, `ALTER TABLE `+c.table+` DROP COLUMN `+c.name)
		}
		if old.dialect == "postgres" {
			old.run(t, `CREATE TABLE placements (sandbox_id TEXT PRIMARY KEY, node_id TEXT NOT NULL, placed_at BIGINT NOT NULL)`)
			old.run(t, `INSERT INTO placements VALUES ('sb_started', 'node_1', 1)`)
		}
		old.load(t, "seed_7ed990d.sql")
		s, err := old.open(OpenOptions{})
		if err != nil {
			t.Fatalf("upgrade: %v", err)
		}
		defer s.Close()
		checkUpgraded(t, s)
		if old.dialect == "postgres" {
			var org string
			must(t, old.raw.QueryRow(`SELECT org_id FROM placements WHERE sandbox_id = 'sb_started'`).Scan(&org))
		}
	})
}

// TestMigrationsAreRepeatable: databases without a version record run every
// step, so no step may fail or change totals on a database that has it already.
func TestMigrationsAreRepeatable(t *testing.T) {
	eachOldDatabase(t, func(t *testing.T, old *oldDatabase) {
		old.load(t, "schema_7ed990d.sql", "seed_7ed990d.sql")
		for i := 0; i < 2; i++ {
			s, err := old.open(OpenOptions{})
			must(t, err)
			checkUpgraded(t, s)
			must(t, s.Close())
			old.run(t, `DELETE FROM schema_migrations`)
		}
	})
}

func TestNewerSchemaIsRefused(t *testing.T) {
	eachOldDatabase(t, func(t *testing.T, old *oldDatabase) {
		s, err := old.open(OpenOptions{})
		must(t, err)
		must(t, s.Close())
		old.run(t, `INSERT INTO schema_migrations (id, name, applied_at) VALUES (9999, 'from the future', 0)`)

		_, err = old.open(OpenOptions{})
		if !errors.Is(err, ErrSchemaTooNew) || !strings.Contains(err.Error(), "9999") {
			t.Fatalf("err = %v, want ErrSchemaTooNew naming version 9999", err)
		}
		s, err = old.open(OpenOptions{AllowNewerSchema: true})
		if err != nil {
			t.Fatalf("the explicit override was refused: %v", err)
		}
		s.Close()
	})
}

// TestFailedMigrationLeavesNothingBehind: each step is one transaction.
func TestFailedMigrationLeavesNothingBehind(t *testing.T) {
	saved := migrations
	defer func() { migrations = saved }()
	eachOldDatabase(t, func(t *testing.T, old *oldDatabase) {
		migrations = append(append([]migration(nil), saved...), migration{
			id: saved[len(saved)-1].id + 1, name: "broken",
			tables:    `CREATE TABLE IF NOT EXISTS half_done (id BIGINT);`,
			backfills: []string{`INSERT INTO no_such_table VALUES (1)`},
		})
		if _, err := old.open(OpenOptions{}); err == nil || !strings.Contains(err.Error(), "broken") {
			t.Fatalf("err = %v, want one naming the migration", err)
		}
		if ok, err := hasTable(context.Background(), old.raw, old.dialect, "half_done"); err != nil || ok {
			t.Fatalf("a failed migration left its table behind (%v)", err)
		}
		migrations = saved
		s, err := old.open(OpenOptions{})
		if err != nil {
			t.Fatalf("the database is unusable after a failed migration: %v", err)
		}
		s.Close()
	})
}

// TestConcurrentOpens: replicas that start together on an empty database used
// to die on a unique violation in the Postgres catalog.
func TestConcurrentOpens(t *testing.T) {
	eachOldDatabase(t, func(t *testing.T, old *oldDatabase) {
		var wg sync.WaitGroup
		errs := make([]error, 6)
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s, err := old.open(OpenOptions{})
				if err == nil {
					err = s.Close()
				}
				errs[i] = err
			}()
		}
		wg.Wait()
		if err := errors.Join(errs...); err != nil {
			t.Fatal(err)
		}
	})
}

// TestPreUpgradeSnapshot: migrations only go forward, so the file written
// before the first one is the way back to the old binary.
func TestPreUpgradeSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.db")
	raw, err := sql.Open("sqlite", path)
	must(t, err)
	old := &oldDatabase{dialect: "sqlite", raw: raw}
	old.load(t, "schema_7ed990d.sql", "seed_7ed990d.sql")
	must(t, raw.Close())

	s, err := OpenSQLite(path)
	must(t, err)
	must(t, s.Close())

	snap, err := sql.Open("sqlite", PreUpgradePath(path, 0))
	must(t, err)
	defer snap.Close()
	before := &oldDatabase{dialect: "sqlite", raw: snap}
	if n := before.count(t, "usage_samples"); n != 5 {
		t.Fatalf("snapshot has %d usage rows, want the 5 from before the upgrade", n)
	}
	if ok, err := hasTable(context.Background(), snap, "sqlite", "usage_hourly"); err != nil || ok {
		t.Fatalf("the snapshot was taken after migrating (%v)", err)
	}

	fresh := filepath.Join(t.TempDir(), "fresh.db")
	s, err = OpenSQLite(fresh)
	must(t, err)
	must(t, s.Close())
	if _, err := os.Stat(PreUpgradePath(fresh, 0)); !os.IsNotExist(err) {
		t.Fatalf("a new database has nothing to snapshot, stat: %v", err)
	}
}

// TestOpenWaitsForAnotherOpener: without turns, openers of one new file took each
// other's half-made schema for an old database, or failed on the switch to WAL.
func TestOpenWaitsForAnotherOpener(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.db")
	unlock, err := lockForOpen(path, time.Second)
	must(t, err)
	if _, err := lockForOpen(path, 20*time.Millisecond); err == nil {
		t.Fatal("two openers at once")
	}
	opened := make(chan error, 1)
	go func() {
		s, err := OpenSQLite(path)
		if err == nil {
			err = s.Close()
		}
		opened <- err
	}()
	select {
	case err := <-opened:
		t.Fatalf("opened the database while another process held the lock: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("touched the database while another process held the lock: %v", err)
	}
	unlock()
	must(t, <-opened)
	if fi, err := os.Stat(path + ".open-lock"); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("lock file: %v %v", fi, err)
	}

	mem, err := OpenSQLite(":memory:")
	must(t, err)
	must(t, mem.Close())
	if _, err := os.Stat(":memory:.open-lock"); err == nil {
		t.Fatal("an in-memory database got a lock file")
	}

	// A failed open must let go of the lock.
	raw, err := sql.Open("sqlite", path)
	must(t, err)
	defer raw.Close()
	_, err = raw.Exec(`INSERT INTO schema_migrations (id, name, applied_at) VALUES (9999, 'x', 0)`)
	must(t, err)
	if _, err := OpenSQLite(path); !errors.Is(err, ErrSchemaTooNew) {
		t.Fatalf("err = %v", err)
	}
	unlock, err = lockForOpen(path, 0)
	must(t, err)
	unlock()
}
