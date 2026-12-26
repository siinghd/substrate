package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/cell/pgtest"
	"github.com/substrate-sh/substrate/internal/store"
)

// A cell from before the migration has nodes with lists of any size, and lost
// placements without the time of the loss.
func TestCellMigrationCleansUp(t *testing.T) {
	dsn := pgtest.DSN(t)
	st, err := store.OpenPostgres(dsn)
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.PostgresDB(st)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DELETE FROM schema_migrations WHERE id >= 20`,
		`DROP TABLE report_hours`,
		`ALTER TABLE placements DROP COLUMN lost_at`,
		`ALTER TABLE nodes DROP COLUMN usage_through`,
		`ALTER TABLE enroll_tokens DROP COLUMN used_epoch`,
		`INSERT INTO nodes (id, name, enrolled_at, snapshot_cache, images) VALUES ('big', '', 0, repeat('x', 1000001), repeat('x', 1000001)), ('small', '', 0, '["a"]', '["b"]')`,
		`INSERT INTO placements (sandbox_id, node_id, placed_at, state, updated_at) VALUES ('lost', 'big', 1, 'lost', 77), ('live', 'big', 1, 'running', 77)`,
		`INSERT INTO enroll_tokens (id, token_hash, created_at, expires_at, used_at) VALUES ('t', 'h', 0, 0, 1)`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	st.Close()
	if st, err = store.OpenPostgres(dsn); err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if db, err = store.PostgresDB(st); err != nil {
		t.Fatal(err)
	}
	for q, want := range map[string]string{
		`SELECT snapshot_cache || images FROM nodes WHERE id = 'big'`:               `[][]`,
		`SELECT snapshot_cache || images FROM nodes WHERE id = 'small'`:             `["a"]["b"]`,
		`SELECT string_agg(lost_at::text, ' ' ORDER BY sandbox_id) FROM placements`: `0 77`,
		`SELECT used_epoch::text FROM enroll_tokens`:                                `-1`,
	} {
		var got string
		if err := db.QueryRow(q).Scan(&got); err != nil || got != want {
			t.Errorf("%s: %q, %v; want %q", q, got, err, want)
		}
	}
}

func TestReportsNeedPostgres(t *testing.T) {
	st, err := store.OpenSQLite(t.TempDir() + "/x.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	_, err = st.(store.ReportStore).InsertReport(context.Background(), "nd", []store.UsageSample{{SandboxID: "sb", TS: time.Now()}}, nil, store.ReportLimits{})
	if err == nil {
		t.Error("accepted")
	}
}
