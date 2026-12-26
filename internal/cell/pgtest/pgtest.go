// Package pgtest gives tests a Postgres of their own.
package pgtest

import (
	"database/sql"
	"net/url"
	"os"
	"testing"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/substrate-sh/substrate/internal/ids"
)

// DSN returns a URL that leads to a fresh, empty schema, which is dropped when
// the test ends. Nothing else in the database is touched. SUBSTRATE_TEST_DB_URL
// names the server; with SUBSTRATE_TEST_REQUIRE_PG=1 a missing one fails the test
// instead of skipping it.
func DSN(t testing.TB) string {
	t.Helper()
	base := os.Getenv("SUBSTRATE_TEST_DB_URL")
	if base == "" {
		if os.Getenv("SUBSTRATE_TEST_REQUIRE_PG") == "1" {
			t.Fatal("SUBSTRATE_TEST_REQUIRE_PG=1 but SUBSTRATE_TEST_DB_URL is not set")
		}
		t.Skip("set SUBSTRATE_TEST_DB_URL to run this test on Postgres")
	}
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal("SUBSTRATE_TEST_DB_URL must be a postgres:// URL")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	schema := ids.New("t")
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		defer admin.Close()
		if _, err := admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`); err != nil {
			t.Errorf("drop test schema: %v", err)
		}
	})
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}
