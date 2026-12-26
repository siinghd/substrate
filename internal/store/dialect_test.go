package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// eachDialect runs a test against SQLite and against Postgres. The two differ
// in integer width, locking, RowsAffected and what TEXT accepts, and the cell
// runs only on Postgres, so a store test that passes on SQLite alone says
// little about the control plane.
func eachDialect(t *testing.T, test func(*testing.T, Store)) {
	t.Run("sqlite", func(t *testing.T) { test(t, openTestSQLite(t)) })
	t.Run("postgres", func(t *testing.T) { test(t, openPG(t)) })
}

func openTestSQLite(t *testing.T) Store {
	t.Helper()
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func openPG(t *testing.T) Store {
	t.Helper()
	s, err := OpenPostgres(pgSchemaDSN(t))
	if err != nil {
		t.Fatalf("OpenPostgres: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// pgSchemaDSN returns a DSN whose search_path is a fresh schema, dropped when
// the test ends, so tests neither see each other's rows nor need a clean
// database. SUBSTRATE_TEST_DB_URL (a postgres:// URL) names the server; with
// SUBSTRATE_TEST_REQUIRE_PG=1 a missing URL fails instead of skipping.
func pgSchemaDSN(t *testing.T) string {
	t.Helper()
	base := os.Getenv("SUBSTRATE_TEST_DB_URL")
	if base == "" {
		if os.Getenv("SUBSTRATE_TEST_REQUIRE_PG") == "1" {
			t.Fatal("SUBSTRATE_TEST_REQUIRE_PG=1 but SUBSTRATE_TEST_DB_URL is not set")
		}
		t.Skip("set SUBSTRATE_TEST_DB_URL to run the store tests on Postgres")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	schema := fmt.Sprintf("t_%d", time.Now().UnixNano())
	if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`); err != nil {
			t.Errorf("drop test schema: %v", err)
		}
		admin.Close()
	})
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal("SUBSTRATE_TEST_DB_URL must be a postgres:// URL")
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

// must fails the test on any error in a setup step.
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// seedTenant creates an org and a project with the given sandbox quota.
func seedTenant(t *testing.T, s Store, org, project string, maxSandboxes int) {
	t.Helper()
	ctx := context.Background()
	must(t, s.CreateOrg(ctx, &Org{ID: org, Name: org, CreatedAt: time.Now()}))
	must(t, s.CreateProject(ctx, &Project{ID: project, OrgID: org, Name: project, MaxSandboxes: maxSandboxes, CreatedAt: time.Now()}))
}

func newSandbox(org, project, id string) *Sandbox {
	now := time.Now()
	return &Sandbox{ID: id, OrgID: org, ProjectID: project, Desired: "running", State: StateRunning,
		Tier: "process", MemMiB: 512, VCPUs: 1, CreatedAt: now, UpdatedAt: now}
}

func ptr[T any](v T) *T { return &v }
