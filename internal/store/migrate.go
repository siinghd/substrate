package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// ErrSchemaTooNew means the database was migrated by a newer binary. An older
// one must not write to it: it would skip columns and tables it knows nothing
// about, such as the billing ledger.
var ErrSchemaTooNew = errors.New("database schema is newer than this binary")

// column is one ALTER TABLE ... ADD COLUMN, applied only when absent.
type column struct{ table, name, def string }

// migration is one numbered schema step. Its parts run in a fixed order:
// tables, columns, dialect fixes, backfills, indexes. Indexes come last because
// they may name an added column or need data that a fix has de-duplicated.
type migration struct {
	id   int
	name string

	tables          string
	postgresTables  string
	columns         []column
	postgresColumns []column
	sqliteFixes     []string
	postgresFixes   []string
	backfills       []string
	indexes         string
	postgresIndexes string
}

// OpenOptions tunes how a store is opened. The zero value is what production
// wants.
type OpenOptions struct {
	// AllowNewerSchema opens a database that a newer binary has migrated. It is
	// an operator's emergency override, never a default.
	AllowNewerSchema bool
}

// SchemaVersion is the newest schema this binary knows.
func SchemaVersion() int { return migrations[len(migrations)-1].id }

// migrationLockKey is an arbitrary constant that every replica agrees on.
const migrationLockKey int64 = 0x5355425354524154 // "SUBSTRAT"

// migrationLockWait bounds the wait for another replica's migration. Without a
// limit a replica that hung while holding the lock would hang all the others
// with nothing in their logs.
const migrationLockWait = 10 * time.Minute

// WithMigrationLock runs fn while holding the database-wide migration lock, on
// the connection that holds it. CREATE TABLE IF NOT EXISTS is not safe against
// itself on Postgres: two replicas starting together both see the table missing
// and one of them dies on a unique violation in the catalog.
func WithMigrationLock(ctx context.Context, db *sql.DB, fn func(ctx context.Context, conn *sql.Conn) error) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	lockCtx, cancel := context.WithTimeout(ctx, migrationLockWait)
	defer cancel()
	if _, err := conn.ExecContext(lockCtx, `SELECT pg_advisory_lock($1)`, migrationLockKey); err != nil {
		return fmt.Errorf("acquire migration lock: %w", err)
	}
	defer unlockAdvisory(conn, migrationLockKey)
	return fn(ctx, conn)
}

// unlockAdvisory releases a session lock. The lock belongs to the connection,
// so if the release fails the connection must not go back to the pool still
// holding it.
func unlockAdvisory(conn *sql.Conn, key int64) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, key); err != nil {
		_ = conn.Raw(func(any) error { return errBadConn })
	}
}

func (s *sqlStore) migrate(ctx context.Context, opts OpenOptions) error {
	if s.dialect == "postgres" {
		return WithMigrationLock(ctx, s.db, func(ctx context.Context, conn *sql.Conn) error {
			return s.runMigrations(ctx, conn, opts)
		})
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	return s.runMigrations(ctx, conn, opts)
}

func (s *sqlStore) runMigrations(ctx context.Context, conn *sql.Conn, opts OpenOptions) error {
	version, err := schemaVersionOf(ctx, conn, s.dialect)
	if err != nil {
		return fmt.Errorf("read schema version: %w", err)
	}
	latest := SchemaVersion()
	if version > latest {
		if opts.AllowNewerSchema {
			return nil
		}
		return fmt.Errorf("%w: database is at version %d, this binary supports up to %d; "+
			"run the newer binary or restore the pre-upgrade backup", ErrSchemaTooNew, version, latest)
	}
	if version == latest {
		return nil
	}
	if s.dialect == "sqlite" {
		if err := s.preUpgradeSnapshot(ctx, conn, version); err != nil {
			return err
		}
	}
	for _, m := range migrations {
		if m.id <= version {
			continue
		}
		if err := s.applyMigration(ctx, conn, m); err != nil {
			return fmt.Errorf("migration %d (%s): %w", m.id, m.name, err)
		}
	}
	return nil
}

func (s *sqlStore) applyMigration(ctx context.Context, conn *sql.Conn, m migration) error {
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
	  id BIGINT PRIMARY KEY, name TEXT NOT NULL, applied_at BIGINT NOT NULL)`); err != nil {
		return err
	}
	// SQLite has no session lock, so another process may have applied this step
	// between our version check and this transaction taking the write lock.
	var done int
	if err := tx.QueryRowContext(ctx, rewrite(s.dialect,
		`SELECT COUNT(*) FROM schema_migrations WHERE id = ?`), m.id).Scan(&done); err != nil {
		return err
	}
	if done > 0 {
		return nil
	}

	pg := s.dialect == "postgres"
	run := func(stmts ...string) error {
		for _, q := range stmts {
			if q == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, q); err != nil {
				return fmt.Errorf("%w\nin statement: %s", err, q)
			}
		}
		return nil
	}

	if err := run(m.tables); err != nil {
		return err
	}
	columns, fixes := m.columns, m.sqliteFixes
	if pg {
		if err := run(m.postgresTables); err != nil {
			return err
		}
		columns = append(append([]column(nil), m.columns...), m.postgresColumns...)
		fixes = m.postgresFixes
	}
	for _, c := range columns {
		exists, err := hasColumn(ctx, tx, s.dialect, c.table, c.name)
		if err != nil {
			return err
		}
		if !exists {
			if err := run(`ALTER TABLE ` + c.table + ` ADD COLUMN ` + c.name + ` ` + c.def); err != nil {
				return err
			}
		}
	}
	if err := run(fixes...); err != nil {
		return err
	}
	if err := run(m.backfills...); err != nil {
		return err
	}
	if err := run(m.indexes); err != nil {
		return err
	}
	if pg {
		if err := run(m.postgresIndexes); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, rewrite(s.dialect,
		`INSERT INTO schema_migrations (id, name, applied_at) VALUES (?, ?, ?)`),
		m.id, m.name, ms(time.Now())); err != nil {
		return err
	}
	return tx.Commit()
}

// schemaVersionOf returns the highest applied migration, or 0 for a database
// that is empty or predates schema_migrations.
func schemaVersionOf(ctx context.Context, q querier, dialect string) (int, error) {
	ok, err := hasTable(ctx, q, dialect, "schema_migrations")
	if err != nil || !ok {
		return 0, err
	}
	var v int
	err = q.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM schema_migrations`).Scan(&v)
	return v, err
}

func hasTable(ctx context.Context, q querier, dialect, table string) (bool, error) {
	stmt := `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`
	if dialect == "postgres" {
		stmt = `SELECT COUNT(*) FROM information_schema.tables
		   WHERE table_schema = current_schema() AND table_name = ?`
	}
	var n int
	err := q.QueryRowContext(ctx, rewrite(dialect, stmt), table).Scan(&n)
	return n > 0, err
}

func hasColumn(ctx context.Context, q querier, dialect, table, col string) (bool, error) {
	stmt := `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`
	if dialect == "postgres" {
		stmt = `SELECT COUNT(*) FROM information_schema.columns
		   WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?`
	}
	var n int
	err := q.QueryRowContext(ctx, rewrite(dialect, stmt), table, col).Scan(&n)
	return n > 0, err
}

// PreUpgradePath is where the snapshot taken before migrating a SQLite database
// away from fromVersion is written. The name has no timestamp so that a
// migration failing in a restart loop rewrites one file instead of filling the
// disk, and it does not match the backup prefix, so rotation leaves it alone.
func PreUpgradePath(dbPath string, fromVersion int) string {
	return fmt.Sprintf("%s.pre-upgrade-v%d", dbPath, fromVersion)
}

// preUpgradeSnapshot saves a verified copy before the first pending migration.
// Migrations only go forward, so this copy is the rollback path.
func (s *sqlStore) preUpgradeSnapshot(ctx context.Context, conn *sql.Conn, version int) error {
	existing, err := hasTable(ctx, conn, s.dialect, "orgs")
	if err != nil {
		return err
	}
	if !existing {
		return nil // a new database has nothing to save
	}
	dest := PreUpgradePath(s.path, version)
	tmp := dest + ".partial"
	if err := removePartial(tmp); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, `VACUUM INTO ?`, tmp); err != nil {
		return fmt.Errorf("pre-upgrade snapshot: %w", err)
	}
	// Not VerifyBackup: that insists on at least one org, and an installation
	// that never finished bootstrapping must still be able to upgrade.
	if err := checkSQLiteFile(ctx, tmp); err != nil {
		_ = removePartial(tmp)
		return fmt.Errorf("pre-upgrade snapshot: %w", err)
	}
	if err := publishFile(tmp, dest); err != nil {
		return fmt.Errorf("pre-upgrade snapshot: %w", err)
	}
	return nil
}
