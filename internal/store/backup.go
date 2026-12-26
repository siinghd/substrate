package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Backuper is an OPTIONAL store capability: write a consistent copy of the
// database to a path.
//
// There was no backup story at all. A node kept every org, project, API key,
// sandbox record and billing sample in one SQLite file with nothing copying it
// anywhere: one bad disk and every customer's account and unbilled usage was
// gone, with no way to answer "what did we lose?".
type Backuper interface {
	// Backup writes a consistent, verified snapshot to destPath and returns its
	// size. destPath appears only once the snapshot is complete, checked and
	// flushed to disk. ErrBackupBusy means another replica is doing it.
	Backup(ctx context.Context, destPath string) (int64, error)
}

// ErrBackupBusy means another replica holds the backup lock.
var ErrBackupBusy = errors.New("another replica is already taking a backup")

const (
	sqliteBackupExt = ".db"
	pgBackupExt     = ".dump"
	badBackupExt    = ".bad"
	// keepBadBackups are left for diagnosis; more would fill the disk.
	keepBadBackups = 2
)

// recoveryTables are the ones a restore is worthless without. Their row counts
// are compared with the live database.
var recoveryTables = []string{"orgs", "projects", "api_keys", "sandboxes"}

// ledgerTables must exist in a backup made by this version.
var ledgerTables = []string{"usage_hourly", "invoices", "audit_log", "schema_migrations"}

// Backup snapshots the store: VACUUM INTO on SQLite, pg_dump on Postgres.
//
// `VACUUM INTO` and not a file copy: the database runs in WAL mode, so the
// .db file on its own is an incomplete picture -- recent commits live in the
// -wal until a checkpoint. Copying just the .db yields a backup that restores
// to a silently older state, which is the worst kind of backup because it
// restores successfully.
func (s *sqlStore) Backup(ctx context.Context, destPath string) (int64, error) {
	if s.dialect == "postgres" {
		return s.pg.Backup(ctx, destPath)
	}
	// No other process backs up into this directory: the node holds the lock on
	// its data directory, and `noded backup` works in a directory of its own.
	if err := removeStalePartials(destPath, 0); err != nil {
		return 0, err
	}
	return backupSQLite(ctx, s.path+"?"+backupPragma, destPath)
}

// BackupSQLiteFile is Backup for a database that another process may have open.
// It does not migrate the database, and cannot create or change it.
func BackupSQLiteFile(ctx context.Context, path, destPath string) (int64, error) {
	return backupSQLite(ctx, sqliteFileURI(path, "mode=ro&"+backupPragma), destPath)
}

const backupPragma = "_pragma=busy_timeout(5000)"

func backupSQLite(ctx context.Context, dsn, destPath string) (int64, error) {
	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return 0, err
	}
	// VACUUM INTO refuses to overwrite. Write to a temp name and rename, so a
	// backup interrupted halfway never replaces a good one with a partial file.
	tmp := destPath + ".partial"
	if err := removePartial(tmp); err != nil {
		return 0, err
	}
	size, err := backupTo(ctx, dsn, tmp, destPath)
	if err != nil {
		_ = removePartial(tmp)
		return 0, err
	}
	return size, nil
}

func backupTo(ctx context.Context, dsn, tmp, destPath string) (int64, error) {
	// A connection of its own: on the shared one, VACUUM INTO held up every API
	// call for as long as the copy took. In WAL mode it is an ordinary reader.
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return 0, err
	}
	defer db.Close()

	before, err := rowCounts(ctx, db)
	if err != nil {
		return 0, err
	}
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, tmp); err != nil {
		return 0, fmt.Errorf("vacuum into: %w", err)
	}
	after, err := rowCounts(ctx, db)
	if err != nil {
		return 0, err
	}
	if err := checkSQLiteFile(ctx, tmp); err != nil {
		return 0, fmt.Errorf("backup failed verification: %w", err)
	}
	got, err := sqliteFileCounts(ctx, tmp)
	if err != nil {
		return 0, err
	}
	if err := checkCounts(got, before, after); err != nil {
		return 0, fmt.Errorf("backup failed verification: %w", err)
	}
	if err := publishFile(tmp, destPath); err != nil {
		return 0, err
	}
	fi, err := os.Stat(destPath)
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

func rowCounts(ctx context.Context, q querier) (map[string]int64, error) {
	counts := make(map[string]int64, len(recoveryTables))
	for _, table := range recoveryTables {
		var n int64
		if err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil {
			return nil, fmt.Errorf("count %s: %w", table, err)
		}
		counts[table] = n
	}
	return counts, nil
}

// checkCounts compares a backup with the live database. Writes continue during
// a backup, so each count has to lie between the ones taken before and after.
func checkCounts(got, before, after map[string]int64) error {
	for _, table := range recoveryTables {
		lo, hi := min(before[table], after[table]), max(before[table], after[table])
		if n := got[table]; n < lo || n > hi {
			return fmt.Errorf("backup has %d rows in %s, the database has %d to %d", n, table, lo, hi)
		}
	}
	return nil
}

// VerifyBackup checks that a backup could be restored: the file is intact, the
// tables exist, and it holds at least one org. It opens the file read-only and
// does not migrate it.
//
// A backup nobody has restored is not a backup. This is cheap enough to run on
// every snapshot, so "the backup ran" and "the backup works" stop being
// different claims discovered months apart.
//
// A file that fails is renamed to *.bad, so that rotation cannot count it as
// one of the good copies and delete a real one in its favour.
func VerifyBackup(ctx context.Context, path string) error {
	err := verifyBackupFile(ctx, path)
	if err == nil {
		return nil
	}
	// Being interrupted, or not being able to run pg_restore, says nothing about
	// the file.
	if ctx.Err() != nil || errors.Is(err, errVerifyUnavailable) || errors.Is(err, os.ErrNotExist) {
		return err
	}
	if rerr := os.Rename(path, path+badBackupExt); rerr != nil {
		return errors.Join(err, fmt.Errorf("quarantine: %w", rerr))
	}
	return fmt.Errorf("%w (moved to %s)", err, path+badBackupExt)
}

// errVerifyUnavailable means the check itself could not run.
var errVerifyUnavailable = errors.New("backup verification unavailable")

func verifyBackupFile(ctx context.Context, path string) error {
	isDump, err := isPGDump(path)
	if err != nil {
		return err
	}
	if isDump || strings.HasSuffix(path, pgBackupExt) {
		return verifyPGDump(ctx, "pg_restore", path)
	}
	if err := checkSQLiteFile(ctx, path); err != nil {
		return err
	}
	counts, err := sqliteFileCounts(ctx, path)
	if err != nil {
		return err
	}
	if counts["orgs"] == 0 {
		return fmt.Errorf("backup contains no orgs")
	}
	return nil
}

// openSQLiteFile opens a finished database file without the ability to change
// it: no migration, no -wal or -shm files beside it.
func openSQLiteFile(path string) (*sql.DB, error) {
	// SQLite treats a zero-byte file as a valid empty database.
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Size() == 0 {
		return nil, fmt.Errorf("%s is empty", path)
	}
	return sql.Open("sqlite", sqliteFileURI(path, "mode=ro&immutable=1"))
}

// checkSQLiteFile runs SQLite's own integrity check and looks for the tables a
// restore needs.
func checkSQLiteFile(ctx context.Context, path string) error {
	db, err := openSQLiteFile(path)
	if err != nil {
		return err
	}
	defer db.Close()
	var result string
	if err := db.QueryRowContext(ctx, `PRAGMA integrity_check(1)`).Scan(&result); err != nil {
		return fmt.Errorf("integrity check: %w", err)
	}
	if result != "ok" {
		return fmt.Errorf("integrity check: %s", result)
	}
	required := recoveryTables
	// A backup from before versioned migrations has no ledger tables.
	if v, err := schemaVersionOf(ctx, db, "sqlite"); err != nil {
		return err
	} else if v >= 2 {
		required = append(append([]string(nil), recoveryTables...), ledgerTables...)
	}
	for _, table := range required {
		ok, err := hasTable(ctx, db, "sqlite", table)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("table %s is missing", table)
		}
	}
	return nil
}

func sqliteFileCounts(ctx context.Context, path string) (map[string]int64, error) {
	db, err := openSQLiteFile(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	return rowCounts(ctx, db)
}

// publishFile makes a finished file durable and gives it its final name. The
// file is flushed before the rename and the directory after it; otherwise a
// power cut can leave the final name pointing at missing data.
func publishFile(tmp, dest string) error {
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	if err := fsyncPath(tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		return err
	}
	return fsyncPath(filepath.Dir(dest))
}

func fsyncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func removeIfExists(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// removePartial deletes an unfinished copy and SQLite's journal for it.
func removePartial(tmp string) error {
	return errors.Join(removeIfExists(tmp), removeIfExists(tmp+"-journal"))
}

// backupFile matches the names that BackupNameFor makes.
var backupFile = regexp.MustCompile(`^(.*)\d{8}T\d{6}Z\.(?:db|dump)$`)

// removeStalePartials deletes the unfinished copies that killed backups left
// beside destPath and that are at least minAge old. Each attempt has a name of
// its own, so nothing would ever overwrite them. It has to happen before a
// backup rather than after one: once they have filled the disk none succeeds.
func removeStalePartials(destPath string, minAge time.Duration) error {
	m := backupFile.FindStringSubmatch(filepath.Base(destPath))
	if m == nil {
		return nil // a name somebody chose; there is no series to clean up
	}
	dir := filepath.Dir(destPath)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		name, partial := strings.CutSuffix(strings.TrimSuffix(e.Name(), "-journal"), ".partial")
		if old := backupFile.FindStringSubmatch(name); !partial || old == nil || old[1] != m[1] {
			continue
		}
		if fi, err := e.Info(); err != nil || !fi.Mode().IsRegular() || time.Since(fi.ModTime()) < minAge {
			continue // gone already, or possibly still being written
		}
		errs = append(errs, removeIfExists(filepath.Join(dir, e.Name())))
	}
	return errors.Join(errs...)
}

func isPGDump(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	magic := make([]byte, 5)
	if _, err := io.ReadFull(f, magic); err != nil {
		return false, nil // shorter than any header; the caller's checks reject it
	}
	return bytes.Equal(magic, []byte("PGDMP")), nil
}

// RotateBackups keeps the newest `keep` backups matching prefix in dir, and a
// couple of the files that failed verification. Unbounded backups fill the disk
// that the node is also running sandboxes on, which turns a safety measure into
// an outage.
func RotateBackups(dir, prefix string, keep int) ([]string, error) {
	keep = max(keep, 1)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	byExt := map[string][]string{}
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), prefix) {
			ext := filepath.Ext(e.Name())
			byExt[ext] = append(byExt[ext], e.Name())
		}
	}
	var removed []string
	var errs []error
	for ext, n := range map[string]int{sqliteBackupExt: keep, pgBackupExt: keep, badBackupExt: keepBadBackups} {
		names := byExt[ext]
		// Names embed a sortable timestamp, so lexical order is chronological.
		sort.Sort(sort.Reverse(sort.StringSlice(names)))
		for i := n; i < len(names); i++ {
			p := filepath.Join(dir, names[i])
			if err := os.Remove(p); err != nil {
				errs = append(errs, err)
				continue
			}
			removed = append(removed, p)
		}
	}
	return removed, errors.Join(errs...)
}

// BackupName is the timestamped file name for a SQLite snapshot taken at t.
func BackupName(prefix string, t time.Time) string {
	return prefix + t.UTC().Format("20060102T150405Z") + sqliteBackupExt
}

// BackupNameFor is BackupName with the extension that st's backups use.
func BackupNameFor(st Store, prefix string, t time.Time) string {
	name := BackupName(prefix, t)
	if s, ok := st.(*sqlStore); ok && s.dialect == "postgres" {
		return strings.TrimSuffix(name, sqliteBackupExt) + pgBackupExt
	}
	return name
}
