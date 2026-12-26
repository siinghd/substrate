package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

var errBadConn = driver.ErrBadConn

// querier is what *sql.DB, *sql.Conn and *sql.Tx have in common.
type querier interface {
	ExecContext(ctx context.Context, q string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, q string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, q string, args ...any) *sql.Row
}

// sqlStore implements Store over database/sql with a dialect flag. Postgres
// gets ?-placeholders rewritten to $n.
type sqlStore struct {
	// db takes every write. On SQLite it holds one connection, because SQLite
	// allows one writer and queueing in the pool beats retrying SQLITE_BUSY.
	db *sql.DB
	// rdb serves reads outside a transaction. On SQLite it is a separate
	// read-only pool: WAL readers run alongside the writer, so authentication
	// and reconcile no longer wait behind a prune. On Postgres it is db.
	rdb *sql.DB
	// tx is set on the copy of the store that is handed to a Tx callback.
	tx      *sql.Tx
	dialect string // sqlite | postgres
	path    string // sqlite file
	pg      *PGBackup
}

// OpenSQLite opens the single-node store, migrating it if necessary.
func OpenSQLite(path string) (Store, error) { return OpenSQLiteWith(path, OpenOptions{}) }

// OpenSQLiteWith is OpenSQLite with explicit options.
func OpenSQLiteWith(path string, opts OpenOptions) (Store, error) {
	// Held until the schema is in place; see lockForOpen.
	unlock, err := lockForOpen(path, migrationLockWait)
	if err != nil {
		return nil, err
	}
	defer unlock()
	// synchronous(FULL): with NORMAL a WAL commit is not synced, so a power cut
	// could undo a destroy, a key revocation or a pause that was already
	// acknowledged. Frequent writes such as usage are batched, so few pay for it.
	const pragmas = "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)"
	// _txlock=immediate: a transaction that reads before it writes must take the
	// write lock first, or two processes can both read, both try to upgrade, and
	// one fails with SQLITE_BUSY however long the timeout is.
	db, err := sql.Open("sqlite", path+pragmas+"&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &sqlStore{db: db, dialect: "sqlite", path: path}
	if err := s.migrate(context.Background(), opts); err != nil {
		db.Close()
		return nil, err
	}
	rdb, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=query_only(ON)")
	if err != nil {
		db.Close()
		return nil, err
	}
	rdb.SetMaxOpenConns(8)
	rdb.SetMaxIdleConns(8)
	s.rdb = rdb
	return s, nil
}

// lockForOpen makes processes that open one database file take turns until its
// schema is in place, as the advisory lock does on Postgres. SQLite cannot do it:
// the switch to WAL reports SQLITE_BUSY without waiting, and between two
// migrations a new database looks like an old one that needs a snapshot.
//
// The lock file stays: removing it would let two openers lock different files.
func lockForOpen(path string, wait time.Duration) (unlock func(), err error) {
	if path == "" || strings.Contains(path, ":memory:") || strings.Contains(path, "mode=memory") {
		return func() {}, nil // private to this process
	}
	f, err := os.OpenFile(path+".open-lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock database for opening: %w", err)
	}
	for deadline := time.Now().Add(wait); ; time.Sleep(10 * time.Millisecond) {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { f.Close() }, nil // closing releases the lock
		}
		busy := errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR)
		if !busy || time.Now().After(deadline) {
			f.Close()
			return nil, fmt.Errorf("lock %s, held by another process that is opening the database: %w", f.Name(), err)
		}
	}
}

// OpenPostgres opens the cell's store.
//
// The pgx driver is registered by THIS package (see the blank import at the top
// of the file), not by callers. It used to be registered only in cmd/cell, so
// any other consumer of OpenPostgres -- including a test -- got
// `sql: unknown driver "pgx"` at runtime with nothing to point at the cause.
// The package that opens the database should be the package that registers its
// driver.
func OpenPostgres(dsn string) (Store, error) { return OpenPostgresWith(dsn, OpenOptions{}) }

// OpenPostgresWith is OpenPostgres with explicit options.
func OpenPostgresWith(dsn string, opts OpenOptions) (Store, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(32)
	s := &sqlStore{db: db, rdb: db, dialect: "postgres"}
	if err := s.migrate(context.Background(), opts); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	s.pg = NewPGBackup(dsn, db, PGBackupOptions{})
	return s, nil
}

func (s *sqlStore) Close() error {
	if s.rdb == s.db {
		return s.db.Close()
	}
	return errors.Join(s.rdb.Close(), s.db.Close())
}

// Tx runs fn with a Store whose every call is part of one transaction, and
// commits if fn returns nil. Use it when two changes must succeed together,
// such as an admin action and its audit row.
//
// fn must use only the Store it is given. Writing through the outer one inside
// fn deadlocks on SQLite, which has a single write connection.
func (s *sqlStore) Tx(ctx context.Context, fn func(Store) error) error {
	return s.inTx(ctx, func(t *sqlStore) error { return fn(t) })
}

// inTx is Tx for this package. Methods that need a transaction of their own
// join the caller's when there is one.
func (s *sqlStore) inTx(ctx context.Context, fn func(*sqlStore) error) error {
	if s.tx != nil {
		return fn(s)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	t := *s
	t.tx = tx
	if err := fn(&t); err != nil {
		return err
	}
	return tx.Commit()
}

// readTx gives fn one consistent view across several reads.
func (s *sqlStore) readTx(ctx context.Context, fn func(*sqlStore) error) error {
	if s.tx != nil {
		return fn(s)
	}
	opts := &sql.TxOptions{}
	if s.dialect == "postgres" {
		opts = &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	}
	tx, err := s.rdb.BeginTx(ctx, opts)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	t := *s
	t.tx = tx
	return fn(&t)
}

func (s *sqlStore) writer() querier {
	if s.tx != nil {
		return s.tx
	}
	return s.db
}

func (s *sqlStore) reader() querier {
	if s.tx != nil {
		return s.tx
	}
	return s.rdb
}

func (s *sqlStore) exec(ctx context.Context, q string, args ...any) (sql.Result, error) {
	return s.writer().ExecContext(ctx, rewrite(s.dialect, q), cleanArgs(args)...)
}

func (s *sqlStore) query(ctx context.Context, q string, args ...any) (*sql.Rows, error) {
	return s.reader().QueryContext(ctx, rewrite(s.dialect, q), cleanArgs(args)...)
}

func (s *sqlStore) queryRow(ctx context.Context, q string, args ...any) *sql.Row {
	return s.reader().QueryRowContext(ctx, rewrite(s.dialect, q), cleanArgs(args)...)
}

// execAffected runs a write and reports how many rows it touched.
func (s *sqlStore) execAffected(ctx context.Context, q string, args ...any) (int64, error) {
	res, err := s.exec(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// cleanArgs makes string arguments storable on both dialects. Postgres rejects
// NUL and invalid UTF-8 in TEXT while SQLite stores them, so one bad event used
// to fail a whole batch on the cell only. Bad bytes are replaced rather than
// removed so that two different inputs are not merged into one valid value.
func cleanArgs(args []any) []any {
	var out []any
	for i, a := range args {
		str, ok := a.(string)
		if !ok || (utf8.ValidString(str) && strings.IndexByte(str, 0) < 0) {
			continue
		}
		if out == nil {
			out = append([]any(nil), args...)
		}
		out[i] = strings.ReplaceAll(strings.ToValidUTF8(str, "\uFFFD"), "\x00", "\uFFFD")
	}
	if out == nil {
		return args
	}
	return out
}

func rewrite(dialect, q string) string {
	if dialect != "postgres" {
		return q
	}
	n := 0
	var b strings.Builder
	for i := 0; i < len(q); i++ {
		if q[i] == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
		} else {
			b.WriteByte(q[i])
		}
	}
	return b.String()
}

// placeholders returns "?,?,?" for n arguments.
func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

// sqliteFileURI names a file for SQLite with every character taken literally.
func sqliteFileURI(path string, query string) string {
	return (&url.URL{Scheme: "file", Opaque: (&url.URL{Path: path}).EscapedPath(), RawQuery: query}).String()
}

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return ms(*t)
}

func scanNullTime(src any) *time.Time {
	if v, ok := src.(int64); ok {
		t := fromMS(v)
		return &t
	}
	return nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	msg := err.Error()
	if strings.Contains(msg, "UNIQUE constraint failed") || strings.Contains(msg, "duplicate key") {
		return ErrConflict
	}
	return err
}
