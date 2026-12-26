package store

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const pgBackupLockKey int64 = 0x5355425354524157

// stalePartialAge is how long an unfinished dump must have been left alone
// before it counts as abandoned.
const stalePartialAge = 6 * time.Hour

// PGBackupOptions configures logical backups of the cell database.
type PGBackupOptions struct {
	DumpBin    string // default "pg_dump"
	RestoreBin string // default "pg_restore"
	// VerifyDSN, if set, names a scratch database that every dump is restored
	// into and compared with the source. Its contents are dropped each time, so
	// its name must end in "_verify".
	VerifyDSN string
}

// PGBackup writes pg_dump archives of a Postgres store.
type PGBackup struct {
	dsn  string
	db   *sql.DB
	opts PGBackupOptions
}

func NewPGBackup(dsn string, db *sql.DB, opts PGBackupOptions) *PGBackup {
	if opts.DumpBin == "" {
		opts.DumpBin = "pg_dump"
	}
	if opts.RestoreBin == "" {
		opts.RestoreBin = "pg_restore"
	}
	return &PGBackup{dsn: dsn, db: db, opts: opts}
}

// ConfigurePGBackup sets the backup options of a store opened with
// OpenPostgres. Call it once, before the first backup.
func ConfigurePGBackup(st Store, opts PGBackupOptions) error {
	s, ok := st.(*sqlStore)
	if !ok || s.dialect != "postgres" {
		return errors.New("not a postgres store")
	}
	s.pg = NewPGBackup(s.pg.dsn, s.db, opts)
	return nil
}

// CheckBackup reports whether a backup could run at all. Call it at startup:
// otherwise a missing or outdated pg_dump shows up only as backups that never
// appear. It returns nil for SQLite, which needs no external tools.
func CheckBackup(ctx context.Context, st Store) error {
	s, ok := st.(*sqlStore)
	if !ok {
		return errors.New("store does not support backups")
	}
	if s.dialect != "postgres" {
		return nil
	}
	return s.pg.Check(ctx)
}

// Check verifies that both tools exist and that pg_dump is new enough: it
// refuses to dump a server with a higher major version than its own.
func (b *PGBackup) Check(ctx context.Context) error {
	var num int
	if err := b.db.QueryRowContext(ctx, `SELECT current_setting('server_version_num')::int`).Scan(&num); err != nil {
		return fmt.Errorf("server version: %w", err)
	}
	server := num / 10000
	for _, bin := range []string{b.opts.DumpBin, b.opts.RestoreBin} {
		out, err := exec.CommandContext(ctx, bin, "--version").Output()
		if err != nil {
			return fmt.Errorf("%s: %w", bin, err)
		}
		m := regexp.MustCompile(`(\d+)(\.\d+)*`).FindSubmatch(out)
		if m == nil {
			return fmt.Errorf("%s: cannot read version from %q", bin, bytes.TrimSpace(out))
		}
		if major, _ := strconv.Atoi(string(m[1])); major < server {
			return fmt.Errorf("%s is version %d but the server is version %d", bin, major, server)
		}
	}
	return nil
}

// Backup dumps the database to destPath. One replica at a time does this; the
// others get ErrBackupBusy.
func (b *PGBackup) Backup(ctx context.Context, destPath string) (int64, error) {
	var size int64
	got, err := withTryLock(ctx, b.db, pgBackupLockKey, func() error {
		var err error
		size, err = b.dump(ctx, destPath)
		return err
	})
	if err == nil && !got {
		err = ErrBackupBusy
	}
	return size, err
}

func (b *PGBackup) dump(ctx context.Context, destPath string) (int64, error) {
	conn, err := pgToolConn(b.dsn)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return 0, err
	}
	// The lock covers one database, and two cells may share the directory.
	if err := removeStalePartials(destPath, stalePartialAge); err != nil {
		return 0, err
	}
	tmp := destPath + ".partial"
	if err := removeIfExists(tmp); err != nil {
		return 0, err
	}
	// Created here so it is private from the first byte; pg_dump keeps the mode
	// of a file that already exists.
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	defer os.Remove(tmp) // a no-op once the file has its final name

	before, err := rowCounts(ctx, b.db)
	if err != nil {
		return 0, err
	}
	args := append(conn.flags(), "--dbname="+conn.database, "--format=custom", "--no-owner", "--no-password", "--file="+tmp)
	if err := runPGTool(ctx, conn, b.opts.DumpBin, args...); err != nil {
		return 0, err
	}
	after, err := rowCounts(ctx, b.db)
	if err != nil {
		return 0, err
	}
	if err := verifyPGDump(ctx, b.opts.RestoreBin, tmp); err != nil {
		return 0, fmt.Errorf("backup failed verification: %w", err)
	}
	if b.opts.VerifyDSN != "" {
		if err := b.restoreAndCompare(ctx, tmp, before, after); err != nil {
			return 0, fmt.Errorf("backup failed test restore: %w", err)
		}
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

// verifyPGDump reads the whole archive and checks its table of contents.
// `pg_restore --list` alone reads only the header, so it accepts a dump whose
// data was cut off; rendering it to SQL has to read and decompress every row.
func verifyPGDump(ctx context.Context, restoreBin, path string) error {
	if fi, err := os.Stat(path); err != nil {
		return err
	} else if fi.Size() == 0 {
		return fmt.Errorf("%s is empty", path)
	}
	var list bytes.Buffer
	if err := runVerifyTool(ctx, &list, restoreBin, "--list", path); err != nil {
		return err
	}
	for _, table := range append(append([]string(nil), recoveryTables...), ledgerTables...) {
		// "3466; 0 16394 TABLE DATA public orgs postgres"
		if !regexp.MustCompile(`TABLE DATA \S+ ` + table + ` `).Match(list.Bytes()) {
			return fmt.Errorf("table %s is missing from the dump", table)
		}
	}
	return runVerifyTool(ctx, nil, restoreBin, "--file="+os.DevNull, path)
}

func runVerifyTool(ctx context.Context, stdout *bytes.Buffer, bin string, args ...string) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if stdout != nil {
		cmd.Stdout = stdout
	}
	err := cmd.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return fmt.Errorf("%w: %v", errVerifyUnavailable, err)
	}
	if err != nil {
		return fmt.Errorf("pg_restore: %w: %s", err, firstLine(stderr.String()))
	}
	return nil
}

func (b *PGBackup) restoreAndCompare(ctx context.Context, dump string, before, after map[string]int64) error {
	target, err := pgToolConn(b.opts.VerifyDSN)
	if err != nil {
		return err
	}
	// The restore drops what it finds there. A mistyped DSN must not be able to
	// do that to a database that matters.
	if !strings.HasSuffix(target.database, "_verify") {
		return fmt.Errorf("verify database %q must have a name ending in _verify", target.database)
	}
	args := append(target.flags(), "--dbname="+target.database, "--clean", "--if-exists",
		"--no-owner", "--no-password", "--exit-on-error", dump)
	if err := runPGTool(ctx, target, b.opts.RestoreBin, args...); err != nil {
		return err
	}
	db, err := sql.Open("pgx", b.opts.VerifyDSN)
	if err != nil {
		return err
	}
	defer db.Close()
	got, err := rowCounts(ctx, db)
	if err != nil {
		return err
	}
	return checkCounts(got, before, after)
}

// pgConn is a DSN split into what may appear on a command line and what may
// not: argv is readable by every user on the host.
type pgConn struct {
	host, user, database, password string
	port                           uint16
	tls                            []string // PGSSL* environment entries
}

func (c *pgConn) flags() []string {
	return []string{"--host=" + c.host, "--port=" + strconv.Itoa(int(c.port)), "--username=" + c.user}
}

// tlsParams maps the DSN settings that pgx resolves into a tls.Config, which
// cannot be handed to another program, to the variables libpq reads.
var tlsParams = map[string]string{
	"sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT",
	"sslkey": "PGSSLKEY", "sslsni": "PGSSLSNI",
}

func pgToolConn(dsn string) (*pgConn, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		// pgx's message can quote the DSN.
		return nil, errors.New("invalid postgres DSN")
	}
	c := &pgConn{host: cfg.Host, port: cfg.Port, user: cfg.User, database: cfg.Database, password: cfg.Password}
	if c.database == "" {
		c.database = c.user
	}
	for param, env := range tlsParams {
		v := dsnParam(dsn, param)
		if v == "" {
			v = os.Getenv(env)
		}
		if v != "" {
			c.tls = append(c.tls, env+"="+v)
		}
	}
	return c, nil
}

var keywordParam = regexp.MustCompile(`(\w+)\s*=\s*('(?:[^'\\]|\\.)*'|\S+)`)

// dsnParam reads one setting from a URL or keyword/value DSN.
func dsnParam(dsn, name string) string {
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return ""
		}
		return u.Query().Get(name)
	}
	for _, m := range keywordParam.FindAllStringSubmatch(dsn, -1) {
		if m[1] == name {
			v := strings.TrimSuffix(strings.TrimPrefix(m[2], "'"), "'")
			return regexp.MustCompile(`\\(.)`).ReplaceAllString(v, "$1")
		}
	}
	return ""
}

func runPGTool(ctx context.Context, c *pgConn, bin string, args ...string) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	// A minimal environment: the cell's own holds unrelated secrets.
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "PGPASSWORD=" + c.password}, c.tls...)
	cmd.WaitDelay = 10 * time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s: %w: %s", filepath.Base(bin), err, firstLine(stderr.String()))
	}
	return nil
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return line
}
