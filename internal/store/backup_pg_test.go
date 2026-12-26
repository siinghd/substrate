package store

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPGToolConn(t *testing.T) {
	for _, dsn := range []string{
		"postgres://cell:s3cret%20x@db.internal:6543/substrate?sslmode=verify-full&application_name=cell",
		"host=db.internal port=6543 user=cell password='s3cret x' dbname=substrate sslmode='verify-full'",
	} {
		// verify-full without a root certificate still parses; nothing connects.
		c, err := pgToolConn(dsn)
		must(t, err)
		if c.host != "db.internal" || c.port != 6543 || c.user != "cell" || c.database != "substrate" || c.password != "s3cret x" {
			t.Errorf("parsed %+v", c)
		}
		if !strings.Contains(strings.Join(c.tls, " "), "PGSSLMODE=verify-full") {
			t.Errorf("sslmode was lost, so pg_dump would connect with weaker TLS: %v", c.tls)
		}
		if strings.Contains(strings.Join(c.flags(), " "), "s3cret") {
			t.Errorf("password on the command line: %v", c.flags())
		}
	}
	if _, err := pgToolConn("postgres://u:hunter2@host:notaport/db"); err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Errorf("error for a bad DSN: %v", err)
	}
}

func hasPGTools(t *testing.T) {
	t.Helper()
	for _, bin := range []string{"pg_dump", "pg_restore"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not installed", bin)
		}
	}
}

func TestPostgresBackup(t *testing.T) {
	st := openPG(t)
	hasPGTools(t)
	ctx := context.Background()
	seedTenant(t, st, "org_1", "prj_1", 5)
	must(t, st.CreateSandbox(ctx, newSandbox("org_1", "prj_1", "sb_1")))
	must(t, CheckBackup(ctx, st))

	// A pg_dump that records how it was called and then does the real work.
	dir := t.TempDir()
	argv := filepath.Join(dir, "argv")
	real, _ := exec.LookPath("pg_dump")
	wrapper := filepath.Join(dir, "pg_dump")
	must(t, os.WriteFile(wrapper, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > "+argv+"\nexec "+real+" \"$@\"\n"), 0o755))
	must(t, ConfigurePGBackup(st, PGBackupOptions{DumpBin: wrapper}))

	dest := filepath.Join(dir, BackupNameFor(st, "substrate-", jan1))
	if !strings.HasSuffix(dest, ".dump") {
		t.Fatalf("backup name %s", dest)
	}
	size, err := st.(Backuper).Backup(ctx, dest)
	if err != nil || size == 0 {
		t.Fatalf("backup: %d bytes, %v", size, err)
	}
	if fi, _ := os.Stat(dest); fi.Mode().Perm() != 0o600 {
		t.Errorf("backup mode is %o", fi.Mode().Perm())
	}
	called, err := os.ReadFile(argv)
	must(t, err)
	conn, err := pgToolConn(st.(*sqlStore).pg.dsn)
	must(t, err)
	if conn.password == "" || strings.Contains(string(called), conn.password) {
		t.Error("the password is visible in pg_dump's arguments")
	}
	must(t, VerifyBackup(ctx, dest))

	// Another replica is dumping.
	_, err = withTryLock(ctx, st.(*sqlStore).db, pgBackupLockKey, func() error {
		_, err := st.(Backuper).Backup(ctx, dest+"2")
		if !errors.Is(err, ErrBackupBusy) {
			t.Errorf("concurrent backup: %v, want ErrBackupBusy", err)
		}
		return nil
	})
	must(t, err)

	b, err := os.ReadFile(dest)
	must(t, err)
	must(t, os.WriteFile(dest, b[:len(b)-len(b)/4], 0o600))
	if err := VerifyBackup(ctx, dest); err == nil {
		t.Error("a truncated dump verified")
	}
	if _, err := os.Stat(dest + ".bad"); err != nil {
		t.Errorf("a truncated dump stays in rotation: %v", err)
	}
}

// TestPostgresBackupRestores restores into a second database and compares.
func TestPostgresBackupRestores(t *testing.T) {
	st := openPG(t)
	hasPGTools(t)
	ctx := context.Background()
	seedTenant(t, st, "org_1", "prj_1", 5)
	s := st.(*sqlStore)

	db := "sub_" + strings.ToLower(t.Name()) + "_verify"
	run := func(q string) {
		if _, err := s.db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	run(`DROP DATABASE IF EXISTS ` + db)
	run(`CREATE DATABASE ` + db)
	t.Cleanup(func() { run(`DROP DATABASE IF EXISTS ` + db) })
	conn, err := pgToolConn(s.pg.dsn)
	must(t, err)
	verifyDSN := strings.Replace(s.pg.dsn, "/"+conn.database+"?", "/"+db+"?", 1)

	dest := filepath.Join(t.TempDir(), "a.dump")
	must(t, ConfigurePGBackup(st, PGBackupOptions{VerifyDSN: verifyDSN}))
	for i := 0; i < 2; i++ { // the second run replaces the first one's restore
		if _, err := st.(Backuper).Backup(ctx, dest); err != nil {
			t.Fatal(err)
		}
	}
	must(t, ConfigurePGBackup(st, PGBackupOptions{VerifyDSN: s.pg.dsn}))
	if _, err := st.(Backuper).Backup(ctx, dest); err == nil || !strings.Contains(err.Error(), "_verify") {
		t.Fatalf("restored over the source database: %v", err)
	}
}

func TestPostgresBackupWithoutTools(t *testing.T) {
	st := openPG(t)
	must(t, ConfigurePGBackup(st, PGBackupOptions{DumpBin: "/nonexistent/pg_dump"}))
	if err := CheckBackup(context.Background(), st); err == nil {
		t.Error("a missing pg_dump passed the startup check")
	}
	dest := filepath.Join(t.TempDir(), "a.dump")
	if _, err := st.(Backuper).Backup(context.Background(), dest); err == nil {
		t.Error("backup without pg_dump succeeded")
	}
	if left, _ := filepath.Glob(dest + "*"); len(left) != 0 {
		t.Errorf("a failed backup left %v", left)
	}
}

// TestPostgresBackupRemovesAbandonedDumps does not need pg_dump: the clean-up has
// to happen even when the dump then fails, or a full disk stays full.
func TestPostgresBackupRemovesAbandonedDumps(t *testing.T) {
	st := openPG(t)
	must(t, ConfigurePGBackup(st, PGBackupOptions{DumpBin: "false"}))
	dir := t.TempDir()
	put := func(hour int, age time.Duration) string {
		path := filepath.Join(dir, BackupNameFor(st, "substrate-cell-", jan1.Add(time.Duration(hour)*time.Hour))+".partial")
		must(t, os.WriteFile(path, []byte("x"), 0o600))
		at := time.Now().Add(-age)
		must(t, os.Chtimes(path, at, at))
		return path
	}
	abandoned, active := put(1, 7*time.Hour), put(2, time.Minute)
	if _, err := st.(Backuper).Backup(context.Background(), filepath.Join(dir, BackupNameFor(st, "substrate-cell-", jan1))); err == nil {
		t.Fatal("a failing pg_dump made a backup")
	}
	if _, err := os.Stat(abandoned); !os.IsNotExist(err) {
		t.Errorf("the abandoned dump is still there: %v", err)
	}
	if _, err := os.Stat(active); err != nil {
		t.Errorf("a dump that another cell may be writing was deleted: %v", err)
	}
}
