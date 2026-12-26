package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

func gauge(t *testing.T, name string) float64 {
	t.Helper()
	families, err := prometheus.DefaultGatherer.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		if f.GetName() == name {
			return f.GetMetric()[0].GetGauge().GetValue()
		}
	}
	t.Fatalf("no metric %s", name)
	return 0
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// The outcome of a backup was only a log line, so nothing could alert.
func TestBackupOutcomeIsAMetric(t *testing.T) {
	st, dir := testStore(t), filepath.Join(t.TempDir(), "backups")
	seedSandboxes(t, st, nil) // a copy without any organisation does not verify
	run := func(dir string, want float64) {
		t.Helper()
		b := newBackupLoop(st, config.BackupConfig{Dir: dir, Keep: 2, IntervalMins: 60}, testLog())
		g := newTasks()
		g.Go(b.run)
		waitFor(t, "the first backup", func() bool { return gauge(t, "substrate_backup_ok") == want })
		if !g.Stop(t.Context()) {
			t.Fatal("the loop did not stop")
		}
	}
	metrics.ObserveBackup(errors.New("none yet"), time.Now())
	run(dir, 1)
	copies, err := filepath.Glob(filepath.Join(dir, backupPrefix+"*.db"))
	if err != nil || len(copies) != 1 {
		t.Fatalf("copies %v, err %v", copies, err)
	}
	if err := store.VerifyBackup(context.Background(), copies[0]); err != nil {
		t.Fatal(err)
	}
	if last := gauge(t, "substrate_backup_last_success_timestamp_seconds"); time.Since(time.Unix(int64(last), 0)) > time.Minute {
		t.Errorf("last success = %v", last)
	}

	blocked := filepath.Join(t.TempDir(), "file")
	writeFile(t, blocked, "", 0o600)
	run(filepath.Join(blocked, "backups"), 0)
}

// Rotation keeps a fixed number. A backup per start would let a crash loop push
// out every copy from before the trouble began.
func TestRestartsDoNotUseUpTheBackups(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	b := &backupLoop{dir: dir, interval: time.Hour, log: testLog()}
	if d := b.firstDelay(now); d != 0 {
		t.Fatalf("no backup yet, but waits %s", d)
	}
	put := func(name string, age time.Duration) {
		path := filepath.Join(dir, name)
		writeFile(t, path, "x", 0o600)
		if err := os.Chtimes(path, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	put(backupPrefix+"old.db", 3*time.Hour)
	put(backupPrefix+"new.db.bad", time.Minute)
	put("other.db", time.Minute)
	if d := b.firstDelay(now); d != 0 {
		t.Fatalf("a backup is overdue, but waits %s", d)
	}
	put(backupPrefix+"new.db", 20*time.Minute)
	if d := b.firstDelay(now); d < 39*time.Minute || d > 41*time.Minute {
		t.Fatalf("waits %s, want 40m", d)
	}
}

// restoreFixture is a data directory whose database has moved on since the
// snapshot, with its write-ahead log still unmerged, as after a crash.
func restoreFixture(t *testing.T) (dir, snapshot string) {
	t.Helper()
	ctx := context.Background()
	dir = filepath.Join(t.TempDir(), "data")
	if err := prepareDataDir(dir); err != nil {
		t.Fatal(err)
	}
	st, err := openStore(dir, store.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	org := func(id string) {
		if err := st.CreateOrg(ctx, &store.Org{ID: id, Name: id, CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	org("org_before")
	snapshot = filepath.Join(t.TempDir(), "snapshot.db")
	if _, err := st.(store.Backuper).Backup(ctx, snapshot); err != nil {
		t.Fatal(err)
	}
	org("org_after")
	// Copied while open: closing would merge the log into the database.
	crashed := map[string][]byte{}
	for _, ext := range []string{"", "-wal", "-shm"} {
		if crashed[ext], err = os.ReadFile(databasePath(dir) + ext); err != nil {
			t.Fatal(err)
		}
	}
	st.Close()
	for ext, data := range crashed {
		writeFile(t, databasePath(dir)+ext, string(data), 0o600)
	}
	return dir, snapshot
}

func execSQL(t *testing.T, path, query string) {
	t.Helper()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(query); err != nil {
		t.Fatal(err)
	}
}

func orgIDs(t *testing.T, path string) string {
	t.Helper()
	st, err := store.OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	orgs, err := st.ListOrgs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, o := range orgs {
		ids = append(ids, o.ID)
	}
	return strings.Join(ids, " ")
}

// G50. Copying the snapshot over the database by hand left the old log beside
// it, which SQLite replays into the restored file.
func TestRestore(t *testing.T) {
	dir, snapshot := restoreFixture(t)
	kept, err := restoreDatabase(context.Background(), dir, snapshot, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, ext := range []string{"-wal", "-shm", restoringExt, copyExt} {
		if _, err := os.Stat(databasePath(dir) + ext); err == nil {
			t.Errorf("%s is still there", ext)
		}
	}
	if m := mode(t, databasePath(dir)); m != 0o600 {
		t.Errorf("mode %o", m)
	}
	if got := orgIDs(t, databasePath(dir)); got != "org_before" {
		t.Errorf("restored: %q", got)
	}
	// The replaced database is complete, including what was only in its log.
	if got := orgIDs(t, filepath.Join(kept, "substrate.db")); got != "org_after org_before" && got != "org_before org_after" {
		t.Errorf("kept: %q", got)
	}
}

func TestRestoreRefusesWhileANodeRuns(t *testing.T) {
	dir, snapshot := restoreFixture(t)
	lock, err := lockDataDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if _, err := restoreDatabase(context.Background(), dir, snapshot, time.Now()); !errors.Is(err, errLocked) {
		t.Fatalf("err = %v", err)
	}
	if got := orgIDs(t, databasePath(dir)); !strings.Contains(got, "org_after") {
		t.Fatalf("the live database was changed: %q", got)
	}
}

func TestBadSnapshotChangesNothing(t *testing.T) {
	dir, snapshot := restoreFixture(t)
	good, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	damaged := []byte(string(good))
	for i := 4096; i < len(damaged); i++ {
		damaged[i] ^= 0xff
	}
	for name, content := range map[string]string{
		"damaged": string(damaged), "truncated": string(good[:len(good)/2]), "text": "not a database at all", "empty": "",
	} {
		path := filepath.Join(t.TempDir(), "snapshot.db")
		writeFile(t, path, content, 0o600)
		if _, err := restoreDatabase(context.Background(), dir, path, time.Now()); err == nil {
			t.Fatalf("%s: restored", name)
		}
		// It may be the only copy; renaming it to .bad is not ours to do.
		if left, err := os.ReadFile(path); err != nil || string(left) != content {
			t.Errorf("%s: the snapshot itself was touched: %v", name, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), "restor") || strings.HasSuffix(e.Name(), ".bad") {
			t.Errorf("left behind: %s", e.Name())
		}
	}
	if got := orgIDs(t, databasePath(dir)); !strings.Contains(got, "org_after") {
		t.Errorf("the database was changed: %q", got)
	}
}

func TestSnapshotOfANewerNodedIsRefused(t *testing.T) {
	dir, snapshot := restoreFixture(t)
	execSQL(t, snapshot, `UPDATE schema_migrations SET id = 9999 WHERE id = (SELECT MAX(id) FROM schema_migrations)`)
	if _, err := restoreDatabase(context.Background(), dir, snapshot, time.Now()); !errors.Is(err, store.ErrSchemaTooNew) {
		t.Fatalf("err = %v", err)
	}
}

// Between removing the old files and putting the new one in place there may be
// no database. Starting then would create an empty one and lose every tenant.
func TestInterruptedRestoreIsNotAnEmptyNode(t *testing.T) {
	dir, snapshot := restoreFixture(t)
	db := databasePath(dir)
	if err := os.Rename(db, db+restoringExt); err != nil {
		t.Fatal(err)
	}
	if st, err := openStore(dir, store.OpenOptions{}); err == nil {
		st.Close()
		t.Fatal("started on an empty database")
	}
	if _, err := restoreDatabase(context.Background(), dir, snapshot, time.Now()); err != nil {
		t.Fatalf("running it again must finish the job: %v", err)
	}
	if got := orgIDs(t, db); got != "org_before" {
		t.Fatalf("restored: %q", got)
	}
}

// The operator's copy is complete, including what is only in the write-ahead
// log, private, and restorable.
func TestBackupCommandCopiesALiveDatabase(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "data")
	if err := prepareDataDir(dir); err != nil {
		t.Fatal(err)
	}
	lock, err := lockDataDir(dir) // as a running node does
	if err != nil {
		t.Fatal(err)
	}
	st, err := openStore(dir, store.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	add := func(id string) error {
		return st.CreateOrg(ctx, &store.Org{ID: id, Name: id, CreatedAt: time.Now()})
	}
	if err := add("org_first"); err != nil {
		t.Fatal(err)
	}
	stop, writes := make(chan struct{}), make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				writes <- nil
				return
			default:
			}
			if err := add(fmt.Sprintf("org_%d", i)); err != nil {
				writes <- err
				return
			}
		}
	}()
	out := t.TempDir()
	dest := filepath.Join(out, "copy.db")
	size, err := backupDatabase(ctx, dir, dest)
	close(stop)
	if werr := <-writes; werr != nil {
		t.Errorf("the node could not write during the backup: %v", werr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dest); err != nil || fi.Size() != size || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v, %v; reported %d bytes", fi, err, size)
	}
	if left, _ := os.ReadDir(out); len(left) != 1 {
		t.Errorf("left behind: %v", left)
	}
	st.Close()
	lock.Close()
	if _, err := restoreDatabase(ctx, dir, dest, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := orgIDs(t, databasePath(dir)); !strings.Contains(got, "org_first") {
		t.Errorf("restored: %q", got)
	}
}

func TestBackupCommandAfterACrash(t *testing.T) {
	dir, _ := restoreFixture(t)
	dest := filepath.Join(t.TempDir(), "copy.db")
	if _, err := backupDatabase(context.Background(), dir, dest); err != nil {
		t.Fatal(err)
	}
	if got := orgIDs(t, dest); !strings.Contains(got, "org_after") {
		t.Errorf("the copy lacks what was only in the log: %q", got)
	}
}

// A new noded is often unpacked while the old one still runs. Its backup must
// not upgrade the database under that process.
func TestBackupCommandDoesNotMigrate(t *testing.T) {
	dir, _ := restoreFixture(t)
	db := databasePath(dir)
	last := `(SELECT MAX(id) FROM schema_migrations)`
	execSQL(t, db, `DELETE FROM schema_migrations WHERE id = `+last)
	version := func(path string) (v int) {
		t.Helper()
		conn, err := sql.Open("sqlite", path)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.QueryRow(`SELECT MAX(id) FROM schema_migrations`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	want := version(db)
	if want >= store.SchemaVersion() {
		t.Fatalf("the fixture is at version %d already", want)
	}
	dest := filepath.Join(t.TempDir(), "copy.db")
	if _, err := backupDatabase(context.Background(), dir, dest); err != nil {
		t.Fatal(err)
	}
	if live, copied := version(db), version(dest); live != want || copied != want {
		t.Errorf("schema version: database %d, copy %d, want %d", live, copied, want)
	}
}

func TestBackupCommandRefuses(t *testing.T) {
	ctx := context.Background()
	dir, snapshot := restoreFixture(t)
	before, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backupDatabase(ctx, dir, snapshot); err == nil {
		t.Error("overwrote an existing file")
	}
	if after, err := os.ReadFile(snapshot); err != nil || string(after) != string(before) {
		t.Errorf("the existing file was changed: %v", err)
	}

	empty := t.TempDir()
	if _, err := backupDatabase(ctx, empty, filepath.Join(t.TempDir(), "copy.db")); err == nil {
		t.Error("backed up a database that does not exist")
	}
	if left, _ := os.ReadDir(empty); len(left) != 0 {
		t.Errorf("created %v", left)
	}

	writeFile(t, databasePath(dir)+restoringExt, "", 0o600)
	dest := filepath.Join(t.TempDir(), "copy.db")
	if _, err := backupDatabase(ctx, dir, dest); err == nil {
		t.Error("backed up a half restored database")
	}
	if _, err := os.Stat(dest); err == nil {
		t.Error("left a copy behind")
	}
}
