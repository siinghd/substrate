package store

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestBackupRestoresRealData: the only test that matters for a backup is
// whether the data comes back. Write rows, snapshot, open the snapshot as a
// fresh database, and read the rows out of it.
func TestBackupRestoresRealData(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := OpenSQLite(filepath.Join(dir, "live.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	now := time.Now()
	if err := st.CreateOrg(ctx, &Org{ID: "org_backup01", Name: "acme", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateProject(ctx, &Project{ID: "prj_backup01", OrgID: "org_backup01", Name: "prod", MaxSandboxes: 10, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateAPIKey(ctx, &APIKey{ID: "key_backup01", OrgID: "org_backup01", Kind: "org", KeyHash: "deadbeef", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(dir, "snap.db")
	size, err := st.(Backuper).Backup(ctx, dest)
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	if size <= 0 {
		t.Fatalf("backup is %d bytes", size)
	}
	if fi, _ := os.Stat(dest); fi != nil && fi.Mode().Perm() != 0o600 {
		t.Errorf("backup is mode %o; it holds every API key hash and account row", fi.Mode().Perm())
	}
	if err := VerifyBackup(ctx, dest); err != nil {
		t.Fatalf("verify: %v", err)
	}

	// RESTORE. Open the snapshot as its own database and read the data back.
	restored, err := OpenSQLite(dest)
	if err != nil {
		t.Fatalf("open restored: %v", err)
	}
	defer restored.Close()
	orgs, err := restored.ListOrgs(ctx)
	if err != nil || len(orgs) != 1 || orgs[0].Name != "acme" {
		t.Fatalf("org did not survive the backup: %+v (%v)", orgs, err)
	}
	projs, err := restored.ListProjects(ctx, "org_backup01")
	if err != nil || len(projs) != 1 {
		t.Fatalf("project did not survive: %+v (%v)", projs, err)
	}
	keys, err := restored.ListAPIKeys(ctx, "org_backup01")
	if err != nil || len(keys) != 1 {
		t.Fatalf("api key did not survive: %+v (%v)", keys, err)
	}
}

// TestBackupCapturesWritesAfterTheLastCheckpoint: the store runs in WAL mode,
// so a plain copy of the .db file silently omits recent commits and restores to
// an older state. Write, snapshot immediately, and demand the write is there.
func TestBackupCapturesWritesAfterTheLastCheckpoint(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, err := OpenSQLite(filepath.Join(dir, "live.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	for i := 0; i < 50; i++ {
		if err := st.CreateOrg(ctx, &Org{ID: "org_wal" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "0000", Name: "n", CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	dest := filepath.Join(dir, "snap.db")
	if _, err := st.(Backuper).Backup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	restored, err := OpenSQLite(dest)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	orgs, err := restored.ListOrgs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(orgs) != 50 {
		t.Fatalf("snapshot holds %d of 50 orgs: writes after the last WAL checkpoint were lost", len(orgs))
	}
}

// TestBackupDoesNotClobberAGoodSnapshotOnFailure: an interrupted backup must
// not leave a truncated file where a working one used to be.
func TestBackupDoesNotClobberAGoodSnapshotOnFailure(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st, _ := OpenSQLite(filepath.Join(dir, "live.db"))
	defer st.Close()
	st.CreateOrg(ctx, &Org{ID: "org_keepgood1", Name: "good", CreatedAt: time.Now()})

	dest := filepath.Join(dir, "snap.db")
	if _, err := st.(Backuper).Backup(ctx, dest); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(dest)

	// A destination the write cannot succeed into.
	if _, err := st.(Backuper).Backup(ctx, filepath.Join(dir, "nope\x00bad", "x.db")); err == nil {
		t.Fatal("expected a failure for an impossible path")
	}
	after, _ := os.ReadFile(dest)
	if len(after) != len(before) {
		t.Fatal("a failed backup damaged the previous good snapshot")
	}
	if err := VerifyBackup(ctx, dest); err != nil {
		t.Fatalf("previous snapshot no longer verifies: %v", err)
	}
}

func TestRotateBackupsKeepsNewest(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var names []string
	for i := 0; i < 10; i++ {
		n := BackupName("substrate-", base.Add(time.Duration(i)*time.Hour))
		os.WriteFile(filepath.Join(dir, n), []byte("x"), 0o600)
		names = append(names, n)
	}
	removed, err := RotateBackups(dir, "substrate-", 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 7 {
		t.Fatalf("removed %d, want 7", len(removed))
	}
	// The three NEWEST must survive; deleting the wrong end is the failure
	// that leaves you with only ancient backups.
	for _, keep := range names[7:] {
		if _, err := os.Stat(filepath.Join(dir, keep)); err != nil {
			t.Errorf("rotation deleted a recent backup %s", keep)
		}
	}
}

func backedUpNode(t *testing.T) (Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := OpenSQLite(filepath.Join(dir, "live.db"))
	must(t, err)
	t.Cleanup(func() { st.Close() })
	for i := 0; i < 200; i++ {
		must(t, st.CreateOrg(context.Background(), &Org{ID: strings.Repeat("x", 100) + time.Duration(i).String(), CreatedAt: jan1}))
	}
	dest := filepath.Join(dir, "substrate-20260101T000000Z.db")
	if _, err := st.(Backuper).Backup(context.Background(), dest); err != nil {
		t.Fatal(err)
	}
	return st, dest
}

// TestVerifyRejectsUnusableBackups: verification opened the file the way the
// node does, which creates and migrates whatever is missing, so it passed for
// a file that was absent, empty or half overwritten.
func TestVerifyRejectsUnusableBackups(t *testing.T) {
	ctx := context.Background()
	missing := filepath.Join(t.TempDir(), "missing.db")
	if err := VerifyBackup(ctx, missing); err == nil {
		t.Error("a missing file verified")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Errorf("verification created the file it was checking: %v", err)
	}

	for name, damage := range map[string]func([]byte) []byte{
		"empty":     func([]byte) []byte { return nil },
		"truncated": func(b []byte) []byte { return b[:len(b)/2] },
		"overwritten": func(b []byte) []byte {
			return append(b[:len(b)/2:len(b)/2], bytes.Repeat([]byte{0xa5}, len(b)-len(b)/2)...)
		},
		"not a database": func([]byte) []byte { return []byte("hello, this is not a database file") },
	} {
		t.Run(name, func(t *testing.T) {
			_, dest := backedUpNode(t)
			b, err := os.ReadFile(dest)
			must(t, err)
			must(t, os.WriteFile(dest, damage(b), 0o600))
			if err := VerifyBackup(ctx, dest); err == nil {
				t.Fatal("a damaged backup verified")
			}
			if _, err := os.Stat(dest + ".bad"); err != nil {
				t.Errorf("the damaged file was not set aside: %v", err)
			}
			if _, err := os.Stat(dest); !os.IsNotExist(err) {
				t.Errorf("rotation would still count the damaged file: %v", err)
			}
		})
	}

	t.Run("no orgs", func(t *testing.T) {
		dir := t.TempDir()
		st, err := OpenSQLite(filepath.Join(dir, "live.db"))
		must(t, err)
		must(t, st.Close())
		if err := VerifyBackup(ctx, filepath.Join(dir, "live.db")); err == nil {
			t.Fatal("a backup without a single org verified")
		}
	})
}

func TestVerifyDoesNotTouchAGoodBackup(t *testing.T) {
	_, dest := backedUpNode(t)
	before, err := os.ReadFile(dest)
	must(t, err)
	must(t, VerifyBackup(context.Background(), dest))
	after, err := os.ReadFile(dest)
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("verification changed the backup")
	}
	entries, err := os.ReadDir(filepath.Dir(dest))
	must(t, err)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), filepath.Base(dest)+"-") || strings.HasSuffix(e.Name(), ".partial") {
			t.Errorf("left %s behind", e.Name())
		}
	}

	// Being interrupted says nothing about the file.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := VerifyBackup(cancelled, dest); err == nil {
		t.Fatal("verified under a cancelled context")
	}
	if _, err := os.Stat(dest); err != nil {
		t.Fatalf("an interrupted check set a good backup aside: %v", err)
	}
}

func TestBackupDoesNotUseTheWriteConnection(t *testing.T) {
	st, dest := backedUpNode(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	must(t, st.Tx(ctx, func(Store) error { // the only write connection is now taken
		_, err := st.(Backuper).Backup(ctx, dest)
		return err
	}))
}

func TestBackupCountsMustMatch(t *testing.T) {
	counts := func(n int64) map[string]int64 {
		return map[string]int64{"orgs": n, "projects": 1, "api_keys": 1, "sandboxes": 1}
	}
	must(t, checkCounts(counts(5), counts(4), counts(6)))
	for _, n := range []int64{0, 3, 7} {
		if err := checkCounts(counts(n), counts(4), counts(6)); err == nil {
			t.Errorf("accepted %d orgs when the database had 4 to 6", n)
		}
	}
}

func TestRotateHandlesEachKindOfFile(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 5; i++ {
		base := strings.TrimSuffix(BackupName("substrate-", jan1.Add(time.Duration(i)*time.Hour)), ".db")
		for _, ext := range []string{".db", ".dump", ".db.bad"} {
			must(t, os.WriteFile(filepath.Join(dir, base+ext), []byte("x"), 0o600))
		}
	}
	must(t, os.WriteFile(filepath.Join(dir, "node.db.pre-upgrade-v0"), []byte("x"), 0o600))
	_, err := RotateBackups(dir, "substrate-", 3)
	must(t, err)
	for pattern, want := range map[string]int{"*.db": 3, "*.dump": 3, "*.bad": 2, "*.pre-upgrade-v0": 1} {
		if got, _ := filepath.Glob(filepath.Join(dir, pattern)); len(got) != want {
			t.Errorf("%d files match %s, want %d", len(got), pattern, want)
		}
	}
}

// TestKilledBackupsAreCleanedUp: every attempt has its own name, so what a kill
// left behind stayed for ever, with tenants' data in it, until the disk was full.
func TestKilledBackupsAreCleanedUp(t *testing.T) {
	st, dest := backedUpNode(t)
	dir := filepath.Dir(dest)
	put := func(name string, age time.Duration) string {
		t.Helper()
		path := filepath.Join(dir, name)
		must(t, os.WriteFile(path, []byte("x"), 0o600))
		at := time.Now().Add(-age)
		must(t, os.Chtimes(path, at, at))
		return path
	}
	exists := func(path string) bool { _, err := os.Stat(path); return err == nil }
	next := filepath.Join(dir, BackupName("substrate-", jan1.Add(time.Hour)))

	stale := []string{
		put(BackupName("substrate-", jan1.Add(time.Minute))+".partial", time.Minute),
		put(BackupName("substrate-", jan1.Add(time.Minute))+".partial-journal", time.Minute),
	}
	kept := []string{
		dest,
		put(BackupName("substrate-cell-", jan1)+".partial", time.Minute), // of another series
		put("substrate-notes.partial", time.Minute),
		put(BackupName("substrate-", jan1)+".bad", time.Minute),
	}
	_, err := st.(Backuper).Backup(context.Background(), next)
	must(t, err)
	for _, p := range stale {
		if exists(p) {
			t.Errorf("%s was left behind", filepath.Base(p))
		}
	}
	for _, p := range append(kept, next) {
		if !exists(p) {
			t.Errorf("%s was deleted", filepath.Base(p))
		}
	}

	// Two cells may share a directory: what may still be written stays.
	fresh, old := put(BackupName("c-", jan1)+".partial", time.Hour), put(BackupName("c-", jan1.Add(time.Hour))+".partial", 7*time.Hour)
	must(t, removeStalePartials(filepath.Join(dir, BackupName("c-", jan1.Add(2*time.Hour))), stalePartialAge))
	if !exists(fresh) || exists(old) {
		t.Errorf("fresh kept: %v, old kept: %v; want true, false", exists(fresh), exists(old))
	}
}
