package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/store"
)

func mode(t *testing.T, path string) fs.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// F132: the data directory was 0755 and the database 0644.
func TestDatabaseIsPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	db := databasePath(dir)
	writeFile(t, db+".pre-upgrade-v1", "old copy", 0o644)
	if err := prepareDataDir(dir); err != nil {
		t.Fatal(err)
	}
	st, err := openStore(dir, store.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.CreateOrg(context.Background(), &store.Org{ID: "org_1", Name: "o"}); err != nil {
		t.Fatal(err)
	}
	if m := mode(t, dir); m != 0o700 {
		t.Errorf("data directory has mode %o", m)
	}
	for _, f := range []string{db, db + "-wal", db + "-shm", db + ".pre-upgrade-v1"} {
		if m := mode(t, f); m != 0o600 {
			t.Errorf("%s has mode %o", filepath.Base(f), m)
		}
	}
	// Files for guests are made later and must stay readable to their users.
	probe := filepath.Join(dir, "probe")
	if err := os.WriteFile(probe, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if mode(t, probe)&0o400 == 0 || mode(t, probe) == 0o600 {
		t.Errorf("the strict umask is still in force: %o", mode(t, probe))
	}
}

func TestSharedDirectoryIsRefused(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777|fs.ModeSticky); err != nil {
		t.Fatal(err)
	}
	if err := prepareDataDir(dir); err == nil {
		t.Fatal("a directory like /tmp was accepted, and closed to everyone else")
	}
	if m := mode(t, dir); m != 0o777 {
		t.Fatalf("mode was changed to %o", m)
	}
}

func TestOneNodedPerDataDir(t *testing.T) {
	dir := t.TempDir()
	first, err := lockDataDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if second, err := lockDataDir(dir); !errors.Is(err, errLocked) {
		t.Fatalf("second lock: %v, %v", second, err)
	}
	first.Close()
	again, err := lockDataDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
}

// pathguard finds nothing in a root that does not exist, so on a fresh node no
// image could be registered.
func TestDefaultTemplateRootExists(t *testing.T) {
	base := t.TempDir()
	cfg := config.Defaults()
	cfg.Node.DataDir = filepath.Join(base, "data")
	own, foreign := filepath.Join(cfg.Node.DataDir, "artifacts", "templates"), filepath.Join(base, "elsewhere")
	cfg.Driver.TemplateRoots = []string{own, foreign}
	if err := prepareTemplateRoots(cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(own); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(foreign); err == nil {
		t.Error("created a directory outside the data directory")
	}
}
