package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/store"
)

const (
	// restoringExt marks a verified snapshot that is about to replace the
	// database. While it exists the database may be half replaced, so noded does
	// not start.
	restoringExt = ".restoring"
	copyExt      = ".restore-copy"
)

// A SQLite database is all of these files. An old log left beside a restored
// database would be replayed over it, silently undoing or corrupting it.
var databaseExts = []string{"", "-wal", "-shm", "-journal"}

func restoreCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("noded restore", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprintln(stderr, "usage: noded restore [--config FILE] SNAPSHOT\n\n"+
			"Replaces the node's database with a backup. noded must be stopped. The\n"+
			"replaced database is kept in the data directory.")
		flags.PrintDefaults()
	}
	path := flags.String("config", "", "path to the YAML config noded runs with")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 1 {
		flags.Usage()
		return 2
	}
	cfg, err := config.LoadNode(*path)
	if err != nil {
		fmt.Fprintln(stderr, "noded restore:", err)
		return 1
	}
	kept, err := restoreDatabase(ctx, cfg.Node.DataDir, flags.Arg(0), time.Now())
	if err != nil {
		fmt.Fprintln(stderr, "noded restore:", err)
		return 1
	}
	fmt.Fprintf(stdout, "restored %s to %s\n", flags.Arg(0), databasePath(cfg.Node.DataDir))
	if kept != "" {
		fmt.Fprintf(stdout, "the previous database is in %s; delete it once the node has been checked\n", kept)
	}
	fmt.Fprintln(stdout, "sandboxes created after the snapshot are removed, with their disks, when noded starts")
	fmt.Fprintln(stdout, "sandboxes destroyed after the snapshot come back without their files; destroy them again")
	return 0
}

// restoreDatabase puts a snapshot in place of the database in dataDir and
// returns the directory that holds the replaced files, or "" if there were none.
// Until the snapshot has been copied and verified, nothing is changed.
func restoreDatabase(ctx context.Context, dataDir, snapshot string, now time.Time) (string, error) {
	if err := prepareDataDir(dataDir); err != nil {
		return "", err
	}
	lock, err := lockDataDir(dataDir)
	if err != nil {
		return "", err
	}
	defer lock.Close()

	db := databasePath(dataDir)
	incoming := db + copyExt
	defer os.Remove(incoming)
	if err := copySnapshot(snapshot, incoming); err != nil {
		return "", err
	}
	if err := checkSnapshot(ctx, incoming); err != nil {
		return "", fmt.Errorf("%s cannot be restored, nothing was changed: %w", snapshot, err)
	}

	kept, err := keepDatabase(dataDir, now)
	if err != nil {
		return "", fmt.Errorf("keep the current database: %w", err)
	}
	if err := os.Rename(incoming, db+restoringExt); err != nil {
		return kept, err
	}
	if err := syncPath(dataDir); err != nil {
		return kept, err
	}
	for _, ext := range databaseExts {
		if err := os.Remove(db + ext); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return kept, err
		}
	}
	// The old log must be gone from the disk before the new database appears.
	if err := syncPath(dataDir); err != nil {
		return kept, err
	}
	if err := os.Rename(db+restoringExt, db); err != nil {
		return kept, err
	}
	return kept, syncPath(dataDir)
}

func copySnapshot(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	header := make([]byte, 16)
	if _, err := io.ReadFull(in, header); err != nil || !bytes.Equal(header, []byte("SQLite format 3\x00")) {
		return fmt.Errorf("%s is not a noded backup", from)
	}
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := os.Remove(to); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	return errors.Join(err, out.Sync(), out.Close())
}

// checkSnapshot works on our own copy: VerifyBackup renames a file that fails,
// and the operator's may be the only one there is.
func checkSnapshot(ctx context.Context, path string) error {
	if err := store.VerifyBackup(ctx, path); err != nil {
		os.Remove(path + ".bad")
		return err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&immutable=1")
	if err != nil {
		return err
	}
	defer db.Close()
	var versioned int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'`).Scan(&versioned); err != nil {
		return err
	}
	if versioned == 0 {
		return nil // older than versioned migrations; noded upgrades it
	}
	var version int
	if err := db.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM schema_migrations`).Scan(&version); err != nil {
		return err
	}
	if version > store.SchemaVersion() {
		return fmt.Errorf("%w: it has version %d and this noded supports up to %d", store.ErrSchemaTooNew, version, store.SchemaVersion())
	}
	return nil
}

// keepDatabase links the current files into a directory of their own. Links
// leave the database usable until the moment it is replaced.
func keepDatabase(dataDir string, now time.Time) (string, error) {
	db := databasePath(dataDir)
	dir := ""
	for _, ext := range databaseExts {
		if _, err := os.Lstat(db + ext); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return "", err
		}
		if dir == "" {
			dir = filepath.Join(dataDir, "pre-restore-"+now.UTC().Format("20060102T150405Z"))
			// Not MkdirAll: two restores in one second must not share it.
			if err := os.Mkdir(dir, 0o700); err != nil {
				return "", err
			}
		}
		if err := os.Link(db+ext, filepath.Join(dir, filepath.Base(db)+ext)); err != nil {
			return "", err
		}
	}
	if dir == "" {
		return "", nil
	}
	return dir, syncPath(dir)
}

func syncPath(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
