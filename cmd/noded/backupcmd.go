package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/store"
)

func backupCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("noded backup", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.Usage = func() {
		fmt.Fprintln(stderr, "usage: noded backup [--config FILE] DEST\n\n"+
			"Writes a verified copy of the node's database to the new file DEST. noded may\n"+
			"be running. The copy holds key hashes and tenants' environment variables;\n"+
			"only its owner can read it.")
		flags.PrintDefaults()
	}
	path := flags.String("config", "", "path to the YAML config noded runs with")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() != 1 || flags.Arg(0) == "" {
		flags.Usage()
		return 2
	}
	cfg, err := config.LoadNode(*path)
	if err != nil {
		fmt.Fprintln(stderr, "noded backup:", err)
		return 1
	}
	size, err := backupDatabase(ctx, cfg.Node.DataDir, flags.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, "noded backup:", err)
		return 1
	}
	fmt.Fprintf(stdout, "wrote %s (%d bytes), verified\n", flags.Arg(0), size)
	return 0
}

// backupDatabase copies the database in dataDir to dest. It takes no lock and
// does not migrate, because a node of another version may be running on it.
func backupDatabase(ctx context.Context, dataDir, dest string) (int64, error) {
	db := databasePath(dataDir)
	if err := checkNotRestoring(db); err != nil {
		return 0, err
	}
	if _, err := os.Stat(db); err != nil {
		return 0, fmt.Errorf("no database to back up: %w", err)
	}
	if _, err := os.Lstat(dest); err == nil {
		return 0, fmt.Errorf("%s already exists", dest)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return 0, err
	}
	// A private directory: SQLite creates the copy with the umask's mode, and
	// nobody else may read it before it is finished either.
	parent := filepath.Dir(dest)
	work, err := os.MkdirTemp(parent, ".noded-backup-")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(work)
	snapshot := filepath.Join(work, "substrate.db")
	size, err := store.BackupSQLiteFile(ctx, db, snapshot)
	if err != nil {
		return 0, err
	}
	if err := store.VerifyBackup(ctx, snapshot); err != nil {
		return 0, fmt.Errorf("the copy cannot be restored: %w", err)
	}
	if err := os.Rename(snapshot, dest); err != nil {
		return 0, err
	}
	return size, syncPath(parent)
}
