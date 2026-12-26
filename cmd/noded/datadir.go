package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/store"
)

func databasePath(dataDir string) string { return filepath.Join(dataDir, "substrate.db") }

// prepareDataDir creates the data directory and closes it to everyone else on
// the machine: the database holds tenants' environment variables, where they put
// their own passwords, in plain text.
func prepareDataDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("node.data_dir: %w", err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("node.data_dir: %w", err)
	}
	// Tightening a directory other programs use, such as /tmp, would break them.
	if filepath.Clean(dir) == "/" || fi.Mode()&fs.ModeSticky != 0 {
		return fmt.Errorf("node.data_dir %s is shared with other programs; use a directory of its own", dir)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("node.data_dir must be private to noded: %w", err)
		}
	}
	for _, sub := range []string{"execs", "sandboxes", "artifacts"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o700); err != nil {
			return err
		}
	}
	return nil
}

// prepareTemplateRoots creates the default root, so that an operator of a fresh
// node has somewhere to put an image. Other roots are the operator's to make.
func prepareTemplateRoots(cfg *config.Config) error {
	for _, root := range cfg.Driver.TemplateRoots {
		if rel, err := filepath.Rel(cfg.Node.DataDir, root); err != nil || !filepath.IsLocal(rel) {
			continue
		}
		if err := os.MkdirAll(root, 0o755); err != nil {
			return fmt.Errorf("driver.template_roots: %w", err)
		}
	}
	return nil
}

var errLocked = errors.New("locked by another process")

// lockFile takes an exclusive lock that lasts until the file is closed, which
// the kernel also does when the process dies.
func lockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			err = errLocked
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return f, nil
}

// lockDataDir stops a second noded from sweeping the sandboxes of a live one,
// and a restore from replacing a database in use.
func lockDataDir(dir string) (*os.File, error) {
	f, err := lockFile(filepath.Join(dir, "noded.lock"))
	if errors.Is(err, errLocked) {
		return nil, fmt.Errorf("a noded is running on %s; stop it first (%w)", dir, err)
	}
	return f, err
}

// checkNotRestoring fails if a restore stopped halfway: the database may be
// missing or incomplete.
func checkNotRestoring(path string) error {
	if _, err := os.Lstat(path + restoringExt); err == nil {
		return fmt.Errorf("a restore was interrupted while replacing the database; run noded restore again (found %s)", path+restoringExt)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func openStore(dataDir string, opts store.OpenOptions) (store.Store, error) {
	path := databasePath(dataDir)
	if err := checkNotRestoring(path); err != nil {
		return nil, err
	}
	// SQLite gives the -wal and -shm files the mode of the database. The umask is
	// put back at once, because files prepared for guests must stay readable to
	// the guests' own users.
	old := syscall.Umask(0o077)
	st, err := store.OpenSQLiteWith(path, opts)
	syscall.Umask(old)
	if err != nil {
		return nil, fmt.Errorf("open store: %w", err)
	}
	if err := restrictDatabaseFiles(path); err != nil {
		st.Close()
		return nil, err
	}
	return st, nil
}

// restrictDatabaseFiles covers files made by versions that left them readable,
// including the copies kept before an upgrade.
func restrictDatabaseFiles(path string) error {
	files, err := filepath.Glob(path + "*")
	if err != nil {
		return err
	}
	for _, f := range files {
		fi, err := os.Lstat(f)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if fi.Mode().IsRegular() && fi.Mode().Perm()&0o077 != 0 {
			if err := os.Chmod(f, 0o600); err != nil {
				return fmt.Errorf("database files must be private to noded: %w", err)
			}
		}
	}
	return nil
}
