package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/store"
)

const (
	backupPrefix = "substrate-"
	// backupRetry is how soon a failed backup is tried again.
	backupRetry = 5 * time.Minute
)

// backupLoop copies the store on a schedule, verifies each copy and removes old
// ones.
//
// Verification is not optional. "The backup job ran" and "the backup works" are
// different claims, and the gap between them is normally discovered during a
// restore, which is the worst possible time.
type backupLoop struct {
	st       store.Store
	dir      string
	interval time.Duration
	keep     int
	log      *logging.Logger
}

func newBackupLoop(st store.Store, cfg config.BackupConfig, log *logging.Logger) *backupLoop {
	return &backupLoop{st: st, dir: cfg.Dir, keep: cfg.Keep, log: log,
		interval: time.Duration(cfg.IntervalMins) * time.Minute}
}

func (b *backupLoop) run(ctx context.Context) {
	t := time.NewTimer(b.firstDelay(time.Now()))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		err := b.once(ctx)
		if ctx.Err() != nil {
			return // interrupted by a shutdown, which says nothing about backups
		}
		metrics.ObserveBackup(err, time.Now())
		next := b.interval
		if err != nil {
			b.log.Error("backup FAILED", "dir", b.dir, "err", err.Error())
			next = min(b.interval, backupRetry)
		}
		t.Reset(next)
	}
}

func (b *backupLoop) once(ctx context.Context) error {
	backuper, ok := b.st.(store.Backuper)
	if !ok {
		return errors.New("this store cannot be backed up from here")
	}
	start := time.Now()
	path := filepath.Join(b.dir, store.BackupNameFor(b.st, backupPrefix, start))
	size, err := backuper.Backup(ctx, path)
	if err != nil {
		return err
	}
	// Read back under its final name: the store checked it before the rename.
	if err := store.VerifyBackup(ctx, path); err != nil {
		return fmt.Errorf("backup was written but does not verify: %w", err)
	}
	removed, err := store.RotateBackups(b.dir, backupPrefix, b.keep)
	if err != nil {
		// The new copy is good, but the disk will fill up.
		b.log.Error("old backups could not be removed", "err", err.Error())
	}
	b.log.Info("backup ok", "path", path, "bytes", size,
		"took_ms", time.Since(start).Milliseconds(), "rotated", len(removed))
	return nil
}

// firstDelay is zero unless a recent backup exists. One per start would let a
// node in a restart loop replace every older copy within minutes.
func (b *backupLoop) firstDelay(now time.Time) time.Duration {
	entries, err := os.ReadDir(b.dir)
	if err != nil {
		return 0 // the first attempt reports what is wrong with the directory
	}
	var newest time.Time
	for _, e := range entries {
		// Copies that failed verification end in .bad.
		if !strings.HasPrefix(e.Name(), backupPrefix) || filepath.Ext(e.Name()) != ".db" {
			continue
		}
		if fi, err := e.Info(); err == nil && fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
	}
	if newest.IsZero() || newest.After(now) {
		return 0
	}
	metrics.ObserveBackup(nil, newest)
	return max(0, b.interval-now.Sub(newest))
}
