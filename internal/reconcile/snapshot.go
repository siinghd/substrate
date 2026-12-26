package reconcile

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// exporter copies a paused sandbox's memory, device state and disk elsewhere.
type exporter interface {
	ExportSnapshot(ctx context.Context, sandboxID, ref, destDir string) error
}

var validSnapshotID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Snapshot takes a user snapshot and returns its directory.
//
// The guest has to stop while its disk is copied, or memory and disk would not
// match. A running sandbox is therefore paused, copied and resumed, all under
// its lock; a paused one is copied and stays paused. On error nothing is kept,
// and a sandbox that was running is started again. If that is what failed, it
// stays paused and a later Resume can still bring it back; if the node is stopping,
// the next start of the node does.
//
// Only the wait for the lock follows ctx. A caller who hangs up halfway must not
// leave the sandbox stopped.
func (s *Supervisor) Snapshot(ctx context.Context, sandboxID, snapshotID string) (ref string, err error) {
	exp, ok := s.driver.(exporter)
	if !ok || !s.driver.Caps().Snapshot || !s.CanPause() {
		return "", vmm.ErrUnsupported
	}
	if !validSnapshotID.MatchString(snapshotID) {
		return "", errors.New("invalid snapshot id")
	}
	unlock, err := s.locks.lock(ctx, sandboxID)
	if err != nil {
		return "", err
	}
	defer unlock()
	end, err := s.beginStart()
	if err != nil {
		return "", err
	}
	defer end()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), snapshotTimeout)
	defer cancel()

	sb, err := s.store.GetSandbox(ctx, sandboxID)
	if err != nil {
		return "", err
	}
	if isDestroyed(sb) {
		return "", ErrDestroyed
	}
	if err := s.refuseSuspended(ctx, sb); err != nil {
		return "", err // it could not be resumed afterwards
	}

	entry := s.entry(sandboxID)
	if entry == nil {
		if sb, err = s.recoverLostPause(ctx, sb); err != nil {
			return "", err
		}
		if sb.State != store.StatePaused || sb.PauseRef == "" {
			return "", vmm.ErrMachineGone
		}
		return s.export(ctx, exp, sandboxID, snapshotID, sb.PauseRef)
	}

	// Look up everything the resume needs while failing is still harmless, and
	// keep the sandbox's memory so that nothing else can take its place.
	tpl, err := s.template(ctx, sb.TemplateID)
	if err != nil {
		return "", fmt.Errorf("template %s: %w", sb.TemplateID, err)
	}
	s.mu.Lock()
	release := s.reserveLocked(sandboxID, entry.memMiB)
	s.mu.Unlock()
	defer release()

	rec, wake := s.wakeRecordFor(sb)
	pauseRef, err := s.pauseLocked(ctx, sb, "snapshot")
	paused := err == nil
	if paused {
		ref, err = s.export(ctx, exp, sandboxID, snapshotID, pauseRef)
	}
	if startErr := s.startLocked(ctx, sandboxID, tpl, nil, startAfterSnapshot); startErr != nil {
		s.log.Error("sandbox did not resume after a snapshot", "sandbox", sandboxID, "err", startErr.Error())
		if paused && wake && s.isDraining() {
			s.saveWakeRecord(sandboxID, rec)
		}
		err = errors.Join(err, fmt.Errorf("resume after snapshot: %w", startErr))
	}
	if err != nil {
		if ref != "" {
			if rerr := os.RemoveAll(ref); rerr != nil {
				s.log.Warn("could not remove an abandoned snapshot", "sandbox", sandboxID, "err", rerr.Error())
			}
		}
		return "", err
	}
	return ref, nil
}

// export copies the image into the sandbox's workdir, which goes with the
// sandbox: a user snapshot does not outlive its lineage.
func (s *Supervisor) export(ctx context.Context, exp exporter, sandboxID, snapshotID, pauseRef string) (string, error) {
	// Copying gigabytes must not use up the shutdown budget.
	ctx, cancel := s.cancelOnDrain(ctx)
	defer cancel()
	dest := filepath.Join(s.workdir(sandboxID), "snapshots", snapshotID)
	if err := exp.ExportSnapshot(ctx, sandboxID, pauseRef, dest); err != nil {
		return "", fmt.Errorf("copy snapshot: %w", err)
	}
	return dest, nil
}

// snapshotTimeout is a backstop: a pause, a copy of memory and disk, a resume.
const snapshotTimeout = time.Hour
