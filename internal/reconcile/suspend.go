package reconcile

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// Suspending an organisation stops its sandboxes. Suspension exists for abuse --
// mining, outbound scanning, spam -- and a control that leaves the running
// workload alone stops nothing. But suspensions can be mistakes, so the disks
// are kept for a grace period. What survives depends on the isolation tier:
//
//	hv, kernel  paused: memory and disk. If the pause fails, the disk only.
//	process     stopped: the disk.
//
// Once the suspension is lifted, stopped sandboxes start again from their disks
// and paused ones resume when they are next used.

// DefaultSuspendGrace applies unless SetSuspendGrace is called.
const DefaultSuspendGrace = 72 * time.Hour

// SetSuspendGrace sets how long after a suspension its sandboxes' disks are
// kept; 0 destroys the sandboxes at once. Call it at wiring time.
func (s *Supervisor) SetSuspendGrace(d time.Duration) error {
	if d < 0 {
		return fmt.Errorf("suspend grace period must not be negative, got %s", d)
	}
	s.suspendGrace = d
	return nil
}

func (s *Supervisor) graceOver(since, now time.Time) bool {
	return now.Sub(since) >= s.suspendGrace
}

// suspensionPending reports whether a sandbox of a suspended org still has to be
// stopped or destroyed.
func (s *Supervisor) suspensionPending(sb store.ReconcileRow, live bool, now time.Time) bool {
	return live || sb.State == store.StateCreating || sb.State == store.StateRunning || s.graceOver(sb.OrgSuspendedAt, now)
}

// orgSuspended reports whether, and since when, an org is suspended.
//
// It fails OPEN on a lookup error: a database blip must not stop every tenant's
// sandboxes on the node, and the next tick asks again. Starting a sandbox does
// not go through here, see refuseSuspended.
func (s *Supervisor) orgSuspended(ctx context.Context, orgID string) (since time.Time, suspended bool) {
	if orgID == "" {
		return time.Time{}, false
	}
	org, err := s.store.GetOrg(ctx, orgID)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Warn("suspension not checked", "org", orgID, "err", err.Error())
		}
		return time.Time{}, false
	}
	if org.SuspendedAt == nil {
		return time.Time{}, false
	}
	return *org.SuspendedAt, true
}

// InvalidateOrg makes a suspension take effect now rather than at the next tick.
// Call it after the change is committed.
func (s *Supervisor) InvalidateOrg(orgID string) {
	if !s.workersRunning() {
		return
	}
	s.mu.RLock()
	var ids []string
	for id, e := range s.live {
		if e.orgID == orgID {
			ids = append(ids, id)
		}
	}
	s.mu.RUnlock()
	for _, id := range ids {
		s.enqueue(id) // if the queue is full, the next tick finds the sandbox
	}
}

// enforceSuspension stops a sandbox of a suspended org, or destroys it once
// the grace period is over. Everything is checked again under the sandbox's
// lock: the suspension may have been lifted while waiting for it.
func (s *Supervisor) enforceSuspension(ctx context.Context, sb *store.Sandbox, since time.Time) {
	id := sb.ID
	// Its own connections must end now, not when a pause has written its memory.
	s.routeChanged(id)

	if s.graceOver(since, s.nowFn()) {
		acted := false
		err := s.destroyIf(ctx, id, func() bool {
			since, suspended := s.orgSuspended(ctx, sb.OrgID)
			acted = suspended && s.graceOver(since, s.nowFn())
			return acted
		})
		if acted && err == nil {
			s.suspensionEnforced(sb, "destroyed", nil)
		}
		return // Destroy logs its own failures, and Tick comes back to them
	}

	keptUntil := since.Add(s.suspendGrace)
	lifted := false
	still := func(*store.Sandbox) bool {
		_, suspended := s.orgSuspended(ctx, sb.OrgID)
		lifted = !suspended
		return suspended
	}
	if _, live := s.Get(id); live && s.CanPause() {
		err := s.pause(ctx, id, "org_suspended", still)
		if err == nil {
			if !lifted {
				s.suspensionEnforced(sb, "paused", &keptUntil)
			}
			return
		}
		if !errors.Is(err, vmm.ErrMachineGone) {
			s.log.Warn("could not pause a sandbox of a suspended org; stopping it, its memory is lost",
				"sandbox", id, "err", err.Error())
		}
	}
	stopped, err := s.stop(ctx, id, still)
	if err != nil {
		s.stops.fail(id, "", s.nowFn())
		s.log.Warn("could not stop a sandbox of a suspended org; will retry", "sandbox", id, "err", err.Error())
		return
	}
	s.stops.reset(id)
	if stopped {
		s.suspensionEnforced(sb, "stopped", &keptUntil)
	}
}

func (s *Supervisor) suspensionEnforced(sb *store.Sandbox, action string, keptUntil *time.Time) {
	data := map[string]any{"action": action}
	if keptUntil != nil {
		data["disk_kept_until"] = keptUntil.UTC().Format(time.RFC3339)
	}
	s.emitFor(sb, "org_suspended", data)
	s.log.Warn("sandbox of a suspended org", "sandbox", sb.ID, "org", sb.OrgID, "action", action)
}

// stop kills a sandbox's machine but keeps its disk, and records it as archived:
// it holds no memory, and Tick starts it again unless something forbids that. It
// reports whether it did anything.
func (s *Supervisor) stop(ctx context.Context, id string, still func(*store.Sandbox) bool) (bool, error) {
	unlock, err := s.locks.lock(ctx, id)
	if err != nil {
		return false, err
	}
	defer unlock()
	defer s.beginOp()()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), destroyTimeout)
	defer cancel()

	sb, err := s.store.GetSandbox(ctx, id)
	if err != nil {
		return false, err
	}
	if isDestroyed(sb) || !still(sb) {
		return false, nil
	}
	if e := s.entry(id); e != nil {
		s.setStopping(e, true)
		s.finalReading(id)
		if err := e.m.Kill(); err != nil {
			s.setStopping(e, false)
			return false, fmt.Errorf("kill machine: %w", err)
		}
		s.removeEntry(id, e)
	} else if sb, err = s.recoverLostPause(ctx, sb); err != nil {
		return false, err
	}
	if err := s.killDoomed(id); err != nil {
		return false, fmt.Errorf("kill machine: %w", err)
	}
	s.releaseNetwork(id)
	if sb.State != store.StateCreating && sb.State != store.StateRunning {
		return false, nil
	}
	if err := s.persist(ctx, id, store.SandboxPatch{State: ptr(store.StateArchived)}); err != nil {
		return false, fmt.Errorf("record stop: %w", err)
	}
	return true, nil
}
