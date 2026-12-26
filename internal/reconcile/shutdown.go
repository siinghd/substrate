package reconcile

import (
	"context"
	"time"
)

const (
	// maxKillReserve is the most time held back from pausing for killing.
	maxKillReserve = 10 * time.Second
	// expiredKillBudget applies when the caller's budget is already used up. A
	// machine left running is adopted by nobody on most tiers, and a second VMM
	// would then be started on the same disk.
	expiredKillBudget = 3 * time.Second
	stopParallelism   = 32
	stopRetryDelay    = 200 * time.Millisecond
)

// Shutdown stops every machine this supervisor owns. VMMs outlive the agent, so
// whatever is left running would be running with no owner.
//
// Machines are paused where the tier can, so the next agent finds their state and
// wakes them; the rest are killed. The last part of ctx's time is kept for killing whatever
// could not be paused by then, without waiting for its lock. Shutdown returns
// when ctx ends even if a driver call hangs.
//
// Give it a context of its own, with a deadline. Sharing one with the HTTP drain
// lets a single open stream use up the time to pause sandboxes.
func (s *Supervisor) Shutdown(ctx context.Context) {
	// Refuse new starts first and cancel the ones under way, or the worker pool
	// and API requests would keep adding machines behind the sweep.
	s.mu.Lock()
	s.draining = true
	s.mu.Unlock()
	s.cancelStarts()
	s.log.Info("stopping live machines before exit", "live", s.LiveCount())

	graceful, cancel := ctx, context.CancelFunc(func() {})
	if deadline, ok := ctx.Deadline(); ok {
		reserve := min(time.Until(deadline)/4, maxKillReserve)
		graceful, cancel = context.WithDeadline(ctx, deadline.Add(-reserve))
	}
	drained := s.drain(graceful, s.stopGracefully)
	cancel()

	if !drained {
		killCtx, cancel := ctx, context.CancelFunc(func() {})
		if ctx.Err() != nil {
			killCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), expiredKillBudget)
		}
		s.log.Warn("shutdown is running out of time; killing what is left", "live", s.LiveCount())
		drained = s.drain(killCtx, s.stopNow)
		cancel()
	}

	s.mu.Lock()
	s.stopped = true // a start that is still under way must now kill its machine
	left, ops := len(s.live)+len(s.doomed), s.ops
	s.mu.Unlock()
	if !drained {
		s.log.Error("shutdown deadline reached with work unfinished", "machines", left, "operations", ops)
	}

	flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	s.flushActivity(flushCtx)
}

// drain runs stop for every machine until none is left and no operation is under
// way, and reports whether it got there before ctx ended.
//
// Operations count because a pause drops its machine from the table as soon as
// the VMM exits, before the row says paused; exiting then would lose the state.
func (s *Supervisor) drain(ctx context.Context, stop func(context.Context, string) error) bool {
	slots := make(chan struct{}, stopParallelism)
	finished := make(chan string, stopParallelism)
	busy := map[string]bool{}
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	for {
		ids, ops := s.unfinished()
		if len(ids) == 0 && ops == 0 {
			return true
		}
		for _, id := range ids {
			if busy[id] {
				continue
			}
			busy[id] = true
			go func() {
				select {
				case slots <- struct{}{}:
				case <-ctx.Done():
					return
				}
				err := stop(ctx, id)
				<-slots
				if err != nil {
					s.log.Warn("could not stop sandbox", "sandbox", id, "err", err.Error())
					time.Sleep(stopRetryDelay)
				}
				select {
				case finished <- id:
				case <-ctx.Done():
				}
			}()
		}
		select {
		case <-ctx.Done():
			ids, ops := s.unfinished()
			return len(ids) == 0 && ops == 0
		case id := <-finished:
			delete(busy, id)
		case <-poll.C:
		}
	}
}

func (s *Supervisor) unfinished() (ids []string, ops int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for id := range s.live {
		ids = append(ids, id)
	}
	for id := range s.doomed {
		ids = append(ids, id)
	}
	return ids, s.ops
}

// stopGracefully pauses a machine, or kills it if it cannot be paused. The row
// keeps its desired state, so the next agent brings a killed sandbox back.
func (s *Supervisor) stopGracefully(ctx context.Context, id string) error {
	unlock, err := s.locks.lock(ctx, id)
	if err != nil {
		return err
	}
	defer unlock()
	defer s.beginOp()()
	if e := s.entry(id); e != nil && e.m.Caps().Pause {
		sb, err := s.store.GetSandbox(ctx, id)
		if err == nil {
			err = s.pauseForStop(ctx, sb)
		}
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return err // leave it to the kill phase
		}
		s.log.Warn("could not pause on shutdown; killing, memory state is lost", "sandbox", id, "err", err.Error())
	}
	return s.stopNow(ctx, id)
}

// stopNow kills without taking the lock, whose holder may be what is stuck.
func (s *Supervisor) stopNow(_ context.Context, id string) error {
	defer s.beginOp()()
	if e := s.entry(id); e != nil {
		s.setStopping(e, true)
		s.finalReading(id)
		if err := e.m.Kill(); err != nil {
			return err
		}
		s.removeEntry(id, e)
	}
	if err := s.killDoomed(id); err != nil {
		return err
	}
	s.releaseNetwork(id)
	return nil
}
