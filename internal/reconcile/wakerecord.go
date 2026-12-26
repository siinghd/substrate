package reconcile

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

// A node that stops pauses its sandboxes, and nobody asked for that. When it
// starts again it wakes them, so that their background jobs go on. Sandboxes
// paused for any other reason sleep until somebody uses them.
//
// Which ones to wake is kept in one small file per sandbox. The file is written
// after the row says paused, so a crash in between costs a wake-up and nothing
// else. It allows one start from the paused state and names no image: what may be
// loaded, and that it is loaded once, is still decided by the row alone.

const (
	// maxWakeups bounds the wake-ups under way at once. Each reads a sandbox's
	// memory from disk, and most workers must stay free for other work.
	maxWakeups = 4
	// wakeRetry is the least time between two attempts for one sandbox.
	wakeRetry = 10 * time.Second
	// wakeQuotaRetry applies while the organisation's egress is used up, which can
	// last until the end of the month.
	wakeQuotaRetry = 10 * time.Minute
	// wakeYield is how long wake-ups stand back after a request found no room, so
	// that they do not take the room its retry needs. After that they get as long a
	// turn, or one client that keeps asking would hold them up for ever.
	wakeYield = 30 * time.Second
	// maxWakeFailures in a row leave the sandbox paused until it is used.
	maxWakeFailures = 5
	// minWakeIdle is the least time a woken sandbox gets before it can count as
	// idle. Saving memory that has just been loaded is a waste for less.
	minWakeIdle = 5 * time.Minute
)

// errNoWake: the sandbox is not, or no longer, one that the node's stop paused.
var errNoWake = errors.New("not waiting to be woken")

type wakeRecord struct {
	// StartedAtMS ties the record to one run of the sandbox, like a pauseRecord:
	// once it has run again, whoever paused it then has the last word. That also
	// holds if a version that does not know these files ran in between.
	StartedAtMS int64 `json:"started_at_ms"`
	// IdleMS is how long the sandbox had been idle when it was paused.
	IdleMS int64 `json:"idle_ms"`
}

// wakeList holds the sandboxes this process still has to wake. It only says where
// to look: the file decides, and is read under the sandbox's lock.
type wakeList struct {
	mu     sync.Mutex
	loaded bool
	next   map[string]time.Time // earliest next attempt
	active map[string]struct{}  // queued or being woken
	// asked counts the starts under way that somebody waits for.
	asked      int
	yieldUntil time.Time
}

func (s *Supervisor) wakeRecordPath(id string) string {
	return filepath.Join(s.dataDir, "wake-records", id+".json")
}

func (s *Supervisor) loadWakeRecord(id string) (rec wakeRecord, found bool, err error) {
	b, err := os.ReadFile(s.wakeRecordPath(id))
	if errors.Is(err, fs.ErrNotExist) {
		return rec, false, nil
	}
	if err == nil {
		err = json.Unmarshal(b, &rec)
	}
	if err != nil {
		return rec, false, fmt.Errorf("read wake record: %w", err)
	}
	return rec, true, nil
}

// forgetWake cancels a wake-up. The caller holds the sandbox's lock.
func (s *Supervisor) forgetWake(id string) error {
	s.wakeups.mu.Lock()
	delete(s.wakeups.next, id)
	s.wakeups.mu.Unlock()
	if err := removeSynced(s.wakeRecordPath(id)); err != nil {
		return fmt.Errorf("remove wake record: %w", err)
	}
	return nil
}

// pauseForStop pauses a sandbox because the node stops and notes that it is to be
// woken, unless it was about to be paused for idleness anyway. The caller holds
// the lock.
func (s *Supervisor) pauseForStop(ctx context.Context, sb *store.Sandbox) error {
	rec, wake := s.wakeRecordFor(sb)
	if _, err := s.pauseLocked(ctx, sb, "shutdown"); err != nil {
		return err
	}
	if wake {
		s.saveWakeRecord(sb.ID, rec)
	}
	return nil
}

// wakeRecordFor returns the record for a sandbox that is about to be paused, and
// whether it should be woken again.
func (s *Supervisor) wakeRecordFor(sb *store.Sandbox) (rec wakeRecord, wake bool) {
	now := s.nowFn()
	idle := now.Sub(s.lastActive(sb.ID, sb.LastActivityMS, sb.CreatedAt))
	wake = sb.Desired == desiredRunning && !s.isIdle(sb.ID, sb.TTLIdleSecs, sb.LastActivityMS, sb.CreatedAt, now)
	return wakeRecord{StartedAtMS: startedMS(sb), IdleMS: max(idle, 0).Milliseconds()}, wake
}

// saveWakeRecord is called once the row says paused, under the same lock.
func (s *Supervisor) saveWakeRecord(id string, rec wakeRecord) {
	if err := writeFileSynced(s.wakeRecordPath(id), rec); err != nil {
		s.log.Warn("could not note that the sandbox is to be woken; it stays paused until it is used",
			"sandbox", id, "err", err.Error())
	}
}

// keepPaused is a pause requested for a sandbox that is not live. If it is paused
// already it now stays so, whoever paused it. The caller holds the lock.
func (s *Supervisor) keepPaused(ctx context.Context, id string) (paused bool, err error) {
	sb, err := s.store.GetSandbox(ctx, id)
	if err != nil || sb.State != store.StatePaused {
		return false, err
	}
	return true, s.forgetWake(id)
}

// wakeDue returns the record that allows sb to be woken, or errNoWake.
func (s *Supervisor) wakeDue(sb *store.Sandbox) (wakeRecord, error) {
	rec, found, err := s.loadWakeRecord(sb.ID)
	if err != nil {
		return rec, err
	}
	if !found || sb.State != store.StatePaused || sb.Desired != desiredRunning ||
		rec.StartedAtMS == 0 || rec.StartedAtMS != startedMS(sb) {
		return rec, errNoWake
	}
	return rec, nil
}

// activeBeforeWake is the activity clock a woken sandbox gets. The clock stood
// still while the node was down: the sandbox is as idle as it was when it was
// paused. Counting the downtime would pause it again at once, and starting afresh
// would keep an unused sandbox awake for as long as the node is restarted often
// enough.
func (rec wakeRecord) activeBeforeWake(ttlSecs int, now time.Time) time.Time {
	idle := time.Duration(rec.IdleMS) * time.Millisecond
	if ttl := time.Duration(ttlSecs) * time.Second; ttl > 0 {
		idle = min(idle, ttl-min(minWakeIdle, ttl))
	}
	return now.Add(-idle)
}

// loadWakeList finds out, once, what the last stop left to be woken.
func (s *Supervisor) loadWakeList(now time.Time) {
	s.wakeups.mu.Lock()
	defer s.wakeups.mu.Unlock()
	if s.wakeups.loaded {
		return
	}
	files, err := os.ReadDir(filepath.Dir(s.wakeRecordPath("x")))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		s.log.Warn("cannot tell which sandboxes to wake; will retry", "err", err.Error())
		return
	}
	s.wakeups.loaded = true
	for _, f := range files {
		if id, ok := strings.CutSuffix(f.Name(), ".json"); ok {
			s.wakeups.next[id] = now
		}
	}
	if n := len(s.wakeups.next); n > 0 {
		s.log.Info("waking the sandboxes that were paused when the node stopped", "sandboxes", n)
	}
}

// dispatchWakes hands sandboxes to the workers for as long as there are free
// places. It runs on every tick and after each wake-up.
func (s *Supervisor) dispatchWakes(ctx context.Context, now time.Time) {
	for {
		id, ok := s.takeWake(now)
		if !ok {
			return
		}
		if !s.workersRunning() {
			s.converge(ctx, id, now)
			s.releaseWake(id)
		} else if !s.enqueue(id) {
			s.releaseWake(id)
		}
	}
}

// takeWake chooses the next sandbox to wake and gives it a place. Requests come
// first: while any is starting a sandbox, only one wake-up runs beside it, and
// none begins on a node that is short of memory or has just turned one away.
func (s *Supervisor) takeWake(now time.Time) (id string, ok bool) {
	if s.isDraining() || s.pressure.Load() {
		return "", false
	}
	w := &s.wakeups
	w.mu.Lock()
	defer w.mu.Unlock()
	places := maxWakeups
	if w.asked > 0 {
		places = 1
	}
	if len(w.active) >= places || now.Before(w.yieldUntil) {
		return "", false
	}
	for id, next := range w.next {
		if _, live := s.Get(id); live {
			delete(w.next, id)
			continue
		}
		if _, taken := w.active[id]; taken || now.Before(next) || !s.starts.ready(id, now) || !s.stops.ready(id, now) {
			continue
		}
		w.active[id] = struct{}{}
		w.next[id] = now.Add(wakeRetry)
		return id, true
	}
	return "", false
}

// releaseWake gives a place back and reports whether id had one.
func (s *Supervisor) releaseWake(id string) bool {
	s.wakeups.mu.Lock()
	defer s.wakeups.mu.Unlock()
	_, had := s.wakeups.active[id]
	delete(s.wakeups.active, id)
	return had
}

// isWaking reports whether id is being converged in order to wake it.
func (s *Supervisor) isWaking(id string) bool {
	s.wakeups.mu.Lock()
	defer s.wakeups.mu.Unlock()
	_, active := s.wakeups.active[id]
	return active
}

// beginAsked counts a start that somebody waits for; see takeWake.
func (s *Supervisor) beginAsked() (end func()) {
	s.wakeups.mu.Lock()
	s.wakeups.asked++
	s.wakeups.mu.Unlock()
	return func() {
		s.wakeups.mu.Lock()
		s.wakeups.asked--
		s.wakeups.mu.Unlock()
	}
}

func (s *Supervisor) yieldWakes() {
	now := s.nowFn()
	s.wakeups.mu.Lock()
	defer s.wakeups.mu.Unlock()
	if turnEnds := s.wakeups.yieldUntil.Add(wakeYield); now.Before(turnEnds) {
		return
	}
	s.wakeups.yieldUntil = now.Add(wakeYield)
}

// convergeWake wakes one sandbox that the node's stop paused.
func (s *Supervisor) convergeWake(ctx context.Context, sb *store.Sandbox, now time.Time) {
	id := sb.ID
	tpl, err := s.template(ctx, sb.TemplateID)
	switch {
	case err == nil:
		err = s.start(ctx, id, tpl, nil, startWake)
	case errors.Is(err, store.ErrNotFound):
		s.starts.fail(id, sb.TemplateID, now)
	default: // a store that cannot answer says nothing about the sandbox
		s.starts.postpone(id, now)
	}
	switch {
	case err == nil, s.isDraining(): // the next process goes on with the rest
	case errors.Is(err, errNoWake), errors.Is(err, ErrDestroyed), errors.Is(err, ErrSuspended):
		s.dropWake(ctx, id, err.Error())
	case errors.Is(err, ErrEgressQuota):
		s.wakeups.mu.Lock()
		if _, listed := s.wakeups.next[id]; listed {
			s.wakeups.next[id] = now.Add(wakeQuotaRetry)
		}
		s.wakeups.mu.Unlock()
	case errors.Is(err, ErrNoCapacity): // start has postponed it
		s.log.Debug("no room yet to wake a sandbox after the restart", "sandbox", id, "err", err.Error())
	case s.starts.failures(id) >= maxWakeFailures:
		s.log.Error("giving up on waking a sandbox after the restart; it stays paused until it is used",
			"sandbox", id, "failures", maxWakeFailures, "err", err.Error())
		s.dropWake(ctx, id, "too many failures")
		s.starts.reset(id)
	default:
		s.log.Warn("could not wake a sandbox after the restart; will retry",
			"sandbox", id, "failures", s.starts.failures(id), "err", err.Error())
	}
}

// dropWake leaves a sandbox as it is. It does nothing for one that is not being
// woken.
func (s *Supervisor) dropWake(ctx context.Context, id, why string) {
	if !s.isWaking(id) {
		return
	}
	unlock, err := s.locks.lock(ctx, id)
	if err != nil {
		return
	}
	defer unlock()
	if err := s.forgetWake(id); err != nil {
		s.log.Warn("wake record left behind", "sandbox", id, "err", err.Error())
	}
	s.log.Info("sandbox is not woken after the restart", "sandbox", id, "why", why)
}
