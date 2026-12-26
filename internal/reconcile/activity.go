package reconcile

import (
	"context"
	"sync"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

// activityFlushInterval bounds how much idle time a crash can add to a sandbox.
const activityFlushInterval = 15 * time.Second

// activityFlushChunk bounds one flush transaction. SQLite has a single writer,
// so a node-sized transaction would hold up every other write.
const activityFlushChunk = 200

// activity is the in-memory activity clock. Every preview request counts as
// activity, which is far too often for a database write each.
type activity struct {
	mu    sync.Mutex
	seen  map[string]int64 // unix ms
	dirty map[string]struct{}
	holds map[string]int

	flushMu   sync.Mutex
	lastFlush time.Time
}

func newActivity() *activity {
	return &activity{seen: map[string]int64{}, dirty: map[string]struct{}{}, holds: map[string]int{}}
}

// Touch marks a sandbox as used now. It only writes memory; the store catches up
// in batches from Tick.
func (s *Supervisor) Touch(sandboxID string) {
	s.activeAt(sandboxID, s.nowFn())
}

func (s *Supervisor) activeAt(sandboxID string, t time.Time) {
	ms := t.UnixMilli()
	s.act.mu.Lock()
	defer s.act.mu.Unlock()
	if ms > s.act.seen[sandboxID] {
		s.act.seen[sandboxID] = ms
		s.act.dirty[sandboxID] = struct{}{}
	}
}

// Hold keeps a sandbox from being treated as idle until release is called, for
// work that outlasts one request: a running exec, an open preview connection.
// Release may be called more than once.
func (s *Supervisor) Hold(sandboxID string) (release func()) {
	s.Touch(sandboxID)
	s.act.mu.Lock()
	s.act.holds[sandboxID]++
	s.act.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.act.mu.Lock()
			if s.act.holds[sandboxID]--; s.act.holds[sandboxID] <= 0 {
				delete(s.act.holds, sandboxID)
			}
			s.act.mu.Unlock()
			s.Touch(sandboxID)
		})
	}
}

// lastActive is the latest sign of use from the store, from Touch and from the
// machine itself, which on some tiers knows about running execs.
func (s *Supervisor) lastActive(id string, storedMS int64, createdAt time.Time) time.Time {
	last := createdAt
	if storedMS > 0 {
		last = time.UnixMilli(storedMS)
	}
	s.act.mu.Lock()
	seen, held := s.act.seen[id], s.act.holds[id] > 0
	s.act.mu.Unlock()
	if held {
		return s.nowFn()
	}
	if t := time.UnixMilli(seen); seen > 0 && t.After(last) {
		last = t
	}
	if e := s.entry(id); e != nil {
		if a, ok := e.m.(interface{ LastActivity() time.Time }); ok {
			// Some machines count their own start as use, but nobody asked for a
			// wake-up.
			if t := a.LastActivity(); t.After(last) && !(e.woken && !t.After(e.startedAt)) {
				last = t
			}
		}
	}
	return last
}

func (s *Supervisor) isIdle(id string, ttlSecs int, storedMS int64, createdAt, now time.Time) bool {
	return ttlSecs > 0 && now.Sub(s.lastActive(id, storedMS, createdAt)) > time.Duration(ttlSecs)*time.Second
}

func (s *Supervisor) flushActivityIfDue(ctx context.Context) {
	s.act.flushMu.Lock()
	defer s.act.flushMu.Unlock()
	if now := s.nowFn(); now.Sub(s.act.lastFlush) >= activityFlushInterval {
		s.act.lastFlush = now
		s.flushActivity(ctx)
	}
}

// flushActivity writes the clocks that moved since the last flush.
func (s *Supervisor) flushActivity(ctx context.Context) {
	type mark struct {
		id string
		ms int64
	}
	s.act.mu.Lock()
	marks := make([]mark, 0, len(s.act.dirty))
	for id := range s.act.dirty {
		marks = append(marks, mark{id, s.act.seen[id]})
	}
	clear(s.act.dirty)
	s.act.mu.Unlock()

	for start := 0; start < len(marks); start += activityFlushChunk {
		batch := marks[start:min(start+activityFlushChunk, len(marks))]
		err := s.store.Tx(ctx, func(tx store.Store) error {
			for _, m := range batch {
				if err := tx.TouchSandbox(ctx, m.id, m.ms); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			s.log.Warn("activity flush failed; will retry", "sandboxes", len(marks)-start, "err", err.Error())
			s.act.mu.Lock()
			for _, m := range marks[start:] {
				s.act.dirty[m.id] = struct{}{}
			}
			s.act.mu.Unlock()
			break
		}
	}

	// The store now has what it needs about sandboxes that are not running.
	// Live ones keep their entry: a worker may still hold a row read before this
	// flush, and must not take the sandbox for idle.
	s.act.mu.Lock()
	defer s.act.mu.Unlock()
	for id := range s.act.seen {
		_, dirty := s.act.dirty[id]
		if _, live := s.Get(id); !dirty && !live {
			delete(s.act.seen, id)
		}
	}
}

func (s *Supervisor) forgetActivity(id string) {
	s.act.mu.Lock()
	defer s.act.mu.Unlock()
	delete(s.act.seen, id)
	delete(s.act.dirty, id)
}
