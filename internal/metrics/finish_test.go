package metrics

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

// ledger keeps one sample per sandbox and millisecond, as the store does.
type ledger struct {
	store.Store
	fail int // so many inserts are refused
	got  map[string][]store.UsageSample
	seen map[string]bool
	// during runs in the middle of an insert.
	during func()
}

func (l *ledger) InsertUsageSamples(_ context.Context, us []store.UsageSample) error {
	if l.during != nil {
		l.during()
	}
	if l.fail > 0 {
		l.fail--
		return errors.New("store unavailable")
	}
	if l.got == nil {
		l.got, l.seen = map[string][]store.UsageSample{}, map[string]bool{}
	}
	for _, u := range us {
		if k := u.SandboxID + u.TS.Truncate(time.Millisecond).String(); !l.seen[k] {
			l.seen[k] = true
			l.got[u.SandboxID] = append(l.got[u.SandboxID], u)
		}
	}
	return nil
}

func (l *ledger) total(id string) (cpu, tx int64) {
	for _, u := range l.got[id] {
		cpu, tx = cpu+u.CPUUS, tx+u.TxBytes
	}
	return cpu, tx
}

func noOwner(string) (string, string) { return "", "" }

// runOnce lets Run do nothing but its last flush.
func runOnce(s *Sampler) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.Run(ctx, fakeLive{}, noOwner)
}

// TestFinishStoresWhatRunLeft: what is measured after Run has ended, and what the
// store refused, used to be lost, and with it the last seconds of every sandbox.
func TestFinishStoresWhatRunLeft(t *testing.T) {
	src := &fakeNet{now: map[string]fakeCounters{}}
	m := NewNetMeter(NetSourceOf(src.Counters))
	wantTx(t, "baseline", m, nil)
	proc := NewProcResolver(func(string) (int, bool) { return 0, false })
	proc.owed["sb_1"] = 100
	l := &ledger{fail: 2} // the flush at the end of Run, and the first retry
	s := NewSampler(l, nil)
	s.SetNetMeter(m)
	s.SetProcResolver(proc)
	runOnce(s)

	proc.owed["sb_1"], proc.owed["sb_2"] = 20, 3
	m.Final("sb_1", NetBytes{TxBytes: 5})
	src.now = map[string]fakeCounters{"sb_3": {TxBytes: 7}}
	if err := s.Finish(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(t.Context()); err != nil { // bills nothing twice
		t.Fatal(err)
	}
	for id, want := range map[string][2]int64{"sb_1": {120, 5}, "sb_2": {3, 0}, "sb_3": {0, 7}} {
		if cpu, tx := l.total(id); cpu != want[0] || tx != want[1] {
			t.Errorf("%s: %d us and %d bytes, want %v", id, cpu, tx, want)
		}
	}
}

func TestFinishReportsWhatItCannotStore(t *testing.T) {
	l := &ledger{fail: 1000}
	s := NewSampler(l, nil)
	proc := NewProcResolver(func(string) (int, bool) { return os.Getpid(), true })
	proc.owed["sb_1"] = 1
	s.SetProcResolver(proc) // and no network meter
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if s.Finish(ctx) == nil {
		t.Fatal("lost readings without an error")
	}
	l.fail = 0
	if err := s.Finish(t.Context()); err != nil {
		t.Fatal(err)
	}
	if cpu, _ := l.total("sb_1"); cpu != 1 {
		t.Errorf("%d us after the store came back", cpu)
	}
}

// Two rounds in one millisecond must not have the same time: the ledger would
// drop the second.
func TestStampsDiffer(t *testing.T) {
	s := NewSampler(nopStore{}, nil)
	last := s.stamped
	for range 5 {
		now := s.stamp()
		if now.UnixMilli() <= last.UnixMilli() {
			t.Fatalf("%s after %s", now, last)
		}
		last = now
	}
}

// TestStoredThrough: invoices are written once this time has passed the end of
// the month, so it must never run ahead of a sample that is not stored.
func TestStoredThrough(t *testing.T) {
	l := &ledger{}
	begin := time.Now()
	s := NewSampler(l, nil)
	if got := s.StoredThrough(); got.Before(begin.Add(-10*time.Millisecond)) || got.After(time.Now()) {
		t.Fatalf("at the start: %s", got)
	}
	proc := NewProcResolver(func(string) (int, bool) { return 0, false })
	s.SetProcResolver(proc)
	round := func() time.Time { // as after a tick
		t.Helper()
		proc.owed["sb_1"] = 1
		s.collectFinal(noOwner)
		return s.pending[len(s.pending)-1].TS
	}
	want := func(when string, oldest time.Time) {
		t.Helper()
		if got := s.StoredThrough(); !got.Equal(oldest.Add(-time.Millisecond)) {
			t.Errorf("%s: %s, want just before %s", when, got, oldest)
		}
	}
	first := round()
	want("one sample held", first)
	round()
	want("two held", first)
	l.fail = 1
	l.during = func() { want("being written", first) }
	if s.flush(t.Context()) == nil {
		t.Fatal("no error")
	}
	want("refused by the store", first)
	if err := s.flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	l.during = nil

	// Nothing runs any more, and yet time goes on.
	s.interval = 5 * time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); s.Run(ctx, fakeLive{}, noOwner) }()
	idle := time.Now()
	for deadline := idle.Add(5 * time.Second); !s.StoredThrough().After(idle); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("an idle node does not advance")
		}
	}
	cancel()
	<-done
}
