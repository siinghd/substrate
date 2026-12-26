package metrics

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/substrate-sh/substrate/internal/store"
)

// fakeCounters has the shape of netns.Counters without being NetBytes.
type fakeCounters struct{ RxBytes, TxBytes uint64 }

type fakeNet struct {
	now    map[string]fakeCounters
	err    error
	during func()
}

func (f *fakeNet) Counters(context.Context) (map[string]fakeCounters, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := map[string]fakeCounters{}
	for k, v := range f.now {
		out[k] = v
	}
	if f.during != nil {
		f.during()
	}
	return out, nil
}

func wantTx(t *testing.T, step string, m *NetMeter, want map[string]uint64) {
	t.Helper()
	got, err := m.Collect(context.Background())
	if err != nil {
		t.Fatalf("%s: %v", step, err)
	}
	for id, w := range want {
		if got[id].TxBytes != w {
			t.Errorf("%s: %s sent %d, want %d", step, id, got[id].TxBytes, w)
		}
	}
	for id, b := range got {
		if _, ok := want[id]; !ok {
			t.Errorf("%s: unexpected %s: %+v", step, id, b)
		}
	}
}

func TestNetMeterBillsEachByteOnce(t *testing.T) {
	src := &fakeNet{now: map[string]fakeCounters{"old": {TxBytes: 5000}}}
	m := NewNetMeter(NetSourceOf(src.Counters))

	wantTx(t, "first reading of counters that outlived a restart", m, nil)
	src.now = map[string]fakeCounters{"old": {TxBytes: 5100}, "new": {TxBytes: 70}}
	wantTx(t, "growth, and a new sandbox from zero", m, map[string]uint64{"old": 100, "new": 70})
	src.now["old"] = fakeCounters{TxBytes: 30}
	wantTx(t, "recreated counter", m, map[string]uint64{"old": 30})

	src.err = errors.New("nft failed")
	src.now["new"] = fakeCounters{TxBytes: 100}
	if _, err := m.Collect(context.Background()); err == nil {
		t.Fatal("the source's error was swallowed")
	}
	src.err = nil
	src.now["new"] = fakeCounters{TxBytes: 170}
	wantTx(t, "after a failed reading", m, map[string]uint64{"new": 100})

	m.Final("new", NetBytes{TxBytes: 200})
	src.now = map[string]fakeCounters{"new": {TxBytes: 7}} // torn down and set up again
	wantTx(t, "last bytes of the old network plus the new one", m, map[string]uint64{"new": 37})

	// A teardown while the counters are being read: the reading is stale.
	src.now = map[string]fakeCounters{"new": {TxBytes: 10}}
	src.during = func() { m.Final("new", NetBytes{TxBytes: 12}) }
	wantTx(t, "teardown during a reading", m, map[string]uint64{"new": 5})
	src.during, src.now = nil, nil
	wantTx(t, "afterwards", m, nil)
}

// tickOnce runs the sampler until it has buffered at least one sample and
// returns the samples of the first tick.
func tickOnce(t *testing.T, s *Sampler, live []string) map[string]store.UsageSample {
	t.Helper()
	s.interval, s.rollup = 10*time.Millisecond, time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var got []store.UsageSample
	go func() {
		defer close(done)
		s.Run(ctx, fakeLive{ids: live}, func(string) (string, string) { return "prj", "user" })
	}()
	deadline := time.Now().Add(5 * time.Second)
	for len(got) == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
		got = s.Pending()
	}
	cancel()
	<-done
	out := map[string]store.UsageSample{}
	for _, u := range got {
		if _, dup := out[u.SandboxID]; !dup {
			out[u.SandboxID] = u
		}
	}
	return out
}

// TestUnmeasurableSandboxIsStillBilledForItsTime: hv sandboxes expose no pid,
// so the sampler skipped them and they were invoiced as if they never ran.
func TestUnmeasurableSandboxIsStillBilledForItsTime(t *testing.T) {
	s := NewSampler(nopStore{}, nil)
	s.SetTier("hv")
	s.SetCgroupResolver(func(string) *CgroupStats { return nil })
	before := testutil.ToFloat64(countUsageMissing.WithLabelValues("hv"))
	u, ok := tickOnce(t, s, []string{"sb_vm"})["sb_vm"]
	if !ok || !u.Running || u.IntervalS < 1 || u.ProjectID != "prj" {
		t.Fatalf("sample = %+v (present: %v)", u, ok)
	}
	if testutil.ToFloat64(countUsageMissing.WithLabelValues("hv")) <= before {
		t.Error("the missing measurement was not counted")
	}
}

func TestSamplerRecordsEgress(t *testing.T) {
	src := &fakeNet{now: map[string]fakeCounters{}}
	m := NewNetMeter(NetSourceOf(src.Counters))
	wantTx(t, "baseline", m, nil)
	src.now = map[string]fakeCounters{"sb_live": {RxBytes: 5, TxBytes: 900}}
	m.Final("sb_gone", NetBytes{TxBytes: 42})

	s := NewSampler(nopStore{}, nil)
	s.SetNetMeter(m)
	s.SetCgroupResolver(func(string) *CgroupStats { return &CgroupStats{CPUUS: 1, MemPeakKB: 7} })
	sent := testutil.ToFloat64(countSandboxNetwork.WithLabelValues("sent"))
	cpu := testutil.ToFloat64(countSandboxCPU)
	got := tickOnce(t, s, []string{"sb_live"})
	// The totals include the last bytes of a sandbox that is gone.
	if n := testutil.ToFloat64(countSandboxNetwork.WithLabelValues("sent")) - sent; n != 942 {
		t.Errorf("counted %v bytes sent, want 942", n)
	}
	if testutil.ToFloat64(countSandboxCPU) <= cpu || testutil.ToFloat64(gaugeSandboxMemory) != 7<<10 {
		t.Errorf("CPU %v, memory %v", testutil.ToFloat64(countSandboxCPU)-cpu, testutil.ToFloat64(gaugeSandboxMemory))
	}
	if u := got["sb_live"]; u.TxBytes != 900 || u.RxBytes != 5 || u.CPUUS != 1 {
		t.Errorf("live sandbox: %+v", u)
	}
	if u := got["sb_gone"]; u.TxBytes != 42 || u.Running {
		t.Errorf("a stopped sandbox's last bytes: %+v", u)
	}
}

// TestShutdownFlushesFinalBytes: at shutdown every network is torn down after
// the last tick.
func TestShutdownFlushesFinalBytes(t *testing.T) {
	src := &fakeNet{now: map[string]fakeCounters{}}
	m := NewNetMeter(NetSourceOf(src.Counters))
	wantTx(t, "baseline", m, nil)
	fs := &recordingStore{}
	s := NewSampler(fs, nil) // default 15s interval: no tick will happen
	s.SetNetMeter(m)
	m.Final("sb_1", NetBytes{TxBytes: 9})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.Run(ctx, fakeLive{}, func(string) (string, string) { return "prj", "" })
	if len(fs.got) != 1 || fs.got[0].TxBytes != 9 {
		t.Fatalf("flushed %+v", fs.got)
	}
}

type recordingStore struct {
	store.Store
	got []store.UsageSample
}

func (r *recordingStore) InsertUsageSamples(_ context.Context, us []store.UsageSample) error {
	r.got = append(r.got, us...)
	return nil
}

func TestSetBackupEnabled(t *testing.T) {
	for on, want := range map[bool]float64{true: 1, false: 0} {
		if SetBackupEnabled(on); testutil.ToFloat64(gaugeBackupEnabled) != want {
			t.Errorf("%v: %v", on, testutil.ToFloat64(gaugeBackupEnabled))
		}
	}
}

func TestObserveBackup(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	ObserveBackup(nil, at)
	ObserveBackup(errors.New("disk full"), at.Add(time.Hour))
	if ok, last := testutil.ToFloat64(gaugeBackupOK), testutil.ToFloat64(gaugeBackupLast); ok != 0 || last != 1_800_000_000 {
		t.Fatalf("ok=%v last=%v, want 0 and the time of the last success", ok, last)
	}
}
