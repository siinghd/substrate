package metrics

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestProcResolverMeasuresRealProcess attempts the real thing: burn CPU and
// assert the resolver observes the delta and resident memory. This is the
// production stats path — if it reports zeros, the usage ledger is dead.
// The spinner runs in-process so the measured PID is unambiguous (a shell
// wrapper would fork the burner into a different PID).
func TestProcResolverMeasuresRealProcess(t *testing.T) {
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-stop:
				return
			default:
				x := 1
				for i := 0; i < 100000; i++ {
					x += i
				}
				_ = x
			}
		}
	}()
	defer func() { close(stop); <-done }()

	pid := os.Getpid()
	r := NewProcResolver(func(id string) (int, bool) {
		if id == "sb_busy000000001" {
			return pid, true
		}
		return 0, false
	})

	first := r.Stats("sb_busy000000001")
	if first == nil {
		t.Fatal("resolver returned nil for live pid")
	}
	if first.MemPeakKB <= 0 {
		t.Fatalf("RSS not observed: %+v", first)
	}
	time.Sleep(400 * time.Millisecond) // let the spinner accumulate ticks
	second := r.Stats("sb_busy000000001")
	if second.CPUUS <= 0 {
		t.Fatalf("no CPU delta measured across ticks: %+v", second)
	}

	// Unknown sandbox: no sample, no crash.
	if got := r.Stats("sb_unknown00001"); got != nil {
		t.Fatalf("unknown sandbox produced stats: %+v", got)
	}
}

// fakeCgroup writes a cgroup v2 directory under root.
func fakeCgroup(t *testing.T, root, name string, cpuUS, current, inactive uint64) {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for file, content := range map[string]string{
		"cpu.stat":       fmt.Sprintf("usage_usec %d\nuser_usec 1\nsystem_usec 1\n", cpuUS),
		"memory.current": fmt.Sprintf("%d\n", current),
		"memory.stat":    fmt.Sprintf("anon 1\ninactive_file %d\nactive_file 0\n", inactive),
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestCgroupIsPreferredOverOneProcess: on gVisor the guest's work happens
// outside the process whose pid we know, so its /proc entry is not the bill.
func TestCgroupIsPreferredOverOneProcess(t *testing.T) {
	root := t.TempDir()
	r := NewProcResolver(func(string) (int, bool) { return os.Getpid(), true })
	r.cgroupRoot = root
	r.SetCgroupSource(func(id string) (string, bool) { return "/substrate-" + id, true })

	step := func(name string, wantCPU, wantMemKB int64) {
		t.Helper()
		st := r.Stats("sb_1")
		if st == nil || st.CPUUS != wantCPU || st.MemPeakKB != wantMemKB {
			t.Fatalf("%s: %+v, want cpu %d mem %d", name, st, wantCPU, wantMemKB)
		}
	}
	fakeCgroup(t, root, "substrate-sb_1", 7_000_000, 300<<20, 100<<20)
	step("first reading is a baseline; droppable cache is not billed", 0, 200<<10)
	fakeCgroup(t, root, "substrate-sb_1", 9_500_000, 300<<20, 0)
	step("delta", 2_500_000, 300<<10)

	// A failed reading must neither switch to the process nor lose time.
	if err := os.Remove(filepath.Join(root, "substrate-sb_1", "cpu.stat")); err != nil {
		t.Fatal(err)
	}
	if st := r.Stats("sb_1"); st != nil {
		t.Fatalf("unreadable cgroup gave %+v", st)
	}
	fakeCgroup(t, root, "substrate-sb_1", 9_600_000, 0, 0)
	step("gap is covered", 100_000, 0)

	// A new container for the same sandbox, already past the old counter.
	if err := os.Rename(filepath.Join(root, "substrate-sb_1"), filepath.Join(root, "previous")); err != nil {
		t.Fatal(err)
	}
	fakeCgroup(t, root, "substrate-sb_1", 20_000_000, 0, 0)
	step("a new instance started at zero", 20_000_000, 0)
}

// TestSharedCgroupIsNeverMetered: the process tier's shim lives in this
// daemon's own cgroup. Metering that would bill one tenant for the whole node.
func TestSharedCgroupIsNeverMetered(t *testing.T) {
	for _, tc := range []struct {
		cgroup string
		want   string
	}{
		{"0::/system.slice/noded.service\n", ""},
		{"0::/substrate-sb_abc\n", "/substrate-sb_abc"},
		{"0::/substrate-sb_abc/nested\n", ""},
		{"4:memory:/substrate-sb_abc\n", ""}, // cgroup v1
		{"", ""},
	} {
		got, ok := parseOwnCgroup("sb_abc", tc.cgroup)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("parseOwnCgroup(%q) = %q, %v; want %q", tc.cgroup, got, ok, tc.want)
		}
	}
	if _, ok := parseOwnCgroup("", "0::/anything\n"); ok {
		t.Error("an empty sandbox id matches every cgroup")
	}
}

// cgroupResolver reads fake cgroups only; ids without one cannot be measured.
func cgroupResolver(root string) *ProcResolver {
	r := NewProcResolver(func(string) (int, bool) { return 0, false })
	r.cgroupRoot = root
	r.SetCgroupSource(func(id string) (string, bool) { return "/" + id, true })
	return r
}

func wantCPU(t *testing.T, step string, st *CgroupStats, want int64) {
	t.Helper()
	if st == nil || st.CPUUS != want {
		t.Errorf("%s: %+v, want %d us", step, st, want)
	}
}

// TestShortSandboxesPayForTheirCPU: the first reading was always a baseline, so
// a sandbox that lived for one tick used its CPU for free.
func TestShortSandboxesPayForTheirCPU(t *testing.T) {
	root := t.TempDir()
	r := cgroupResolver(root)
	fakeCgroup(t, root, "old", 5_000_000, 0, 0)
	r.Sync([]string{"old", "unreadable"}) // adopted from the previous process
	wantCPU(t, "adopted", r.Stats("old"), 0)
	fakeCgroup(t, root, "unreadable", 7_000_000, 0, 0)
	wantCPU(t, "adopted, readable only later", r.Stats("unreadable"), 0)
	fakeCgroup(t, root, "unreadable", 7_000_100, 0, 0)
	wantCPU(t, "its growth", r.Stats("unreadable"), 100)

	var billed int64
	for i := range 10 {
		id := fmt.Sprintf("short%d", i)
		fakeCgroup(t, root, id, 56_000_000, 0, 0)
		r.Sync([]string{"old", id})
		billed += r.Stats(id).CPUUS
	}
	if billed != 560_000_000 {
		t.Errorf("billed %d us of 560000000", billed)
	}
}

// TestReadingsAreForgottenWithTheirCgroup: forgetting one earlier bills the whole
// counter again, keeping it longer leaks one entry per sandbox.
func TestReadingsAreForgottenWithTheirCgroup(t *testing.T) {
	root := t.TempDir()
	r := cgroupResolver(root)
	r.Sync(nil)
	fakeCgroup(t, root, "sb", 1_000, 0, 0)
	r.Sync([]string{"sb"})
	wantCPU(t, "new", r.Stats("sb"), 1_000)

	r.Sync(nil) // stopped being live, for example because a kill failed
	fakeCgroup(t, root, "sb", 1_500, 0, 0)
	r.Sync([]string{"sb"})
	wantCPU(t, "live again in the same cgroup", r.Stats("sb"), 500)
	fakeCgroup(t, root, "sb", 1_400, 0, 0)
	wantCPU(t, "a reading that was overtaken", r.Stats("sb"), 0)

	if err := os.RemoveAll(filepath.Join(root, "sb")); err != nil {
		t.Fatal(err)
	}
	r.Sync(nil)
	if len(r.last) != 0 {
		t.Errorf("still remembered: %v", r.last)
	}
}

// TestProcessReadingSurvivesAFailedRead: on the process tier a single failure
// used to drop the baseline.
func TestProcessReadingSurvivesAFailedRead(t *testing.T) {
	pid := os.Getpid()
	r := NewProcResolver(func(string) (int, bool) { return pid, true })
	r.Sync(nil)
	first := r.Stats("sb")
	if first == nil || first.CPUUS != int64(r.last["sb"].us) {
		t.Fatalf("first reading %+v, want all of %d us", first, r.last["sb"].us)
	}
	pid = 0
	if st := r.Stats("sb"); st != nil {
		t.Fatalf("measured without a pid: %+v", st)
	}
	pid = os.Getpid()
	before := r.last["sb"].us
	st := r.Stats("sb")
	if st == nil || st.CPUUS != int64(r.last["sb"].us-before) {
		t.Fatalf("after a failed reading: %+v, want only the growth since %d", st, before)
	}
}

// TestFinalCPUIsBilledOnce covers the time between the last tick and a kill.
func TestFinalCPUIsBilledOnce(t *testing.T) {
	root := t.TempDir()
	r := cgroupResolver(root)
	r.Sync(nil)
	fakeCgroup(t, root, "sb_gone", 1_000, 0, 0)
	r.Sync([]string{"sb_gone"})
	wantCPU(t, "last tick", r.Stats("sb_gone"), 1_000)
	fakeCgroup(t, root, "sb_gone", 1_300, 0, 0)
	r.Final("sb_gone")
	r.Final("sb_gone") // the kill failed and was tried again
	fakeCgroup(t, root, "sb_live", 40, 0, 0)
	r.Final("sb_live")
	fakeCgroup(t, root, "sb_live", 50, 0, 0) // paused and resumed within a tick
	r.Final("sb_missing")

	// Bytes and CPU of one sandbox share a sample: the ledger keeps only one per
	// sandbox and instant.
	src := &fakeNet{now: map[string]fakeCounters{}}
	m := NewNetMeter(NetSourceOf(src.Counters))
	wantTx(t, "baseline", m, nil)
	m.Final("sb_gone", NetBytes{TxBytes: 42})
	s := NewSampler(nopStore{}, nil)
	s.SetNetMeter(m)
	s.SetProcResolver(r)
	got := tickOnce(t, s, []string{"sb_live"})
	if u := got["sb_gone"]; u.CPUUS != 300 || u.TxBytes != 42 || u.Running {
		t.Errorf("stopped sandbox: %+v", u)
	}
	if u := got["sb_live"]; u.CPUUS != 50 || !u.Running {
		t.Errorf("live sandbox: %+v", u)
	}
	if len(got) != 2 || len(r.DrainFinal()) != 0 {
		t.Errorf("samples %+v, or something is still owed", got)
	}
}

func TestShutdownFlushesFinalCPU(t *testing.T) {
	root := t.TempDir()
	r := cgroupResolver(root)
	r.Sync(nil)
	fakeCgroup(t, root, "sb", 900, 0, 0)
	r.Final("sb")
	fs := &recordingStore{}
	s := NewSampler(fs, nil)
	s.SetProcResolver(r)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s.Run(ctx, fakeLive{}, func(string) (string, string) { return "prj", "" })
	if len(fs.got) != 1 || fs.got[0].CPUUS != 900 {
		t.Fatalf("flushed %+v", fs.got)
	}
}
