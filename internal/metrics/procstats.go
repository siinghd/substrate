package metrics

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

// ProcResolver measures the CPU and memory of each live sandbox from the host.
//
// It reads the sandbox's cgroup when it has one of its own, and falls back to
// the single host process otherwise. The cgroup matters on the gVisor tier:
// guest code runs in stub processes beside the sentry, so the sentry's own
// /proc entry misses most of what a busy guest burns.
//
// Each CgroupStats carries the CPU time used since the previous call and the
// memory resident now. Network counters come from a NetMeter.
//
// Call Sync once at startup, before any sandbox can start, and then before every
// round of Stats. What is live at the first call may have been billed by an
// earlier process, so its counters are only a baseline. Everything that appears
// later started at zero and is billed from its first reading in full; otherwise
// a sandbox that lives for one tick would use the CPU for free.
type ProcResolver struct {
	pids       PIDSource
	cgroups    CgroupSource
	cgroupRoot string

	mu     sync.Mutex
	primed bool // the first Sync has happened
	// last is kept until the cgroup or process it was read from is gone, even
	// when a reading fails or the sandbox stops being live. A forgotten one
	// would look new and be billed from zero a second time.
	last map[string]cpuReading
	// adopted sandboxes were live at the first Sync but could not be read then.
	adopted map[string]bool
	owed    map[string]int64 // CPU from Final, not yet billed
}

// PIDSource maps a sandbox ID to the host PID of its VMM/shim process.
type PIDSource func(sandboxID string) (pid int, ok bool)

// CgroupSource maps a sandbox ID to the cgroup v2 directory that holds the whole
// sandbox and nothing else, as a path below the cgroup mount ("/substrate-sb_x").
type CgroupSource func(sandboxID string) (path string, ok bool)

// cpuReading is a cumulative CPU counter and the thing it was read from. A
// restarted sandbox gets a new cgroup or process whose counter starts at zero.
type cpuReading struct {
	cgroup   bool // from a cgroup rather than a process
	instance string
	dir      string // of a cgroup
	pid      int    // of a process
	us       uint64
}

func NewProcResolver(src PIDSource) *ProcResolver {
	return &ProcResolver{pids: src, cgroupRoot: "/sys/fs/cgroup", last: map[string]cpuReading{},
		adopted: map[string]bool{}, owed: map[string]int64{}}
}

// SetCgroupSource names each sandbox's cgroup explicitly. Without it the
// resolver uses the cgroup of the sandbox's process, provided that the cgroup is
// named after the sandbox. Call it before sampling starts.
func (r *ProcResolver) SetCgroupSource(src CgroupSource) { r.cgroups = src }

// userHZ is the fixed procfs clock tick userspace constant (_SC_CLK_TCK);
// Linux exports jiffies in /proc/<pid>/stat divided by this value.
const userHZ = 100

// Stats returns nil when the sandbox cannot be measured. It is still running
// and still billable; see Sampler.
func (r *ProcResolver) Stats(sandboxID string) *CgroupStats {
	cur, memKB, err := r.read(sandboxID)
	if err != nil {
		return nil // the next good reading covers this gap
	}
	return &CgroupStats{CPUUS: r.advance(sandboxID, cur), MemPeakKB: memKB}
}

// Final takes a last reading of a sandbox that is about to be killed or paused,
// while its cgroup still exists. Without it the CPU since the previous tick is
// never billed. The result is held for DrainFinal.
func (r *ProcResolver) Final(sandboxID string) {
	cur, _, err := r.read(sandboxID)
	if err != nil {
		return
	}
	if us := r.advance(sandboxID, cur); us > 0 {
		r.mu.Lock()
		r.owed[sandboxID] += us
		r.mu.Unlock()
	}
}

// DrainFinal returns the CPU microseconds that Final recorded and forgets them.
func (r *ProcResolver) DrainFinal() map[string]int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := r.owed
	r.owed = map[string]int64{}
	return out
}

func (r *ProcResolver) read(sandboxID string) (cpuReading, int64, error) {
	pid, havePID := r.pids(sandboxID)
	havePID = havePID && pid > 0
	cur, memKB, err := r.readCgroup(sandboxID, pid, havePID)
	// Once read from a cgroup, never from the process: the two counters are not
	// comparable.
	if err == nil || !havePID || r.lastFromCgroup(sandboxID) {
		return cur, memKB, err
	}
	return readProcess(pid)
}

// advance makes cur the last reading and returns the CPU to bill for it.
func (r *ProcResolver) advance(sandboxID string, cur cpuReading) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	prev, seen := r.last[sandboxID]
	same := seen && prev.instance == cur.instance
	if same && cur.us < prev.us {
		return 0 // Final and Stats overlapped, and the later reading came first
	}
	baseline := !r.primed || r.adopted[sandboxID]
	delete(r.adopted, sandboxID)
	r.last[sandboxID] = cur
	switch {
	case same:
		return int64(cur.us - prev.us)
	case !seen && baseline:
		return 0 // may include time that was billed before a restart
	case seen && prev.cgroup != cur.cgroup:
		return 0 // the cgroup includes the process that was billed so far
	default:
		return int64(cur.us)
	}
}

var errNoCgroup = errors.New("sandbox has no cgroup of its own")

func (r *ProcResolver) readCgroup(sandboxID string, pid int, havePID bool) (cpuReading, int64, error) {
	path, ok := "", false
	if r.cgroups != nil {
		path, ok = r.cgroups(sandboxID)
	}
	if !ok && havePID {
		path, ok = ownCgroup(sandboxID, pid)
	}
	if !ok {
		return cpuReading{}, 0, errNoCgroup
	}
	dir := filepath.Join(r.cgroupRoot, filepath.Clean("/"+path))
	instance, err := cgroupInstance(dir)
	if err != nil {
		return cpuReading{}, 0, err
	}
	cpu, err := readKeyed(filepath.Join(dir, "cpu.stat"), "usage_usec")
	if err != nil {
		return cpuReading{}, 0, err
	}
	memKB, err := readCgroupMemKB(dir)
	if err != nil {
		return cpuReading{}, 0, err
	}
	return cpuReading{cgroup: true, instance: instance, dir: dir, us: cpu}, memKB, nil
}

// cgroupInstance names one cgroup. Its inode number is never used again, unlike
// its path, which a restarted sandbox shares with the one before.
func cgroupInstance(dir string) (string, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return "", err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return fmt.Sprintf("%s#%d", dir, st.Ino), nil
	}
	return dir, nil
}

func processInstance(pid int, start string) string { return fmt.Sprintf("pid %d@%s", pid, start) }

// exists reports whether what c was read from is still there.
func (c cpuReading) exists() bool {
	var now string
	var err error
	if c.cgroup {
		now, err = cgroupInstance(c.dir)
	} else {
		var start string
		_, start, err = readProcessTicks(c.pid)
		now = processInstance(c.pid, start)
	}
	return err == nil && now == c.instance
}

// ownCgroup returns the v2 cgroup of pid if it is named after the sandbox. Any
// other cgroup is shared, typically with this daemon, and metering it would
// bill one tenant for the whole node.
func ownCgroup(sandboxID string, pid int) (string, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return "", false
	}
	return parseOwnCgroup(sandboxID, string(b))
}

func parseOwnCgroup(sandboxID, procCgroup string) (string, bool) {
	for _, line := range strings.Split(procCgroup, "\n") {
		path, isV2 := strings.CutPrefix(line, "0::")
		if isV2 && sandboxID != "" && strings.Contains(filepath.Base(path), sandboxID) {
			return path, true
		}
	}
	return "", false
}

// readCgroupMemKB returns the cgroup's working set: everything charged to it
// except file cache that the kernel can drop at will. memory.peak would not do;
// it never goes down, and this value is integrated over time to make a bill.
func readCgroupMemKB(dir string) (int64, error) {
	b, err := os.ReadFile(filepath.Join(dir, "memory.current"))
	if err != nil {
		return 0, err
	}
	current, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("memory.current: %w", err)
	}
	inactive, err := readKeyed(filepath.Join(dir, "memory.stat"), "inactive_file")
	if err != nil {
		return 0, err
	}
	return int64((current - min(current, inactive)) / 1024), nil
}

// readKeyed reads one value from a flat "key value" cgroup file.
func readKeyed(path, key string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, key+" "); ok {
			return strconv.ParseUint(strings.TrimSpace(v), 10, 64)
		}
	}
	return 0, fmt.Errorf("%s: no %s", path, key)
}

func (r *ProcResolver) lastFromCgroup(sandboxID string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.last[sandboxID].cgroup
}

// Sync tells the resolver what is live now. The first call takes the baselines;
// later ones drop the readings whose cgroup or process is gone, which would
// otherwise pile up, one for every sandbox there ever was. It costs one reading
// per sandbox the first time and O(live) after that.
func (r *ProcResolver) Sync(liveIDs []string) {
	r.mu.Lock()
	first := !r.primed
	r.mu.Unlock()
	if first {
		for _, id := range liveIDs {
			cur, _, err := r.read(id)
			if err == nil {
				r.advance(id, cur)
				continue
			}
			r.mu.Lock()
			r.adopted[id] = true
			r.mu.Unlock()
		}
	}

	live := make(map[string]struct{}, len(liveIDs))
	for _, id := range liveIDs {
		live[id] = struct{}{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.primed = true
	for id, last := range r.last {
		if _, ok := live[id]; !ok && !last.exists() {
			delete(r.last, id)
		}
	}
	for id := range r.adopted {
		if _, ok := live[id]; !ok {
			delete(r.adopted, id)
		}
	}
}

// readProcess reads one process: its CPU including reaped children, and its RSS.
func readProcess(pid int) (cpuReading, int64, error) {
	ticks, start, err := readProcessTicks(pid)
	if err != nil {
		return cpuReading{}, 0, err
	}
	rssKB, err := ReadProcRSS(pid)
	if err != nil {
		rssKB = 0
	}
	return cpuReading{instance: processInstance(pid, start), pid: pid, us: ticks * (1e6 / userHZ)}, rssKB, nil
}

// readProcessTicks sums utime+stime+cutime+cstime from /proc/<pid>/stat:
// guest workloads run as (grand)children of the shim, and reaped children
// accumulate into cutime/cstime, so the sum tracks actual compute delivered.
// It also returns the process start time, which tells a reused pid apart.
func readProcessTicks(pid int) (total uint64, start string, err error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, "", err
	}
	s := string(b)
	// Fields after the parenthesized comm (which may contain spaces).
	i := strings.LastIndex(s, ")")
	if i < 0 || i+2 > len(s) {
		return 0, "", fmt.Errorf("stat parse: no comm close")
	}
	f := strings.Fields(s[i+2:])
	// Remaining fields start at state (field 3); utime=14, stime=15, cutime=16,
	// cstime=17 → indices 11..14 here, and starttime=22 → 19.
	if len(f) < 20 {
		return 0, "", fmt.Errorf("stat parse: short")
	}
	for _, idx := range []int{11, 12, 13, 14} {
		v, err := strconv.ParseUint(f[idx], 10, 64)
		if err != nil {
			return 0, "", fmt.Errorf("stat parse: %w", err)
		}
		total += v
	}
	return total, f[19], nil
}

// ReadProcRSS reads VmRSS (KB) for a host pid from /proc/<pid>/status.
// Exported for reuse by measurement tooling (bench/phase0 resident sampling).
func ReadProcRSS(pid int) (int64, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				return 0, fmt.Errorf("status VmRSS parse")
			}
			kb, err := strconv.ParseInt(fields[1], 10, 64)
			if err != nil {
				return 0, err
			}
			return kb, nil
		}
	}
	return 0, fmt.Errorf("no VmRSS line")
}
