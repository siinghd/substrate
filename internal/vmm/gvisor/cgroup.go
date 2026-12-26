package gvisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/substrate-sh/substrate/internal/vmm"
)

const (
	defaultCgroupRoot   = "/sys/fs/cgroup"
	defaultCgroupParent = "substrate.slice"

	cpuPeriodUS = 100_000
	// sliceCPUWeight sits below system.slice's default of 100, so when the
	// node is saturated noded, sshd and the database win over tenants.
	sliceCPUWeight = 50
)

// requiredControllers must all be delegated for the limits to exist at all.
var requiredControllers = []string{"cpu", "memory", "pids"}

// validCgroupParent keeps the slice to one plain path element: its name is
// joined to the cgroup root and to runsc's cgroupsPath.
var validCgroupParent = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

// limits are the host-side resource ceilings of one sandbox.
type limits struct {
	memoryBytes int64
	cpuQuotaUS  int64
	cpuShares   uint64
	pids        int64
}

func (l limits) cpuMax() string { return fmt.Sprintf("%d %d", l.cpuQuotaUS, cpuPeriodUS) }

func limitsFor(t vmm.TemplateSpec) limits {
	mem, vcpus := t.MemMiB, t.VCPUs
	if mem <= 0 {
		mem = 512
	}
	if vcpus <= 0 {
		vcpus = 1
	}
	return limits{
		memoryBytes: int64(mem) << 20,
		cpuQuotaUS:  int64(vcpus) * cpuPeriodUS,
		cpuShares:   uint64(vcpus) * 1024,
		pids:        maxProcs,
	}
}

// cgroupSlice is the one cgroup v2 directory that parents every sandbox. It
// carries the aggregate cap: per-sandbox limits alone still let enough
// sandboxes add up to the whole machine.
type cgroupSlice struct {
	root   string // the cgroup2 mount point
	parent string // slice name, one path element

	memoryMiB int // 0 = host memory minus a reserve
	cpuMillis int // 0 = host CPUs minus a reserve

	mu sync.Mutex
}

func (c *cgroupSlice) path() string          { return filepath.Join(c.root, c.parent) }
func (c *cgroupSlice) leaf(id string) string { return filepath.Join(c.path(), containerID(id)) }

// specPath is the sandbox cgroup as runsc wants it: relative to the mount.
func (c *cgroupSlice) specPath(id string) string {
	return "/" + c.parent + "/" + containerID(id)
}

// check verifies, without changing anything, that limits can be applied here.
func (c *cgroupSlice) check() error {
	if !validCgroupParent.MatchString(c.parent) {
		return fmt.Errorf("invalid cgroup parent %q: want a single name such as %q", c.parent, defaultCgroupParent)
	}
	have, err := readTrim(filepath.Join(c.root, "cgroup.controllers"))
	if err != nil {
		return fmt.Errorf("cgroup v2 is required to limit sandboxes: %w", err)
	}
	if missing := missingControllers(have); len(missing) > 0 {
		return fmt.Errorf("cgroup controllers %v are not available in %s", missing, c.root)
	}
	if err := unix.Access(c.root, unix.W_OK); err != nil {
		return fmt.Errorf("cannot create cgroups in %s: %w", c.root, err)
	}
	return nil
}

// ensure creates the slice and (re)applies the aggregate cap. It runs before
// every create, not once, because runsc would silently recreate a slice that
// disappeared -- without any cap. It only writes values that differ.
//
// It reports whether the kernel accounts swap per cgroup.
func (c *cgroupSlice) ensure() (swap bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.check(); err != nil {
		return false, err
	}
	memBytes, cpuQuota, pids, err := c.aggregate()
	if err != nil {
		return false, err
	}
	if err := enableControllers(c.root); err != nil {
		return false, err
	}
	dir := c.path()
	if err := os.Mkdir(dir, 0o755); err != nil && !errors.Is(err, os.ErrExist) {
		return false, fmt.Errorf("create sandbox slice: %w", err)
	}
	swapFile := filepath.Join(dir, "memory.swap.max")
	if _, err := os.Stat(swapFile); err == nil {
		swap = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	want := [][2]string{
		{"memory.max", strconv.FormatInt(memBytes, 10)},
		{"cpu.max", fmt.Sprintf("%d %d", cpuQuota, cpuPeriodUS)},
		{"cpu.weight", strconv.Itoa(sliceCPUWeight)},
		{"pids.max", strconv.FormatInt(pids, 10)},
	}
	if swap {
		// Tenants must not push the rest of the host into swap.
		want = append(want, [2]string{"memory.swap.max", "0"})
	}
	for _, kv := range want {
		if err := setIfDifferent(filepath.Join(dir, kv[0]), kv[1]); err != nil {
			return false, fmt.Errorf("apply aggregate sandbox limit: %w", err)
		}
	}
	return swap, enableControllers(dir)
}

// aggregate returns the ceilings for all sandboxes together.
func (c *cgroupSlice) aggregate() (memBytes, cpuQuotaUS, pids int64, err error) {
	if c.memoryMiB < 0 || c.cpuMillis < 0 {
		return 0, 0, 0, fmt.Errorf("aggregate sandbox limits must not be negative (memory %d MiB, cpu %d millis)", c.memoryMiB, c.cpuMillis)
	}
	memBytes = int64(c.memoryMiB) << 20
	if memBytes == 0 {
		var si unix.Sysinfo_t
		if err := unix.Sysinfo(&si); err != nil {
			return 0, 0, 0, fmt.Errorf("read host memory: %w", err)
		}
		memBytes = sliceMemory(int64(si.Totalram) * int64(si.Unit))
	}
	cpuQuotaUS = int64(c.cpuMillis) * cpuPeriodUS / 1000
	if cpuQuotaUS == 0 {
		// Nine tenths, so the host keeps some CPU even if weights misbehave.
		cpuQuotaUS = int64(runtime.NumCPU()) * cpuPeriodUS * 9 / 10
	}
	// The kernel rejects quotas under 1ms.
	cpuQuotaUS = max(cpuQuotaUS, 1000)

	threads, err := readInt("/proc/sys/kernel/threads-max")
	if err != nil {
		return 0, 0, 0, err
	}
	pidMax, err := readInt("/proc/sys/kernel/pid_max")
	if err != nil {
		return 0, 0, 0, err
	}
	return memBytes, cpuQuotaUS, min(threads, pidMax) / 2, nil
}

// sliceMemory leaves the host a tenth of its memory, at least 512 MiB but
// never more than half, rounded to whole MiB so the kernel stores it verbatim.
func sliceMemory(total int64) int64 {
	reserve := min(max(total/10, 512<<20), total/2)
	return (total - reserve) >> 20 << 20
}

// verify checks that the kernel really holds the limits we asked for. runsc
// skips every limit when the leaf already exists, so a zero exit status from
// `runsc run` does not prove the sandbox is bounded.
func (c *cgroupSlice) verify(id string, want limits, swap bool) error {
	checks := [][2]string{
		{"memory.max", strconv.FormatInt(want.memoryBytes, 10)},
		{"cpu.max", want.cpuMax()},
		{"pids.max", strconv.FormatInt(want.pids, 10)},
	}
	if swap {
		checks = append(checks, [2]string{"memory.swap.max", "0"})
	}
	for _, kv := range checks {
		got, err := readTrim(filepath.Join(c.leaf(id), kv[0]))
		if err != nil {
			return fmt.Errorf("read sandbox limit: %w", err)
		}
		if got != kv[1] {
			return fmt.Errorf("sandbox limit %s is %q, want %q", kv[0], got, kv[1])
		}
	}
	return nil
}

// limitCPU sets the CPU limit again. Newer versions of runsc raise it to four times
// as much while they save a frozen sandbox, and one that is killed or fails meanwhile
// can leave it like that. So this has to come before such a guest runs on.
func (c *cgroupSlice) limitCPU(id string, want limits) error {
	if err := writeExisting(filepath.Join(c.leaf(id), "cpu.max"), want.cpuMax()); err != nil {
		return fmt.Errorf("limit sandbox CPU: %w", err)
	}
	return nil
}

// kill SIGKILLs every process in the sandbox's cgroup. This works even when
// runsc is broken or has lost the container's state.
func (c *cgroupSlice) kill(id string) error {
	err := writeExisting(filepath.Join(c.leaf(id), "cgroup.kill"), "1")
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENODEV) {
		return nil // no cgroup, so nothing in it
	}
	return err
}

// remove deletes the sandbox's cgroup, killing whatever is still inside. The
// directory disappearing is the proof that no process of the sandbox is left.
func (c *cgroupSlice) remove(ctx context.Context, id string) error {
	for {
		err := unix.Rmdir(c.leaf(id))
		if err == nil || errors.Is(err, unix.ENOENT) {
			return nil
		}
		if !errors.Is(err, unix.EBUSY) && !errors.Is(err, unix.ENOTEMPTY) {
			return fmt.Errorf("remove sandbox cgroup: %w", err)
		}
		if kerr := c.kill(id); kerr != nil {
			return fmt.Errorf("kill sandbox cgroup: %w", kerr)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("sandbox cgroup %s still has processes: %w", c.leaf(id), ctx.Err())
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func missingControllers(have string) []string {
	set := map[string]bool{}
	for _, f := range strings.Fields(have) {
		set[f] = true
	}
	var missing []string
	for _, w := range requiredControllers {
		if !set[w] {
			missing = append(missing, w)
		}
	}
	return missing
}

// enableControllers makes the required controllers available to dir's children.
func enableControllers(dir string) error {
	f := filepath.Join(dir, "cgroup.subtree_control")
	have, err := readTrim(f)
	if err != nil {
		return err
	}
	for _, name := range missingControllers(have) {
		if err := writeExisting(f, "+"+name); err != nil {
			return fmt.Errorf("enable cgroup controller %s: %w", name, err)
		}
	}
	return nil
}

func setIfDifferent(path, want string) error {
	if got, err := readTrim(path); err != nil {
		return err
	} else if got == want {
		return nil
	}
	return writeExisting(path, want)
}

// writeExisting never creates the file: a missing control file means the
// limit does not exist, and that must surface as an error.
func writeExisting(path, value string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(value)
	return errors.Join(werr, f.Close())
}

func readTrim(path string) (string, error) {
	b, err := os.ReadFile(path)
	return strings.TrimSpace(string(b)), err
}

func readInt(path string) (int64, error) {
	s, err := readTrim(path)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parse %s: %w", path, err)
	}
	return n, nil
}
