//go:build linux

package gvisor

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/vmm"
)

// Live checks of the host-side guarantees. The unit tests cover the logic with
// a stub runsc; only these show that real runsc and the kernel honour it.

func liveSpec(id, rootfs string) vmm.Spec {
	return vmm.Spec{ID: id, Template: vmm.TemplateSpec{Name: "gv", RootfsPath: rootfs, MemMiB: 256, VCPUs: 1}}
}

func liveCreate(t *testing.T, d *Driver, spec vmm.Spec) *machine {
	t.Helper()
	m, err := d.Create(context.Background(), spec)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	return m.(*machine) // gvDriver's cleanup removes it
}

func cpuUsageUS(t *testing.T, cgroup string) int64 {
	t.Helper()
	for line := range strings.Lines(read(t, filepath.Join(cgroup, "cpu.stat"))) {
		if v, ok := strings.CutPrefix(line, "usage_usec "); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			must(t, err)
			return n
		}
	}
	t.Fatal("no usage_usec in cpu.stat")
	return 0
}

func TestLiveGvisorReady(t *testing.T) {
	requireGvisor(t)
	d := gvDriver(t)
	if err := d.Ready(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// F64: the kernel holds the limits, they bite, and the cgroup counts guest
// compute -- which the sentry process alone does not.
func TestLiveGvisorLimitsAreEnforced(t *testing.T) {
	requireGvisor(t)
	d := gvDriver(t)
	m := liveCreate(t, d, liveSpec("sb_gvlimits00001", testRootfs(t)))
	cg, ok := m.CgroupPath()
	if !ok || filepath.Dir(cg) != d.cg.path() {
		t.Fatalf("CgroupPath = %q, %v; want a child of %s", cg, ok, d.cg.path())
	}
	for file, want := range map[string]string{
		"memory.max": "268435456", "cpu.max": "100000 100000", "pids.max": strconv.Itoa(maxProcs),
	} {
		if got := read(t, filepath.Join(cg, file)); got != want {
			t.Errorf("%s = %q, want %q", file, got, want)
		}
	}
	if f := filepath.Join(cg, "memory.swap.max"); exists(f) && read(t, f) != "0" {
		t.Errorf("sandbox can push the host into swap: memory.swap.max = %q", read(t, f))
	}
	if got := read(t, filepath.Join(d.cg.path(), "memory.max")); got == "max" {
		t.Error("the slice has no aggregate memory cap")
	}
	if procs := strings.Fields(read(t, filepath.Join(cg, "cgroup.procs"))); len(procs) < 2 {
		t.Errorf("cgroup holds %v; expected the sentry and its helpers", procs)
	}

	guestShell(t, context.Background(), m)(
		"for i in 1 2 3 4; do setsid timeout 6 sh -c 'while :; do :; done' >/dev/null 2>&1 & done; sleep 1")
	before, start := cpuUsageUS(t, cg), time.Now()
	time.Sleep(3 * time.Second)
	cores := float64(cpuUsageUS(t, cg)-before) / float64(time.Since(start).Microseconds())
	t.Logf("four busy loops in a 1-vCPU sandbox used %.2f cores", cores)
	if cores > 1.2 {
		t.Errorf("a 1-vCPU sandbox used %.2f cores: the quota is not enforced", cores)
	}
	if cores < 0.5 {
		t.Errorf("the cgroup reports only %.2f cores: guest compute is not counted", cores)
	}
}

// F59: /sock is writable by the guest and must not be a way to fill /run.
func TestLiveGvisorSocketDirIsCapped(t *testing.T) {
	requireGvisor(t)
	d := gvDriver(t)
	const id = "sb_gvsockcap0001"
	m := liveCreate(t, d, liveSpec(id, testRootfs(t)))
	sh := guestShell(t, context.Background(), m)

	sh("dd if=/dev/zero of=/sock/fill bs=4k count=2560 2>&1 | tail -1")
	if fi, err := os.Stat(filepath.Join(d.sockPath(id), "fill")); err == nil && fi.Size() > 64<<10 {
		t.Errorf("guest wrote %d bytes to the host through /sock", fi.Size())
	}
	sh("rm -f /sock/fill; for i in $(seq 100); do : > /sock/f$i; done 2>/dev/null; true")
	entries, err := os.ReadDir(d.sockPath(id))
	must(t, err)
	if len(entries) > 16 {
		t.Errorf("guest created %d files on the host through /sock", len(entries))
	}
	// A full directory must not cost the sandbox its reconnect.
	before := m.session()
	before.Close()
	if !vmm.WaitFor(20*time.Second, 50*time.Millisecond, func() bool { return m.session() != before }) {
		t.Error("agent could not reconnect with /sock full")
	}

	must(t, m.Kill())
	if exists(d.sockPath(id)) || strings.Contains(read(t, "/proc/self/mountinfo"), d.sockPath(id)) {
		t.Error("socket mount leaked after Kill")
	}
}

// F56: the whole attack. The guest plants a link where the next token goes,
// dies, and waits for the reconciler to restart it.
func TestLiveGvisorPlantedTokenSymlinkIsHarmless(t *testing.T) {
	requireGvisor(t)
	d := gvDriver(t)
	victim := filepath.Join(t.TempDir(), "victim")
	write(t, victim, "root:x:0:0")
	spec := liveSpec("sb_gvtoklink0001", testRootfs(t))
	m := liveCreate(t, d, spec)
	if got := guestShell(t, context.Background(), m)("ln -s " + victim + " /sock/agent.token && echo PLANTED"); !strings.Contains(got, "PLANTED") {
		t.Fatalf("could not plant the link, so this proves nothing: %q", got)
	}
	if _, err := d.runsc(context.Background(), "kill", "-all", containerID(spec.ID), "KILL"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-m.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("Done never fired")
	}
	liveCreate(t, d, spec)
	if got := read(t, victim); got != "root:x:0:0" {
		t.Fatalf("host file overwritten: %q", got)
	}
}

// F75: /tmp is part of the capped disk, not host memory.
func TestLiveGvisorTmpIsOnTheDisk(t *testing.T) {
	requireGvisor(t)
	d := gvDriver(t)
	d.cfg.OverlaySizeMiB = 512
	m := liveCreate(t, d, liveSpec("sb_gvtmp00000001", testRootfs(t)))
	sh := guestShell(t, context.Background(), m)
	if got := guestDiskMiB(t, sh, "/tmp"); got < 440 || got > 512 {
		t.Errorf("/tmp has %d MiB, not the size of the 512 MiB disk", got)
	}
	if got := sh("stat -c %a /tmp"); got != "1777" {
		t.Errorf("/tmp mode = %q", got)
	}
	// More than the sandbox's 256 MiB of memory, and faster than most disks: what waits
	// to be written must not get the sandbox killed.
	if got := sh("dd if=/dev/zero of=/tmp/big bs=1M count=400 2>/dev/null; wc -c < /tmp/big"); got != strconv.Itoa(400<<20) {
		events, _ := readTrim(filepath.Join(d.cg.leaf("sb_gvtmp00000001"), "memory.events"))
		t.Errorf("could not write 400 MiB to /tmp: %q\nmemory.events:\n%s", got, events)
	}
	select {
	case <-m.Done():
		t.Error("temp files killed the sandbox")
	default:
	}
}

// Making writers wait for the disk must not keep a sandbox that really runs out of
// memory alive and crawling, as a memory.high below memory.max does for a minute.
func TestLiveGvisorOutOfMemoryEndsTheSandbox(t *testing.T) {
	requireGvisor(t)
	d := gvDriver(t)
	m := liveCreate(t, d, liveSpec("sb_gvoom00000001", testRootfs(t)))
	start := time.Now()
	guestShell(t, context.Background(), m)("dd if=/dev/zero of=/dev/null bs=400M count=1 2>/dev/null")
	select {
	case <-m.Done():
		t.Logf("ended after %v", time.Since(start).Round(time.Millisecond))
	case <-time.After(time.Until(start.Add(15 * time.Second))):
		t.Error("400 MiB in a sandbox with 256 MiB, and it still runs")
	}
}

// F73: a sandbox runsc cannot delete still dies, through its cgroup.
func TestLiveGvisorCgroupKillFallback(t *testing.T) {
	requireGvisor(t)
	d := gvDriver(t)
	const id = "sb_gvcgkill00001"
	m := liveCreate(t, d, liveSpec(id, testRootfs(t)))
	// The sandbox runs on a copy of runsc, so that is the one to break.
	bin := d.runscPath(m.versions.Runsc)
	must(t, os.Rename(bin, bin+".real"))
	must(t, os.WriteFile(bin, []byte("#!/bin/sh\necho broken >&2; exit 1\n"), 0o755))

	err := d.Cleanup(context.Background(), id)
	must(t, os.Rename(bin+".real", bin))
	if err == nil {
		t.Error("Cleanup reported success although runsc never removed the container")
	}
	if !vmm.WaitFor(10*time.Second, 50*time.Millisecond, func() bool { return m.sentry.liveness() == gone }) {
		t.Error("the sandbox survived")
	}
	if err := d.Cleanup(context.Background(), id); err != nil {
		t.Errorf("retry failed: %v", err)
	}
}

// G20: a noded that crashed leaves containers, mounts, bundles and cgroups. The
// next one removes them, except what it is told to keep.
func TestLiveGvisorSweepAfterCrash(t *testing.T) {
	requireGvisor(t)
	rootfs := testRootfs(t)
	old := gvDriver(t)
	ctx := context.Background()
	const kept = "sb_gvsweepkeep01"
	orphans := []string{"sb_gvsweep000001", "sb_gvsweep000002"}
	keptMachine := liveCreate(t, old, liveSpec(kept, rootfs))
	var abandoned []*machine
	for _, id := range orphans {
		abandoned = append(abandoned, liveCreate(t, old, liveSpec(id, rootfs)))
	}

	// A new process: same directories, none of the old one's memory.
	next := NewDriver(old.cfg)
	must(t, next.Sweep(ctx, map[string]bool{kept: true}))

	out, err := next.runsc(ctx, "list", "-quiet")
	must(t, err)
	mounts := read(t, "/proc/self/mountinfo")
	for _, id := range orphans {
		if strings.Contains(string(out), id) || exists(next.cg.leaf(id)) || exists(next.bundlePath(id)) ||
			exists(next.sockPath(id)) || strings.Contains(mounts, next.sockPath(id)) {
			t.Errorf("%s left something behind", id)
		}
	}
	if got := guestShell(t, ctx, keptMachine)("echo alive"); got != "alive" {
		t.Errorf("sweep damaged a kept sandbox: %q", got)
	}
	// Unlike a crashed noded, the old driver is still here and will tear its
	// machines down too. Let it finish before reusing an id.
	for _, m := range abandoned {
		select {
		case <-m.Done():
		case <-time.After(30 * time.Second):
			t.Fatal("old driver never noticed its sandbox was swept")
		}
	}
	m, err := next.Create(ctx, liveSpec(orphans[0], rootfs))
	if err != nil {
		t.Fatalf("Create after sweep: %v", err)
	}
	must(t, m.Kill())
}
