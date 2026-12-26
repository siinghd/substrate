//go:build linux

package gvisor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/substrate-sh/substrate/internal/vmm"
)

// counting starts a process that only exists in memory: it counts in a variable,
// holds a deleted file open and reports on a tmpfs.
const counting = `echo secret > /tmp/gone; exec 3</tmp/gone; rm /tmp/gone
setsid sh -c 'i=0; while :; do i=$((i+1)); echo "$$ $i" > /dev/shm/n.new; mv /dev/shm/n.new /dev/shm/n
  [ -e /tmp/show ] && [ ! -e /dev/shm/shown ] && cat <&3 > /dev/shm/shown; sleep 0.05; done' >/dev/null 2>&1 </dev/null &
sleep 0.5; cat /dev/shm/n`

func counter(t *testing.T, out string) (pid, n int) {
	t.Helper()
	f := strings.Fields(out)
	if len(f) != 2 {
		t.Fatalf("the counting process does not report: %q", out)
	}
	pid, _ = strconv.Atoi(f[0])
	n, _ = strconv.Atoi(f[1])
	return pid, n
}

func livePause(t *testing.T, m vmm.Machine, dir string) string {
	t.Helper()
	start := time.Now()
	image, err := m.Pause(context.Background(), dir)
	if err != nil {
		t.Fatalf("Pause: %v", err)
	}
	t.Logf("paused in %v, image %d MiB", time.Since(start).Round(time.Millisecond), (&pauseImage{dir: image}).size()>>20)
	return image
}

func liveRestore(t *testing.T, d *Driver, spec vmm.Spec, image string) *machine {
	t.Helper()
	start := time.Now()
	m, err := d.Restore(context.Background(), spec, image, "")
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	t.Logf("restored in %v", time.Since(start).Round(time.Millisecond))
	return m.(*machine)
}

func TestLiveGvisorPauseKeepsProcessesAndMemory(t *testing.T) {
	requireGvisor(t)
	d, ctx := gvDriver(t), context.Background()
	spec := liveSpec("sb_gvpause000001", testRootfs(t))
	dir := filepath.Join(t.TempDir(), "pause")
	m := liveCreate(t, d, spec)
	sh := guestShell(t, ctx, m)
	pid, n := counter(t, sh(counting))
	sh("dd if=/dev/urandom of=/dev/shm/blob bs=1M count=40 2>/dev/null; echo on-disk > /root/file")
	sum := sh("md5sum /dev/shm/blob")

	for round := range 2 {
		image := livePause(t, m, dir)
		if _, err := d.state(ctx, m.cid); err == nil {
			t.Error("the paused sandbox still has a container")
		}
		if _, err := os.Stat(d.cg.leaf(spec.ID)); err == nil {
			t.Error("the paused sandbox still occupies memory")
		}
		wantNoMounts(t, d)
		wantLoops(t, d, 0)

		m = liveRestore(t, d, spec, image)
		sh = guestShell(t, ctx, m)
		pid2, n2 := counter(t, sh("cat /dev/shm/n"))
		if pid2 != pid || n2 < n {
			t.Fatalf("round %d: process %d at %d became %d at %d", round, pid, n, pid2, n2)
		}
		if _, n3 := counter(t, sh("sleep 0.5; cat /dev/shm/n")); n3 <= n2 {
			t.Error("the process does not run on")
		}
		if got := sh("md5sum /dev/shm/blob"); got != sum {
			t.Errorf("memory changed: %q, was %q", got, sum)
		}
		if got := sh("cat /root/file"); got != "on-disk" {
			t.Errorf("file = %q", got)
		}
		if err := d.cg.verify(spec.ID, limitsFor(spec.Template), true); err != nil {
			t.Errorf("limits after a restore: %v", err)
		}
		if age := time.Now().Unix() - int64(atoi(t, sh("date +%s"))); age < -2 || age > 2 {
			t.Errorf("the guest's clock is %ds off", age)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("a used image is still there: %v", left)
		}
	}
	if got := sh("touch /tmp/show; sleep 0.5; cat /dev/shm/shown"); got != "secret" {
		t.Errorf("deleted file that was open across pauses = %q", got)
	}
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// What noded does between the two halves in real life: it exits, is upgraded and
// starts again.
func TestLiveGvisorPauseSurvivesAnUpgrade(t *testing.T) {
	requireGvisor(t)
	d, ctx := gvDriver(t), context.Background()
	spec := liveSpec("sb_gvpause000002", testRootfs(t))
	m := liveCreate(t, d, spec)
	pid, _ := counter(t, guestShell(t, ctx, m)(counting))
	image := livePause(t, m, filepath.Join(t.TempDir(), "pause"))

	shim, err := os.ReadFile(d.cfg.ShimBin)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Remove(d.cfg.ShimBin), os.WriteFile(d.cfg.ShimBin, append(shim, 0), 0o755)); err != nil {
		t.Fatal(err)
	}
	next := NewDriver(d.cfg)
	if _, err := next.Recover(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := next.Sweep(ctx, map[string]bool{spec.ID: true}); err != nil {
		t.Fatal(err)
	}
	r := liveRestore(t, next, spec, image)
	defer r.Kill()
	if got, _ := counter(t, guestShell(t, ctx, r)("cat /dev/shm/n")); got != pid {
		t.Errorf("process %d became %d", pid, got)
	}
}

func TestLiveGvisorFailedPauseLeavesTheSandboxUsable(t *testing.T) {
	requireGvisor(t)
	d, ctx := gvDriver(t), context.Background()
	m := liveCreate(t, d, liveSpec("sb_gvpause000003", testRootfs(t)))
	sh := guestShell(t, ctx, m)
	pid, n := counter(t, sh(counting))
	sh("dd if=/dev/urandom of=/dev/shm/blob bs=1M count=20 2>/dev/null")

	small := t.TempDir()
	if err := unix.Mount("small", small, "tmpfs", 0, "size=4m"); err != nil {
		t.Fatal(err)
	}
	defer unix.Unmount(small, unix.MNT_DETACH)
	real := d.disks.freeBytes
	if _, err := m.Pause(ctx, filepath.Join(small, "pause")); !errors.Is(err, vmm.ErrNoCapacity) {
		t.Errorf("a pause that cannot fit was tried: %v", err)
	}
	d.disks.freeBytes = func(string) (int64, error) { return 1 << 40, nil } // it fills up halfway
	if _, err := m.Pause(ctx, filepath.Join(small, "pause")); err == nil {
		t.Fatal("paused into a full volume")
	}
	d.disks.freeBytes = real

	// The agent reconnects by itself, but it only notices that its connection is dead
	// when it next reports its metrics, which is every 15s.
	if !vmm.WaitFor(25*time.Second, 50*time.Millisecond, func() bool {
		h, err := m.Exec(ctx, vmm.ExecSpec{Argv: []string{"/bin/true"}})
		if err != nil {
			return false
		}
		ei, err := h.Wait(ctx)
		return err == nil && ei.Code == 0
	}) {
		t.Fatal("the sandbox cannot be used after a failed pause")
	}
	if pid2, n2 := counter(t, sh("cat /dev/shm/n")); pid2 != pid || n2 <= n {
		t.Errorf("process %d at %d became %d at %d", pid, n, pid2, n2)
	}
	livePause(t, m, filepath.Join(t.TempDir(), "pause"))
}

func TestLiveGvisorDamagedImageBootsFromTheDisk(t *testing.T) {
	requireGvisor(t)
	d, ctx := gvDriver(t), context.Background()
	spec := liveSpec("sb_gvpause000004", testRootfs(t))
	m := liveCreate(t, d, spec)
	guestShell(t, ctx, m)("echo kept > /root/file")
	image := livePause(t, m, filepath.Join(t.TempDir(), "pause"))
	if err := os.Truncate(filepath.Join(image, "checkpoint.img"), 1000); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Restore(ctx, spec, image, ""); !errors.Is(err, vmm.ErrImageLost) {
		t.Fatalf("err = %v, want ErrImageLost", err)
	}
	wantNoMounts(t, d)
	if got := guestShell(t, ctx, liveCreate(t, d, spec))("cat /root/file"); got != "kept" {
		t.Errorf("file = %q", got)
	}
}

// Shutdown kills without waiting for whoever holds the sandbox's lock.
func TestLiveGvisorKillDuringPause(t *testing.T) {
	requireGvisor(t)
	d, ctx := gvDriver(t), context.Background()
	rootfs := testRootfs(t)
	for i, delay := range []time.Duration{0, 30 * time.Millisecond, 100 * time.Millisecond, 200 * time.Millisecond} {
		spec := liveSpec("sb_gvpausekill0"+strconv.Itoa(i), rootfs)
		m := liveCreate(t, d, spec)
		guestShell(t, ctx, m)("echo kept > /root/file; dd if=/dev/urandom of=/dev/shm/blob bs=1M count=50 2>/dev/null")
		dir := filepath.Join(t.TempDir(), "pause")
		type result struct {
			image string
			err   error
		}
		paused := make(chan result, 1)
		go func() { image, err := m.Pause(ctx, dir); paused <- result{image, err} }()
		time.Sleep(delay)
		if err := m.Kill(); err != nil {
			t.Fatalf("Kill: %v", err)
		}
		r := <-paused
		waitDone(t, m)
		t.Logf("killed after %v: pause returned %v", delay, r.err)
		var next vmm.Machine
		var err error
		if r.err == nil {
			next = liveRestore(t, d, spec, r.image)
		} else if next, err = d.Create(ctx, spec); err != nil {
			t.Fatal(err)
		}
		if got := guestShell(t, ctx, next)("cat /root/file"); got != "kept" {
			t.Errorf("file = %q", got)
		}
		if err := next.Kill(); err != nil {
			t.Fatal(err)
		}
	}
}
