//go:build linux

package gvisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/substrate-sh/substrate/internal/vmm"
)

// Live checks of the persistent disks. Everything is below the test's own
// directory, and removeAllOf fails a test that leaves a mount or loop device.

// mountsBelow lists mount points of this process below dir.
func mountsBelow(t *testing.T, dir string) (found []string) {
	t.Helper()
	b, err := os.ReadFile("/proc/self/mountinfo")
	must(t, err)
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) > 4 && strings.HasPrefix(f[4], dir+"/") {
			found = append([]string{f[4]}, found...) // the innermost first
		}
	}
	return found
}

// loopsBelow lists loop devices whose file is below dir.
func loopsBelow(t *testing.T, dir string) (found []string) {
	t.Helper()
	files, err := filepath.Glob("/sys/block/loop*/loop/backing_file")
	must(t, err)
	for _, f := range files {
		// A device may go away between the two calls.
		if b, err := os.ReadFile(f); err == nil && strings.Contains(string(b), dir+"/") {
			found = append(found, f+" -> "+strings.TrimSpace(string(b)))
		}
	}
	return found
}

// wantLoops waits for the number of attached images: the kernel detaches them
// shortly after their last user is gone.
func wantLoops(t *testing.T, d *Driver, n int) {
	t.Helper()
	var got []string
	if !vmm.WaitFor(20*time.Second, 50*time.Millisecond, func() bool {
		got = loopsBelow(t, d.cfg.DiskDir)
		return len(got) == n
	}) {
		t.Errorf("%d loop devices attached, want %d: %v", len(got), n, got)
	}
}

func wantNoMounts(t *testing.T, d *Driver) {
	t.Helper()
	if m := mountsBelow(t, d.cfg.DiskDir); len(m) != 0 {
		t.Errorf("mounted on the host: %v", m)
	}
}

func guestDiskMiB(t *testing.T, sh func(string) string, path string) int {
	t.Helper()
	f := strings.Fields(sh("df -Pm " + path + " | tail -1"))
	if len(f) < 2 {
		t.Fatalf("cannot read df: %q", f)
	}
	n, err := strconv.Atoi(f[1])
	must(t, err)
	return n
}

func allocatedBytes(t *testing.T, path string) int64 {
	t.Helper()
	var st unix.Stat_t
	must(t, unix.Stat(path, &st))
	return st.Blocks * 512
}

func waitDone(t *testing.T, m vmm.Machine) {
	t.Helper()
	select {
	case <-m.Done():
	case <-time.After(30 * time.Second):
		t.Fatal("Done never fired")
	}
}

// Files, their modes, deletions and renamed directories of the image survive a
// stop, a crash of the sandbox, and a noded that was killed.
func TestLiveGvisorFilesSurviveRestarts(t *testing.T) {
	requireGvisor(t)
	d := gvDriver(t)
	ctx := context.Background()
	const id = "sb_gvpersist0001"
	spec := liveSpec(id, testRootfs(t))
	m := liveCreate(t, d, spec)
	sh := guestShell(t, ctx, m)

	if got := sh("test -f /etc/issue && test -d /etc/apk && echo present"); got != "present" {
		t.Fatal("the image lacks the files this test deletes and renames")
	}
	sh("mkdir -p /srv/app && head -c 3000000 /dev/urandom > /srv/app/blob && ln -s blob /srv/app/link")
	sh("cp /bin/busybox /srv/app/suid && chmod 4755 /srv/app/suid")
	sh("ln /srv/app/blob /srv/app/hard; echo appended >> /etc/profile; chmod 700 /srv")
	sh("rm /etc/issue; mv /etc/apk /etc/apk-moved; echo in-tmp > /tmp/t; mkdir /opt/empty")
	const digest = `sha256sum /srv/app/blob /srv/app/link /srv/app/hard /srv/app/suid /etc/profile /tmp/t /etc/apk-moved/* 2>/dev/null | sha256sum
stat -c '%a %u %g %n' /srv /srv/app/suid /opt/empty /tmp
stat -c %h /srv/app/blob
ls -d /etc/issue /etc/apk 2>/dev/null
readlink /srv/app/link`
	before := sh(digest)
	if !strings.Contains(before, "4755 0 0 /srv/app/suid") || !strings.Contains(before, "700 0 0 /srv\n") {
		t.Fatalf("modes were not applied in the first place: %q", before)
	}
	if strings.Contains(before, "/etc/issue") || strings.Contains(before, "\n/etc/apk\n") {
		t.Fatalf("deletion or rename did not work: %q", before)
	}

	check := func(d *Driver, how string) {
		t.Helper()
		restarted, err := d.Create(ctx, spec)
		if err != nil {
			t.Fatalf("Create after %s: %v", how, err)
		}
		m = restarted.(*machine)
		sh = guestShell(t, ctx, m)
		if got := sh(digest); got != before {
			t.Errorf("after %s:\n got %s\nwant %s", how, got, before)
		}
	}

	must(t, m.Kill())
	wantNoMounts(t, d)
	wantLoops(t, d, 0)
	check(d, "a stop")

	if _, err := d.runsc(ctx, "kill", "-all", containerID(id), "KILL"); err != nil {
		t.Fatal(err)
	}
	waitDone(t, m)
	check(d, "a crash of the sandbox")

	// As noded starts after it was killed: same directories, none of the memory.
	keep := map[string]bool{id: true}
	next := NewDriver(d.cfg)
	if _, err := next.Recover(ctx, keep); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	must(t, next.Sweep(ctx, keep))
	if _, err := next.state(ctx, containerID(id)); err == nil {
		t.Error("the sandbox of the previous noded still runs, with nobody to bill it")
	}
	waitDone(t, m) // the old driver is still here and notices
	wantLoops(t, d, 0)
	check(next, "a crash of noded")
	must(t, m.Kill())

	// And only a destroy deletes it.
	must(t, next.Cleanup(ctx, id))
	if exists(next.disks.path(id)) {
		t.Error("the disk survived a destroy")
	}
	wantLoops(t, d, 0)
}

// The host crashes: the image is what the disk held at that moment, with a
// journal that was never closed.
func TestLiveGvisorFilesSurviveAHostCrash(t *testing.T) {
	requireGvisor(t)
	d := gvDriver(t)
	ctx := context.Background()
	const id = "sb_gvpowercut001"
	spec := liveSpec(id, testRootfs(t))
	m := liveCreate(t, d, spec)
	guestShell(t, ctx, m)("echo precious | dd of=/root/f conv=fsync 2>/dev/null")
	image := d.disks.path(id, imageFile)
	if out, err := exec.Command("sync", "-f", image).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	cut := image + ".cut"
	if out, err := exec.Command("cp", "--sparse=always", image, cut).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	must(t, m.Kill())
	wantLoops(t, d, 0)
	must(t, os.Rename(cut, image))

	m = liveCreate(t, d, spec)
	if got := guestShell(t, ctx, m)("cat /root/f"); got != "precious" {
		t.Errorf("after a power cut: %q", got)
	}
}

// A sandbox that used up its disk, in bytes or in files, must be able to start
// again and clean up. It never takes more of the host than its cap.
func TestLiveGvisorFullDiskCanBeCleanedUp(t *testing.T) {
	requireGvisor(t)
	for name, fill := range map[string]string{
		"bytes": "mkdir /many; dd if=/dev/zero of=/many/fill bs=1M count=200 2>&1 | tail -1; dd if=/dev/zero of=/many/rest bs=1k 2>/dev/null",
		"files": "mkdir /many; i=0; while : > /many/$i; do i=$((i+1)); done 2>/dev/null",
	} {
		t.Run(name, func(t *testing.T) {
			// Made with the subtest's t: the driver only accepts images below it.
			rootfs := testRootfs(t)
			d := gvDriver(t)
			d.cfg.OverlaySizeMiB = 64
			ctx := context.Background()
			const id = "sb_gvfull0000001"
			spec := liveSpec(id, rootfs)
			m := liveCreate(t, d, spec)
			guestShell(t, ctx, m)(fill)
			sh := guestShell(t, ctx, m)
			if got := sh("{ mkdir /more && dd if=/dev/zero of=/more/x bs=64k count=1 && echo ROOM; } 2>/dev/null"); got != "" {
				t.Fatalf("the disk is not full, so this proves nothing: %q", got)
			}
			for range 3 {
				must(t, m.Kill())
				m = liveCreate(t, d, spec)
			}
			if got := allocatedBytes(t, d.disks.path(id, imageFile)); got > 65<<20 {
				t.Errorf("a 64 MiB disk takes %d bytes of the host", got)
			}
			sh = guestShell(t, ctx, m)
			if got := sh("rm -rf /many /more; sync; dd if=/dev/zero of=/ok bs=1M count=20 2>/dev/null && wc -c < /ok"); got != strconv.Itoa(20<<20) {
				t.Errorf("cannot use the disk again: %q", got)
			}
		})
	}
}

// Deleting files gives the space back to the node.
func TestLiveGvisorDeletedFilesFreeTheHost(t *testing.T) {
	requireGvisor(t)
	d := gvDriver(t)
	const id = "sb_gvdiscard0001"
	m := liveCreate(t, d, liveSpec(id, testRootfs(t)))
	sh := guestShell(t, context.Background(), m)
	image := d.disks.path(id, imageFile)
	const big = 100 << 20
	empty := allocatedBytes(t, image)
	sh("dd if=/dev/urandom of=/big bs=1M count=100 conv=fsync 2>/dev/null")
	if got := allocatedBytes(t, image) - empty; got < big/2 {
		t.Fatalf("writing 100 MiB grew the image by only %d bytes", got)
	}
	sh("rm /big") // freed with the next commit of the journal
	if !vmm.WaitFor(30*time.Second, 200*time.Millisecond, func() bool { return allocatedBytes(t, image)-empty < big/2 }) {
		t.Errorf("the image still takes %d bytes", allocatedBytes(t, image))
	}
}

// Two sandboxes of one image, then a new version of the image.
func TestLiveGvisorTemplateStaysIsolatedAndPinned(t *testing.T) {
	requireGvisor(t)
	d := gvDriver(t)
	ctx := context.Background()
	rootfs := testRootfs(t)
	write(t, filepath.Join(rootfs, "version"), "one\n")
	a, b := liveSpec("sb_gvpin0000000a", rootfs), liveSpec("sb_gvpin0000000b", rootfs)
	ma, mb := liveCreate(t, d, a), liveCreate(t, d, b)
	key, err := d.disks.template(a.ID)
	must(t, err)
	tree := filepath.Join(d.cfg.TemplateDir, key)
	before := treeFingerprint(t, tree)

	guestShell(t, ctx, ma)("echo from-a > /version; rm -rf /etc/apk; echo a > /only-a; mkdir -p /etc/new; chmod 700 /root")
	if got := guestShell(t, ctx, mb)("cat /version; ls -d /etc/apk /only-a /etc/new 2>/dev/null"); got != "one\n/etc/apk" {
		t.Errorf("b sees changes of a: %q", got)
	}
	must(t, ma.Kill())
	must(t, mb.Kill())

	write(t, filepath.Join(rootfs, "version"), "two\n")
	later := time.Now().Add(time.Hour)
	must(t, os.Chtimes(rootfs, later, later))
	ma, mb = liveCreate(t, d, a), liveCreate(t, d, b)
	mc := liveCreate(t, d, liveSpec("sb_gvpin0000000c", rootfs))
	for _, tc := range []struct {
		name, want string
		m          *machine
	}{{"a", "from-a", ma}, {"b", "one", mb}, {"c", "two", mc}} {
		if got := guestShell(t, ctx, tc.m)("cat /version"); got != tc.want {
			t.Errorf("sandbox %s has version %q, want %q", tc.name, got, tc.want)
		}
	}
	if after := treeFingerprint(t, tree); after != before {
		t.Errorf("the shared template changed:\n before=%s\n after =%s", before, after)
	}
}

// While a sandbox runs only it sees its disk, and the image is locked. When it is
// gone so is everything, even if noded could do nothing about it.
func TestLiveGvisorDiskIsHeldByTheSandboxAlone(t *testing.T) {
	requireGvisor(t)
	d := gvDriver(t)
	d.disks.lockWait = 200 * time.Millisecond
	ctx := context.Background()
	const id = "sb_gvholds000001"
	m := liveCreate(t, d, liveSpec(id, testRootfs(t)))
	wantNoMounts(t, d)
	wantLoops(t, d, 1)
	for _, loop := range loopsBelow(t, d.cfg.DiskDir) {
		dio := filepath.Join(filepath.Dir(strings.Fields(loop)[0]), "dio")
		if got := strings.TrimSpace(read(t, dio)); got != "1" {
			t.Errorf("%s = %q: the cache of the image counts against the sandbox's memory", dio, got)
		}
		strict := filepath.Join(filepath.Dir(filepath.Dir(dio)), "bdi", "strict_limit")
		if exists(strict) && strings.TrimSpace(read(t, strict)) != "1" {
			t.Errorf("%s is off: writing fast can get the sandbox killed", strict)
		}
	}
	if f, err := d.disks.lock(id); err == nil {
		f.Close()
		t.Error("the image of a running sandbox could be mounted again, which would destroy it")
	}
	if err := d.disks.remove(id); err == nil {
		t.Fatal("deleted the disk of a running sandbox")
	}
	if got := guestShell(t, ctx, m)("echo x > /f && cat /f"); got != "x" {
		t.Fatalf("the sandbox lost its disk: %q", got)
	}
	// The processes die, and no unmount of ours is needed.
	must(t, d.cg.kill(id))
	wantLoops(t, d, 0)
	waitDone(t, m)
	d.disks.lockWait = 10 * time.Second
	must(t, d.Cleanup(ctx, id))
}

// The mounts themselves, without a sandbox.
func TestLiveGvisorDiskMounts(t *testing.T) {
	requireGvisor(t)
	d := gvDriver(t)
	d.disks.lockWait = 200 * time.Millisecond
	ctx := context.Background()
	const id = "sb_gvmounts00001"
	lower := filepath.Join(d.cfg.TemplateDir, strings.Repeat("ab", templateKeyBytes))
	must(t, os.MkdirAll(filepath.Join(lower, "dir"), 0o755))
	write(t, filepath.Join(lower, "dir", "f"), "lower")

	root, err := d.disks.attach(ctx, id, lower)
	must(t, err)
	for _, dir := range []string{root, d.disks.path(id, fsDir)} {
		var st unix.Statfs_t
		must(t, unix.Statfs(dir, &st))
		if st.Flags&unix.ST_NOSUID == 0 || st.Flags&unix.ST_NODEV == 0 {
			t.Errorf("%s: setuid programs or device nodes of a guest work on the host", dir)
		}
	}
	// Without redirect_dir this fails with EXDEV.
	if err := os.Rename(filepath.Join(root, "dir"), filepath.Join(root, "moved")); err != nil {
		t.Errorf("rename a directory of the image: %v", err)
	}
	if f, err := d.disks.lock(id); err == nil {
		f.Close()
		t.Error("the loop device does not hold the lock")
	}
	// A process still in the filesystem, as when a kill has failed.
	held, err := os.Open(root)
	must(t, err)
	must(t, d.disks.release(id))
	wantNoMounts(t, d)
	if _, err := d.disks.attach(ctx, id, lower); !errors.Is(err, unix.EWOULDBLOCK) {
		t.Errorf("attached a disk that is in use: %v", err)
	}
	held.Close()
	wantLoops(t, d, 0)

	root, err = d.disks.attach(ctx, id, lower)
	must(t, err)
	if got := read(t, filepath.Join(root, "moved", "f")); got != "lower" || exists(filepath.Join(root, "dir")) {
		t.Errorf("the rename did not survive: %q", got)
	}
	must(t, d.disks.release(id))
	wantLoops(t, d, 0)

	// An overlay that cannot be mounted leaves nothing behind.
	if _, err := d.disks.attach(ctx, id, lower+"-missing"); err == nil {
		t.Error("mounted over a missing template")
	}
	wantNoMounts(t, d)
	wantLoops(t, d, 0)
	must(t, d.disks.remove(id))
}

// Many at once, for races over loop devices.
func TestLiveGvisorConcurrentDisks(t *testing.T) {
	requireGvisor(t)
	d := gvDriver(t)
	d.cfg.OverlaySizeMiB = 64
	lower := filepath.Join(d.cfg.TemplateDir, strings.Repeat("ab", templateKeyBytes))
	must(t, os.MkdirAll(lower, 0o755))
	const n = 12
	errs := make(chan error, n)
	for i := range n {
		go func() {
			id := fmt.Sprintf("sb_gvmany0000%03d", i)
			_, err := d.disks.attach(context.Background(), id, lower)
			errs <- errors.Join(err, d.disks.remove(id))
		}()
	}
	for range n {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	wantNoMounts(t, d)
	wantLoops(t, d, 0)
}
