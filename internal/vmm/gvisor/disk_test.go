package gvisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/substrate-sh/substrate/internal/vmm"
)

// fakeDisks stands in for mkfs, loop devices and mounts. A mount is a symlink to
// a directory that lasts as long as the image. Like a loop device it keeps the
// open image, and with that the lock, until the last user is gone.
type fakeDisks struct {
	t       *testing.T
	store   string
	missing error // what check reports

	mkfsErr, fsckErr, mountErr, overlayErr, unmountErr error

	log    []string
	loops  map[string]int  // mount point of an attached image -> its descriptor
	busy   bool            // processes keep what is unmounted now
	pinned map[string]bool // unmounted, but still held by a process
	lowers []string
}

func newFakeDisks(t *testing.T) *fakeDisks {
	d := &fakeDisks{t: t, store: t.TempDir(), loops: map[string]int{}, pinned: map[string]bool{}}
	t.Cleanup(d.letGo)
	return d
}

// letGo ends whatever still uses an unmounted image.
func (d *fakeDisks) letGo() {
	d.busy = false
	for dir := range d.pinned {
		_ = unix.Close(d.loops[dir])
		delete(d.loops, dir)
		delete(d.pinned, dir)
	}
}

func (d *fakeDisks) check() error { return d.missing }

func (d *fakeDisks) mkfs(_ context.Context, image string, sizeMiB int) error {
	d.log = append(d.log, fmt.Sprintf("mkfs %d", sizeMiB))
	if d.mkfsErr != nil {
		return d.mkfsErr
	}
	return os.RemoveAll(d.content(image))
}

func (d *fakeDisks) fsck(context.Context, string) error {
	d.log = append(d.log, "fsck")
	return d.fsckErr
}

// content is the directory that plays the files of an image.
func (d *fakeDisks) content(image string) string {
	return filepath.Join(d.store, filepath.Base(filepath.Dir(image)))
}

func (d *fakeDisks) mountImage(image *os.File, dir string) error {
	if d.mountErr != nil {
		return d.mountErr
	}
	if _, twice := d.loops[dir]; twice {
		d.t.Error("one image was mounted twice")
	}
	fd, err := unix.FcntlInt(image.Fd(), unix.F_DUPFD_CLOEXEC, 0) // the same open file
	if err != nil {
		return err
	}
	d.loops[dir] = fd
	d.log = append(d.log, "mount")
	return d.link(d.content(image.Name()), dir)
}

func (d *fakeDisks) mountOverlay(lower, upper, _, dir string) error {
	if d.overlayErr != nil {
		return d.overlayErr
	}
	d.lowers = append(d.lowers, lower)
	merged := filepath.Join(filepath.Dir(upper), "merged")
	if !exists(merged) {
		if out, err := exec.Command("cp", "-a", lower, merged).CombinedOutput(); err != nil {
			return fmt.Errorf("%w: %s", err, out)
		}
	}
	return d.link(merged, dir)
}

func (d *fakeDisks) link(to, dir string) error {
	return errors.Join(os.MkdirAll(to, 0o700), os.Remove(dir), os.Symlink(to, dir))
}

func (d *fakeDisks) unmount(dir string) error {
	if d.unmountErr != nil {
		return d.unmountErr
	}
	if fi, err := os.Lstat(dir); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return nil
	}
	if fd, ok := d.loops[dir]; ok {
		if d.busy {
			d.pinned[dir] = true
		} else {
			_ = unix.Close(fd)
			delete(d.loops, dir)
		}
	}
	return errors.Join(os.Remove(dir), os.Mkdir(dir, 0o700))
}

func (d *fakeDisks) count(step string) (n int) {
	for _, s := range d.log {
		if strings.HasPrefix(s, step) {
			n++
		}
	}
	return n
}

// guestFile is a file of the test sandbox as its guest sees it.
func (f *fixture) guestFile(name string) string {
	return filepath.Join(f.disk.store, testID, "merged", name)
}

func (f *fixture) noMounts() {
	f.t.Helper()
	for _, dir := range []string{fsDir, mergedDir} {
		if fi, err := os.Lstat(f.disks.path(testID, dir)); err == nil && !fi.IsDir() {
			f.t.Errorf("%s is still mounted", dir)
		}
	}
}

// The point of the disk: files survive every way a sandbox can stop.
func TestFilesSurviveStops(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	m := f.create()
	f.noMounts() // the sandbox has its own by now
	write(t, f.guestFile("root/work"), "tenant data")

	restart := func(how string) {
		t.Helper()
		f.noMounts()
		m = f.create()
		if got := read(t, f.guestFile("root/work")); got != "tenant data" {
			t.Fatalf("after %s the file holds %q", how, got)
		}
	}
	must(t, m.Kill())
	restart("a stop")

	f.killSentry()
	m.session().Close()
	<-m.Done()
	restart("a crash of the sandbox")

	// noded was killed: a new one knows nothing of the old one's machines.
	next := NewDriver(f.cfg)
	next.cg, next.disks, next.unmountSock = f.cg, f.disks, f.unmountSock
	write(t, filepath.Join(f.dir, "list"), containerID(testID))
	machines, err := next.Recover(ctx, map[string]bool{testID: true})
	must(t, err)
	if len(machines) != 0 {
		t.Fatalf("adopted %d containers whose token nobody knows", len(machines))
	}
	if exists(f.cg.leaf(testID)) || exists(f.sockPath(testID)) {
		t.Error("the old sandbox still runs")
	}
	must(t, next.Sweep(ctx, map[string]bool{testID: true}))
	m.session().Close() // the test's agent does not die with its container
	<-m.Done()
	restart("a crash of noded")

	if n := f.disk.count("mkfs"); n != 1 {
		t.Errorf("the disk was formatted %d times", n)
	}
	if n := f.disk.count("fsck"); n != 3 {
		t.Errorf("the disk was checked %d times, want once for every restart", n)
	}
	must(t, m.Kill())
	must(t, f.Cleanup(ctx, testID))
	if exists(f.disks.path(testID)) {
		t.Error("a destroyed sandbox left its files")
	}
}

func TestRunscRunsOnTheDisk(t *testing.T) {
	f := newFixture(t)
	f.create()
	var c struct{ Root struct{ Path string } }
	f.decodeConfig(&c)
	if want := f.disks.path(testID, mergedDir); c.Root.Path != want {
		t.Errorf("root = %q, want %q", c.Root.Path, want)
	}
	if calls := read(t, filepath.Join(f.dir, "calls")); !strings.Contains(calls, "--overlay2 none ") {
		t.Error("runsc puts an overlay of its own on top, whose files end with the container")
	}
}

// Only destroyed sandboxes lose their files, whatever state the others are in.
func TestSweepKeepsTheDisksItIsToldTo(t *testing.T) {
	f := newFixture(t)
	const kept, gone = "sb_kept000000001", "sb_gone000000001"
	for _, id := range []string{kept, gone} {
		must(t, os.Mkdir(f.disks.path(id), 0o700))
		write(t, f.disks.path(id, imageFile), "x")
	}
	foreign := filepath.Join(f.cfg.DiskDir, "lost+found")
	must(t, os.Mkdir(foreign, 0o700))
	must(t, f.Sweep(context.Background(), map[string]bool{kept: true}))
	if !exists(f.disks.path(kept, imageFile)) || !exists(foreign) {
		t.Error("sweep deleted a disk it must keep")
	}
	if exists(f.disks.path(gone)) {
		t.Error("the disk of an unknown sandbox stayed")
	}
}

// A container that cannot be stopped must stop the boot, not run on unbilled
// because its sandbox is one to keep.
func TestSweepReportsWhatRecoverCouldNotStop(t *testing.T) {
	f := newFixture(t)
	ctx, keep := context.Background(), map[string]bool{testID: true}
	must(t, os.MkdirAll(f.disks.path(testID), 0o700))
	write(t, filepath.Join(f.dir, "list"), containerID(testID))
	f.flag("fail-delete")
	if _, err := f.Recover(ctx, keep); err == nil {
		t.Error("Recover hid the failure")
	}
	if err := f.Sweep(ctx, keep); err == nil {
		t.Error("Sweep left a running container unmentioned")
	}
	f.unflag("fail-delete")
	must(t, f.Sweep(ctx, keep))
	if !exists(f.disks.path(testID)) {
		t.Error("the disk is gone")
	}
}

// A new version of an image must not slide under the files of a sandbox that was
// made from the old one, and deleting the image must not stop it.
func TestSandboxKeepsItsTemplate(t *testing.T) {
	f := newFixture(t)
	write(t, filepath.Join(f.rootfs, "version"), "1")
	must(t, f.create().Kill())

	write(t, filepath.Join(f.rootfs, "version"), "2")
	later := time.Now().Add(time.Hour)
	must(t, os.Chtimes(f.rootfs, later, later))
	upgraded, err := f.prepareTemplate(f.rootfs)
	must(t, err)
	must(t, f.create().Kill())
	must(t, os.RemoveAll(f.rootfs))
	must(t, f.create().Kill())

	if l := f.disk.lowers; len(l) != 3 || l[0] != l[1] || l[1] != l[2] || l[0] == upgraded {
		t.Fatalf("templates used: %v; the new one is %s", l, upgraded)
	}
	must(t, os.RemoveAll(f.disk.lowers[0]))
	if _, err := f.Create(context.Background(), f.spec()); err == nil {
		t.Error("started without the template under the disk")
	}
	write(t, f.disks.path(testID, templateFile), "../../etc")
	if _, err := f.Create(context.Background(), f.spec()); err == nil || !strings.Contains(err.Error(), "invalid template") {
		t.Errorf("err = %v", err)
	}
}

// Losing files must be visible. An empty disk in their place would hide it.
func TestDamagedDiskIsNotReplaced(t *testing.T) {
	f := newFixture(t)
	must(t, f.create().Kill())
	f.disk.fsckErr = errors.New("unexpected inconsistency")
	if _, err := f.Create(context.Background(), f.spec()); !errors.Is(err, f.disk.fsckErr) {
		t.Errorf("err = %v", err)
	}
	f.disk.fsckErr = nil
	image := f.disks.path(testID, imageFile)
	must(t, os.Rename(image, image+".away"))
	if _, err := f.Create(context.Background(), f.spec()); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("err = %v", err)
	}
	must(t, os.Rename(image+".away", image))
	must(t, f.create().Kill())
	if n := f.disk.count("mkfs"); n != 1 {
		t.Errorf("formatted %d times", n)
	}
}

// What an interrupted create leaves is not a disk.
func TestHalfMadeDiskIsReplaced(t *testing.T) {
	f := newFixture(t)
	f.disk.mkfsErr = errors.New("no mkfs")
	if _, err := f.Create(context.Background(), f.spec()); !errors.Is(err, f.disk.mkfsErr) {
		t.Errorf("err = %v", err)
	}
	if exists(f.disks.path(testID)) || exists(f.sockPath(testID)) {
		t.Error("a failed create left files behind")
	}
	f.disk.mkfsErr = nil
	must(t, os.Mkdir(f.disks.path(testID), 0o700))
	write(t, f.disks.path(testID, imageFile), "half")
	f.create()
}

// Two mounts of one image destroy it, so an image that anything still uses must
// not be mounted, and not be reported as deleted either.
func TestImageInUseIsLeftAlone(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.disk.busy = true // a process that outlives its container
	m := f.create()
	must(t, m.Kill())
	mounts := f.disk.count("mount")
	if _, err := f.Create(ctx, f.spec()); err == nil || !strings.Contains(err.Error(), "still in use") {
		t.Errorf("Create: %v", err)
	}
	if f.disk.count("mount") != mounts || f.disk.count("fsck") != 0 {
		t.Error("touched an image that is in use")
	}
	if err := f.Cleanup(ctx, testID); err == nil {
		t.Error("Cleanup reported success although the space is not free")
	}
	if !exists(f.disks.path(testID, imageFile)) {
		t.Error("deleted an image in use")
	}
	f.disk.letGo()
	f.create()
	f.disk.letGo()
	must(t, f.Cleanup(ctx, testID))
}

// Every failure on the way to a running sandbox takes the mounts away again and
// keeps the files.
func TestFailedStartUnmounts(t *testing.T) {
	boom := errors.New("boom")
	for name, breakIt := range map[string]func(*fixture){
		"image":   func(f *fixture) { f.disk.mountErr = boom },
		"overlay": func(f *fixture) { f.disk.overlayErr = boom },
		"runsc": func(f *fixture) {
			write(f.t, filepath.Join(f.dir, "limits", "memory.max"), "max") // refused after it ran
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			must(t, f.create().Kill())
			write(t, f.guestFile("keep"), "x")
			breakIt(f)
			if _, err := f.Create(context.Background(), f.spec()); err == nil {
				t.Fatal("Create succeeded")
			}
			if name != "runsc" {
				if _, err := f.disks.attach(context.Background(), testID, f.disk.lowers[0]); err == nil {
					t.Fatal("attach succeeded")
				}
			}
			f.noMounts()
			if len(f.disk.loops) != 0 {
				t.Error("a loop device is still attached")
			}
			if !exists(f.guestFile("keep")) || !exists(f.disks.path(testID, templateFile)) {
				t.Error("a failed start cost the sandbox its files")
			}
		})
	}
}

// If the container cannot be killed the mounts go all the same, so that the
// kernel can clean up when it does die.
func TestFailedKillStillUnmounts(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	_, err := f.disks.attach(context.Background(), testID, f.disk.lowers[0]) // as if killed mid-create
	must(t, err)
	f.flag("fail-delete")
	must(t, os.Remove(filepath.Join(f.cg.leaf(testID), "cgroup.kill")))
	if err := m.Kill(); err == nil {
		t.Fatal("Kill reported success")
	}
	f.noMounts()
	if !exists(f.sockPath(testID)) {
		t.Error("removed what the next Recover finds the sandbox by")
	}
	f.unflag("fail-delete")
}

func TestUnmountFailureIsReported(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	f.disk.unmountErr = errors.New("cannot unmount")
	if err := m.Kill(); !errors.Is(err, f.disk.unmountErr) {
		t.Errorf("Kill: %v", err)
	}
	if err := f.Cleanup(context.Background(), testID); !errors.Is(err, f.disk.unmountErr) {
		t.Errorf("Cleanup: %v", err)
	}
	if !exists(f.disks.path(testID, imageFile)) {
		t.Error("deleted files below a mount")
	}
	f.disk.unmountErr = nil
	must(t, f.Cleanup(context.Background(), testID))
}

// Images are sparse. Without this check a node promises more than it has.
func TestDiskAdmission(t *testing.T) {
	const mib = 1 << 20
	for _, tc := range []struct {
		name       string
		free       int64
		overcommit float64
		fit        int
	}{
		{"room for two", 260 * mib, 1, 2},
		{"exactly two", 220 * mib, 1, 2},
		{"overcommitted", 260 * mib, 2, 4},
		{"nothing left", 119 * mib, 1, 0},
		{"only the reserve is left", 19 * mib, 100, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.cfg.DiskReserveMiB, f.cfg.DiskOvercommit = 20, tc.overcommit
			f.disks.freeBytes = func(string) (int64, error) { return tc.free, nil }
			made := 0
			for ; made < 10; made++ {
				image, err := f.disks.create(context.Background(), fmt.Sprintf("sb_admit0000000%d", made), "key")
				if errors.Is(err, vmm.ErrNoCapacity) {
					break
				}
				must(t, err)
				image.Close()
			}
			if made != tc.fit {
				t.Errorf("%d disks of 100 MiB, want %d", made, tc.fit)
			}
			if exists(f.disks.path(fmt.Sprintf("sb_admit0000000%d", made))) {
				t.Error("a refused disk left files")
			}
		})
	}

	// Space that disks already use counts as room for them, but overcommitting
	// must not let a new one start on a volume that is full.
	f := newFixture(t)
	f.cfg.DiskReserveMiB, f.cfg.DiskOvercommit = 1, 100
	image, err := f.disks.create(context.Background(), "sb_large00000001", "key")
	must(t, err)
	must(t, unix.Fallocate(int(image.Fd()), 0, 0, 4*mib))
	image.Close()
	f.disks.freeBytes = func(string) (int64, error) { return mib / 2, nil }
	if _, err := f.disks.create(context.Background(), "sb_other00000001", "key"); !errors.Is(err, vmm.ErrNoCapacity) {
		t.Errorf("err = %v on a full volume", err)
	}

	f = newFixture(t)
	must(t, f.create().Kill())
	f.disks.freeBytes = func(string) (int64, error) { return 0, nil }
	f.create() // it has its disk already
	f.disks.freeBytes = func(string) (int64, error) { return 0, errors.New("statfs") }
	if _, err := f.disks.create(context.Background(), "sb_other00000001", "key"); err == nil {
		t.Error("admitted without knowing the free space")
	}
}

// The guest's links and leftovers decide nothing at the next start: not which
// program gets the agent's token, and not what is written on the host.
func TestMountPointsAreRestored(t *testing.T) {
	f := newFixture(t)
	must(t, f.create().Kill())
	host := t.TempDir()
	victim := filepath.Join(host, "victim")
	write(t, victim, "host")
	guest := func(name string) string { return f.guestFile(name) }
	must(t, os.Remove(guest(shimInGuest)))
	must(t, os.Symlink("/root/evil", guest(shimInGuest)))
	must(t, os.Remove(guest("sock")))
	must(t, os.Symlink(host, guest("sock")))
	must(t, os.RemoveAll(guest("tmp")))
	must(t, os.Symlink(host, guest("tmp")))
	must(t, os.RemoveAll(guest("dev")))
	write(t, guest("dev"), "a file")
	must(t, os.RemoveAll(guest("etc")))
	must(t, os.Symlink(host, guest("etc")))

	must(t, f.create().Kill())
	for _, name := range []string{shimInGuest, tmpPlaceholder} {
		if fi, err := os.Lstat(guest(name)); err != nil || !fi.Mode().IsRegular() {
			t.Errorf("%s is not a regular file (err=%v)", name, err)
		}
	}
	for _, name := range []string{"sock", "dev", "tmp"} {
		if fi, err := os.Lstat(guest(name)); err != nil || !fi.IsDir() {
			t.Errorf("%s is not a directory (err=%v)", name, err)
		}
	}
	if fi, err := os.Stat(guest("tmp")); err != nil || fi.Mode() != os.ModeDir|os.ModeSticky|0o777 {
		t.Errorf("/tmp = %v, %v", fi, err)
	}
	if entries, _ := os.ReadDir(host); len(entries) != 1 || read(t, victim) != "host" {
		t.Errorf("the host's directory changed: %v", entries)
	}

	// A /tmp the guest has set up its own way stays like that.
	must(t, os.Chmod(guest("tmp"), 0o700))
	must(t, f.create().Kill())
	if fi, err := os.Stat(guest("tmp")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("/tmp = %v, %v", fi, err)
	}
}

// The guest's root directory looks like the template's, not like noded's own.
func TestUpperTakesTheTemplatesMode(t *testing.T) {
	dir := t.TempDir()
	lower, upper := filepath.Join(dir, "lower"), filepath.Join(dir, "upper")
	must(t, os.Mkdir(lower, 0o700))
	must(t, os.Chmod(lower, 0o751))
	must(t, makeUpper(upper, lower))
	fi, err := os.Stat(upper)
	must(t, err)
	if fi.Mode().Perm() != 0o751 {
		t.Errorf("mode %v", fi.Mode())
	}
	must(t, os.Chmod(upper, 0o700)) // chmod of / by the guest
	must(t, makeUpper(upper, lower))
	if fi, _ = os.Stat(upper); fi.Mode().Perm() != 0o700 {
		t.Error("a restart undid what the guest changed")
	}
}

func TestSpareSpaceIsFreedAtTheStart(t *testing.T) {
	f := newFixture(t)
	must(t, f.create().Kill())
	spare := filepath.Join(f.disk.store, testID, spareDir)
	entries, err := os.ReadDir(spare)
	must(t, err)
	if len(entries) != 16 {
		t.Fatalf("%d spare files", len(entries))
	}
	// Seen from the overlay mount, where the space is needed.
	f.disk.overlayErr = errors.New("stop here")
	_, _ = f.Create(context.Background(), f.spec())
	if exists(spare) {
		t.Error("a full disk has no room to mount its overlay")
	}
}

func TestHostRequirements(t *testing.T) {
	for release, want := range map[string]bool{
		"5.7.19": false, "4.18.0-553.el8": false, "5.8.0": true, "5.15.0-1": true, "6.8.0-134-generic": true, "x": false,
	} {
		if got := hasLoopConfigure(release); got != want {
			t.Errorf("hasLoopConfigure(%q) = %v", release, got)
		}
	}
	for _, path := range []string{"/a,b", "/a:b", `/a\b`} {
		if err := (hostDisks{}).mountOverlay(path, "/u", "/w", "/nowhere"); err == nil || !strings.Contains(err.Error(), "overlayfs options") {
			t.Errorf("%s: %v", path, err)
		}
	}
	if !slices.Contains(strings.Split(ext4Options, ","), "errors=remount-ro") {
		t.Error("the superblock of an image decides whether an error in it panics the host")
	}
}

// The real tools need no root to work on a file.
func TestDiskTools(t *testing.T) {
	for _, tool := range []string{mkfsBin, fsckBin, "debugfs"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(err)
		}
	}
	ctx, ops := context.Background(), hostDisks{}
	image := filepath.Join(t.TempDir(), "disk.img")
	const sizeMiB = 2048
	write(t, image, "")
	must(t, os.Truncate(image, sizeMiB<<20))
	must(t, ops.mkfs(ctx, image, sizeMiB))
	must(t, ops.fsck(ctx, image))
	var st unix.Stat_t
	must(t, unix.Stat(image, &st))
	if st.Size != sizeMiB<<20 || st.Blocks*512 > 32<<20 {
		t.Errorf("an empty disk is %d bytes and takes %d", st.Size, st.Blocks*512)
	}
	debugfs := func(cmd string) string {
		out, err := exec.Command("debugfs", "-w", "-R", cmd, image).CombinedOutput()
		must(t, err)
		return string(out)
	}
	if stats := debugfs("stats"); !strings.Contains(stats, "has_journal") {
		t.Error("no journal: a crash of the host would damage the disk")
	}
	debugfs("set_super_value free_blocks_count 1") // harmless, and repaired
	debugfs("set_super_value state 2")             // the filesystem has errors
	must(t, ops.fsck(ctx, image))
	if stats := debugfs("stats"); !strings.Contains(stats, "clean\n") {
		t.Error("not repaired")
	}
	must(t, os.WriteFile(image, make([]byte, 1<<20), 0o600))
	if err := ops.fsck(ctx, image); err == nil {
		t.Error("accepted an image without a filesystem")
	}
}
