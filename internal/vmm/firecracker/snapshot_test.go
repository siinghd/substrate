package firecracker

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPauseMustPauseTheVMFirst(t *testing.T) {
	e := newEnv(t)
	m := e.create("sb_pauseorder001")
	before := len(e.calls())
	ref := e.pause(m)
	if got, want := e.callKeys()[before:], []string{"PATCH /vm", "PUT /snapshot/create"}; !slices.Equal(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
	e.noRejections()
	if n := e.vmmCount(m.ID()); n != 0 {
		t.Errorf("%d vmm processes still hold guest memory", n)
	}
	if !isDone(m) {
		t.Error("Done is open")
	}
	// The VMM is told chroot paths; the caller gets host paths to the same files.
	body := e.lastBody("PUT /snapshot/create")
	mem, state, _ := strings.Cut(ref, "|")
	for host, chroot := range map[string]any{mem: body["mem_file_path"], state: body["snapshot_path"]} {
		if host != e.jail(m.ID()).hostPath(chroot.(string)) {
			t.Errorf("host path %s does not match chroot path %v", host, chroot)
		}
		if _, err := os.Stat(host); err != nil {
			t.Errorf("the ref names a file that is not there: %v", err)
		}
	}
}

// TestDriverRestoreSequenceAndReseed: devices come back from the snapshot, and
// Firecracker refuses to have them configured again.
func TestDriverRestoreSequenceAndReseed(t *testing.T) {
	allocs := 0
	e := newEnv(t, func(c *Config) {
		c.CIDAlloc = func() (uint32, error) { allocs++; return uint32(2 + allocs), nil }
	})
	const id = "sb_restoreseq001"
	ref := e.pause(e.create(id))
	before := len(e.calls())
	m := e.mustRestore(id, ref)
	if got, want := e.callKeys()[before:], []string{"PUT /snapshot/load", "PATCH /vm"}; !slices.Equal(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
	e.noRejections()
	if allocs != 1 {
		t.Errorf("%d CIDs allocated; the snapshot already carries one", allocs)
	}
	if out := run(t, m, "echo restored"); out != "restored" {
		t.Errorf("exec = %q", out)
	}
	// The uniqueness protocol ran before the machine was handed out.
	if id := strings.TrimSpace(e.readFile(filepath.Join(e.ctl, "guestfs", "etc", "machine-id"))); id == "" {
		t.Error("no machine id was set")
	}
}

// TestPauseResumeRepeatedly covers F80: the jailer and Firecracker refuse the
// files a previous boot left, so a second start in the same jail used to fail.
func TestPauseResumeRepeatedly(t *testing.T) {
	e := newEnv(t)
	const id = "sb_repeated00001"
	m := e.create(id)
	refs := map[string]bool{}
	for range 3 {
		ref := e.pause(m)
		if refs[ref] {
			t.Fatal("an image path was reused; Firecracker would truncate live guest memory")
		}
		refs[ref] = true
		m = e.mustRestore(id, ref)
		if out := run(t, m, "echo up"); out != "up" {
			t.Fatalf("exec = %q", out)
		}
	}
	e.noRejections()
	left, err := os.ReadDir(e.jail(id).hostPath(fcSnapshotsInChroot))
	if err != nil || len(left) != 0 {
		t.Errorf("%d used images left on disk (%v)", len(left), err)
	}
}

func TestPauseFailureLeavesGuestRunning(t *testing.T) {
	e := newEnv(t)
	m := e.create("sb_pausefail0001")
	stop := e.inject("fail-snapshot")
	if _, err := m.Pause(context.Background(), ""); err == nil {
		t.Fatal("pause succeeded")
	}
	stop()
	if s := e.vmState(m); s != "Running" {
		t.Fatalf("state = %s; the guest stays frozen", s)
	}
	if out := run(t, m, "echo alive"); out != "alive" {
		t.Errorf("exec = %q", out)
	}
	if left, _ := os.ReadDir(e.jail(m.ID()).hostPath(fcSnapshotsInChroot)); len(left) != 0 {
		t.Error("the failed image was kept")
	}
	e.pause(m) // and it can be tried again
}

// TestCancelledPauseResumesTheGuest covers F3. The caller's context is dead, so
// recovery needs one of its own.
func TestCancelledPauseResumesTheGuest(t *testing.T) {
	e := newEnv(t)
	m := e.create("sb_pausecancel01")
	stop := e.inject("hang-snapshot")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	time.AfterFunc(500*time.Millisecond, stop) // the snapshot ends later than the caller
	if _, err := m.Pause(ctx, ""); err == nil {
		t.Fatal("pause succeeded")
	}
	if isDone(m) {
		t.Fatal("the guest was stopped")
	}
	if s := e.vmState(m); s != "Running" {
		t.Fatalf("state = %s; the guest stays frozen", s)
	}
	if out := run(t, m, "echo alive"); out != "alive" {
		t.Errorf("exec = %q", out)
	}
}

// TestUnresumableGuestIsStopped: a guest frozen for good must not look alive.
func TestUnresumableGuestIsStopped(t *testing.T) {
	e := newEnv(t)
	m := e.create("sb_unresumable01")
	e.inject("fail-snapshot")
	e.inject("fail-resume")
	if _, err := m.Pause(context.Background(), ""); err == nil {
		t.Fatal("pause succeeded")
	}
	e.eventually("Done", func() bool { return isDone(m) })
	if n := e.vmmCount(m.ID()); n != 0 {
		t.Errorf("%d vmm processes left", n)
	}
}

func TestFailedLoadKeepsTheImage(t *testing.T) {
	e := newEnv(t)
	const id = "sb_failedload001"
	ref := e.pause(e.create(id))
	stop := e.inject("fail-load")
	if _, err := e.restore(id, ref); err == nil {
		t.Fatal("restore succeeded")
	}
	if n := e.vmmCount(id); n != 0 {
		t.Errorf("%d vmm processes left", n)
	}
	stop()
	before := len(e.calls())
	e.mustRestore(id, ref)
	if !slices.Contains(e.callKeys()[before:], "PUT /snapshot/load") {
		t.Error("the image was lost although nothing had resumed from it")
	}
}

// TestSpentImageBootsTheDisk: replaying old memory over a disk the guest has
// changed since corrupts it, so a second restore must not find the image.
func TestSpentImageBootsTheDisk(t *testing.T) {
	e := newEnv(t)
	const id = "sb_spentimage001"
	ref := e.pause(e.create(id))
	stop := e.inject("fail-resume")
	if _, err := e.restore(id, ref); err == nil {
		t.Fatal("restore succeeded")
	}
	stop()
	e.writeFile(e.disk(id), "CHANGED SINCE")
	before := len(e.calls())
	e.mustRestore(id, ref)
	keys := e.callKeys()[before:]
	if slices.Contains(keys, "PUT /snapshot/load") || !slices.Contains(keys, "PUT /actions") {
		t.Errorf("calls = %v, want a cold boot", keys)
	}
	if got := e.readFile(e.disk(id)); got != "CHANGED SINCE" {
		t.Errorf("disk = %q", got)
	}
}

// TestColdBootDropsOldImages: once the disk has moved on, an old image is unsafe.
func TestColdBootDropsOldImages(t *testing.T) {
	e := newEnv(t)
	const id = "sb_coldboot00001"
	mem, _, _ := strings.Cut(e.pause(e.create(id)), "|")
	e.create(id)
	if _, err := os.Stat(mem); !os.IsNotExist(err) {
		t.Errorf("the old memory image is still there (%v)", err)
	}
}

func TestRestoreFailsWithoutUniqueness(t *testing.T) {
	e := newEnv(t)
	const id = "sb_badreseed0001"
	ref := e.pause(e.create(id))
	e.inject("guest-bad-reseed")
	if _, err := e.restore(id, ref); err == nil || !strings.Contains(err.Error(), "uniqueness") {
		t.Fatalf("err = %v; two guests could share their random state", err)
	}
	if n := e.vmmCount(id); n != 0 {
		t.Errorf("%d vmm processes left", n)
	}
}

func TestRestoreRefusesOutsideJailPaths(t *testing.T) {
	e := newEnv(t)
	const id, other = "sb_hostileref001", "sb_hostileref002"
	good := e.pause(e.create(id))
	theirs := e.pause(e.create(other))
	mem, state, _ := strings.Cut(good, "|")
	secret := filepath.Join(filepath.Dir(e.base), "secret")
	e.writeFile(secret, "s")
	for _, ref := range []string{
		"", "|", mem, mem + "|" + secret, secret + "|" + state, theirs,
		filepath.Dir(mem) + "/../../../../../secret|" + state,
		strings.Replace(good, "/snapshots/", "/snapshots/../snapshots/", 2),
	} {
		if _, err := e.restore(id, ref); err == nil {
			t.Errorf("accepted ref %q", ref)
		}
	}
	if n := e.vmmCount(id); n != 0 {
		t.Error("a refused ref started a vmm")
	}
	e.mustRestore(id, good)
}

// TestPlantedSymlinksAreRefused: the VMM owns /snapshots while it runs, so what
// it leaves there is untrusted.
func TestPlantedSymlinksAreRefused(t *testing.T) {
	e := newEnv(t)
	const id = "sb_planted000001"
	ref := e.pause(e.create(id))
	mem, _, _ := strings.Cut(ref, "|")
	secret := filepath.Join(filepath.Dir(e.base), "secret")
	e.writeFile(secret, "node secret")
	if err := os.Remove(mem); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, mem); err != nil {
		t.Fatal(err)
	}
	if _, err := e.restore(id, ref); err == nil {
		t.Error("restored from a symlink")
	}
	dest := filepath.Join(filepath.Dir(e.base), "export")
	if err := e.d.ExportSnapshot(context.Background(), id, ref, dest); err == nil {
		t.Error("exported a symlink's target")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Errorf("a failed export left %s (%v)", dest, err)
	}
}

func TestRestoreDoesNotClobberSandboxDisk(t *testing.T) {
	e := newEnv(t)
	const id = "sb_keepdisk00001"
	ref := e.pause(e.create(id))
	e.writeFile(e.disk(id), "TENANT DATA")
	e.mustRestore(id, ref)
	if got := e.readFile(e.disk(id)); got != "TENANT DATA" {
		t.Fatalf("disk = %q", got)
	}
}

func TestRestoreRefusesMissingDisk(t *testing.T) {
	for _, marker := range []bool{true, false} {
		e := newEnv(t)
		const id = "sb_missingdisk01"
		ref := e.pause(e.create(id))
		os.Remove(e.disk(id))
		if !marker {
			os.Remove(e.jail(id).diskMarker())
		}
		if _, err := e.restore(id, ref); err == nil || !strings.Contains(err.Error(), "disk is missing") {
			t.Errorf("marker=%v: err = %v", marker, err)
		}
		if _, err := os.Stat(e.disk(id)); !os.IsNotExist(err) {
			t.Errorf("marker=%v: the disk was re-created (%v)", marker, err)
		}
	}
}

// TestExportSnapshot covers F2: a user snapshot is a copy of all three parts,
// unaffected by what the sandbox does later.
func TestExportSnapshot(t *testing.T) {
	e := newEnv(t)
	const id = "sb_export0000001"
	ctx := context.Background()
	m := e.create(id)
	dest := filepath.Join(filepath.Dir(e.base), "snaps", "snap_1")

	ref := e.pause(m)
	e.writeFile(e.disk(id), "DISK AT SNAPSHOT")
	if err := e.d.ExportSnapshot(ctx, id, ref, dest); err != nil {
		t.Fatal(err)
	}
	m = e.mustRestore(id, ref)
	e.writeFile(e.disk(id), "DISK LATER")
	ref = e.pause(m)
	for name, want := range map[string]string{diskFileName: "DISK AT SNAPSHOT", memFileName: "guest memory"} {
		if got := e.readFile(filepath.Join(dest, name)); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	for _, name := range []string{"", diskFileName, memFileName, stateFileName} {
		fi, err := os.Stat(filepath.Join(dest, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Errorf("%q has mode %o; it holds guest memory", name, fi.Mode().Perm())
		}
	}
	if err := e.d.ExportSnapshot(ctx, id, ref, dest); err == nil {
		t.Error("overwrote an existing snapshot")
	}
	// While it runs the parts would not match each other.
	e.mustRestore(id, ref)
	err := e.d.ExportSnapshot(ctx, id, ref, dest+"_2")
	if err == nil || !strings.Contains(err.Error(), "running") {
		t.Errorf("export of a running vm: %v", err)
	}
	left, _ := os.ReadDir(filepath.Dir(dest))
	if len(left) != 1 {
		t.Errorf("leftovers beside the snapshot: %v", left)
	}
}

func TestCopyKeepsHolesAndTail(t *testing.T) {
	dir := t.TempDir()
	for name, size := range map[string]int64{"hole at end": 8 << 20, "odd size": 3<<20 + 7, "empty": 0} {
		src, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := src.Truncate(size); err != nil {
			t.Fatal(err)
		}
		if size > 0 {
			if _, err := src.WriteAt([]byte("data"), 1<<20); err != nil {
				t.Fatal(err)
			}
		}
		dst, err := os.Create(filepath.Join(dir, name+".copy"))
		if err != nil {
			t.Fatal(err)
		}
		if err := copySparse(context.Background(), dst, src); err != nil {
			t.Fatal(err)
		}
		a, _ := os.ReadFile(src.Name())
		b, _ := os.ReadFile(dst.Name())
		if !slices.Equal(a, b) {
			t.Errorf("%s: the copy differs", name)
		}
		src.Close()
		dst.Close()
	}
}
