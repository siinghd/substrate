package firecracker

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// errImageSpent means the pause image a ref names no longer exists.
var errImageSpent = errors.New("pause image no longer exists")

const (
	memFileName   = "memfile"
	stateFileName = "snapshot"
	diskFileName  = "rootfs.ext4"
)

// generation names one pause image, a directory under /snapshots.
//
// Every pause gets a new one. A restored VMM keeps its memory mapped from the
// file it was loaded from, and Firecracker truncates an existing target, so
// reusing a path would wipe the running guest's memory while snapshotting it.
type generation string

func newGeneration() generation {
	b := make([]byte, 8)
	rand.Read(b)
	return generation(hex.EncodeToString(b))
}

func (g generation) valid() bool {
	b, err := hex.DecodeString(string(g))
	return err == nil && len(b) == 8
}

// Chroot-absolute paths.
func (g generation) dir() string   { return fcSnapshotsInChroot + "/" + string(g) }
func (g generation) mem() string   { return g.dir() + "/" + memFileName }
func (g generation) state() string { return g.dir() + "/" + stateFileName }

// ref is what Pause returns: the host paths of the memory and state files.
func (g generation) ref(j jailDirs) string {
	return j.hostPath(g.mem()) + "|" + j.hostPath(g.state())
}

// parseRef recovers the generation from the two halves of a ref. The paths end
// up being read by a VMM on the sandbox's behalf, so anything that is not exactly
// what Pause produced for this jail is refused, not translated.
func parseRef(j jailDirs, memFile, snapFile string) (generation, error) {
	gen := generation(filepath.Base(filepath.Dir(memFile)))
	if !gen.valid() || memFile != j.hostPath(gen.mem()) || snapFile != j.hostPath(gen.state()) {
		return "", fmt.Errorf("pause ref %q|%q does not name an image of %s; paths outside jail root are refused", memFile, snapFile, j.id)
	}
	return gen, nil
}

// claimGeneration checks that an image is complete and hands it to the VMM.
func (d *Driver) claimGeneration(r *os.Root, gen generation, uid, gid uint32) error {
	if _, err := r.Lstat(inRoot(gen.dir())); errors.Is(err, fs.ErrNotExist) {
		return errImageSpent
	}
	for _, p := range []string{gen.mem(), gen.state()} {
		f, err := openRegular(r, p)
		if err != nil {
			return fmt.Errorf("pause image: %w", err)
		}
		f.Close()
		if err := d.own(r, inRoot(p), uid, gid, 0o600); err != nil {
			return err
		}
	}
	return d.ensureVMMDir(r, gen.dir(), uid, gid)
}

// pruneGenerations deletes every pause image except keep, which may be empty.
func pruneGenerations(r *os.Root, keep generation) error {
	dir := inRoot(fcSnapshotsInChroot)
	entries, err := fs.ReadDir(r.FS(), dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Name() == string(keep) {
			continue
		}
		if err := r.RemoveAll(dir + "/" + e.Name()); err != nil {
			return err
		}
	}
	return syncInRoot(r, fcSnapshotsInChroot)
}

// spendImages deletes a sandbox's pause images once a VMM has loaded one. The
// VMM keeps the data through its own mapping. The deletion is synced, so a power
// cut cannot bring back an image that no longer matches the disk.
func spendImages(j jailDirs) error {
	r, err := j.openRoot()
	if err != nil {
		return err
	}
	defer r.Close()
	return pruneGenerations(r, "")
}

func syncInRoot(r *os.Root, chrootPath string) error {
	f, err := r.Open(inRoot(chrootPath))
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// snapshotTimeout allows for writing and syncing all of guest RAM at 50 MiB/s, a
// slow disk, on top of the normal call limit.
func snapshotTimeout(memMiB int) time.Duration {
	return callTimeout + time.Duration(memMiB/50)*time.Second
}

// ExportSnapshot copies a paused sandbox's memory, device state and disk to
// destDir, as memfile, snapshot and rootfs.ext4.
//
// A pause ref does not survive the next resume, and memory without the matching
// disk is useless, so a user snapshot needs all three copied while nothing runs:
// after Pause and before Restore. destDir must not exist; it appears only once
// the copy is complete and on stable storage. Its files are read-only for root
// alone, because they hold everything the guest had in memory.
func (d *Driver) ExportSnapshot(ctx context.Context, sandboxID, ref, destDir string) (err error) {
	j, err := d.jailFor(sandboxID)
	if err != nil {
		return err
	}
	memFile, stateFile, _ := strings.Cut(ref, "|")
	gen, err := parseRef(j, memFile, stateFile)
	if err != nil {
		return err
	}
	running, err := findJailProcs(d.rootLink, j.root())
	if err != nil {
		return err
	}
	for _, p := range running {
		p.release()
	}
	if len(running) > 0 {
		return fmt.Errorf("export snapshot of %s: the vm is running; pause it first", sandboxID)
	}
	if _, err := os.Lstat(destDir); !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("export snapshot: %s already exists (%v)", destDir, err)
	}
	if err := os.MkdirAll(filepath.Dir(destDir), 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(destDir), ".partial-*") // mode 0700
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp) // a no-op once renamed

	r, err := j.openRoot()
	if err != nil {
		return err
	}
	defer r.Close()
	for name, src := range map[string]string{
		memFileName: gen.mem(), stateFileName: gen.state(), diskFileName: fcDiskInChroot,
	} {
		if err := exportFile(ctx, r, src, filepath.Join(tmp, name)); err != nil {
			return fmt.Errorf("export %s: %w", name, err)
		}
	}
	if err := syncDir(tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, destDir); err != nil {
		return err
	}
	return syncDir(filepath.Dir(destDir))
}

func exportFile(ctx context.Context, r *os.Root, chrootPath, dst string) error {
	src, err := openRegular(r, chrootPath)
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o400)
	if err != nil {
		return err
	}
	err = cloneFile(ctx, out, src, true)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}
