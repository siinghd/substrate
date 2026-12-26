package firecracker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/pathguard"
)

// execName is the file name the Firecracker binary must have. The jailer builds
// both the chroot path and the pidfile name from it, so a versioned name would
// move every existing sandbox's disk on upgrade. See Driver.runtimeBins.
const execName = "firecracker"

// Chroot-absolute locations. Host views come from jailDirs.hostPath.
const (
	fcFsInChroot        = "/fs"
	fcDiskInChroot      = fcFsInChroot + "/rootfs.ext4"
	fcKernelInChroot    = fcFsInChroot + "/vmlinux"
	fcSnapshotsInChroot = "/snapshots"
	fcAPISockInChroot   = "/api.sock"
	fcLogInChroot       = "/fc.log"

	// fcPidFileInChroot is written by the jailer itself, as <exec name>.pid,
	// just before it execs Firecracker.
	fcPidFileInChroot = "/" + execName + ".pid"

	// fcVsockUDSInChroot is the Unix socket Firecracker creates for its vsock
	// device. The guest is NOT on the host's AF_VSOCK address space: the host
	// reaches it by dialling this socket and sending "CONNECT <port>\n".
	fcVsockUDSInChroot = "/run/vsock.sock"
)

// jailDirs models the on-disk layout of one sandbox:
//
//	<base>/<id>/                             everything we keep; Cleanup removes it
//	<base>/<id>/uid                          the VMM's uid and gid (root only)
//	<base>/<id>/disk-ready                   the disk was staged and may hold data
//	<base>/<id>/firecracker/<jail id>/root/  the chroot; owned by the VMM's uid
//
// One rule holds inside the chroot: the VMM sees a file at P and the host sees
// the same file at root()+P.
//
// The jailer creates <chroot-base-dir>/<exec name>/<id>/root (env.rs, v1.18);
// that is encoded only in root().
type jailDirs struct{ base, id string }

func (j jailDirs) tree() string { return filepath.Join(j.base, j.id) }

// jailID is the sandbox id in the form the jailer accepts. It allows only
// alphanumerics and '-', and ours contain one '_'.
func (j jailDirs) jailID() string { return strings.ReplaceAll(j.id, "_", "-") }

// chrootBase is the value passed to the jailer's --chroot-base-dir.
func (j jailDirs) chrootBase() string { return j.tree() }

func (j jailDirs) root() string {
	return filepath.Join(j.chrootBase(), execName, j.jailID(), "root")
}

// hostPath maps a chroot-absolute path to its host location. Use it for names
// and messages only: the VMM can plant symlinks under root(), so files there are
// opened through openRoot or dialInJail, which cannot be led out of the chroot.
func (j jailDirs) hostPath(inChroot string) string {
	return filepath.Join(j.root(), filepath.FromSlash(inChroot))
}

func (j jailDirs) uidFile() string    { return filepath.Join(j.tree(), "uid") }
func (j jailDirs) diskMarker() string { return filepath.Join(j.tree(), "disk-ready") }

func (j jailDirs) openRoot() (*os.Root, error) { return os.OpenRoot(j.root()) }

// inRoot turns a chroot-absolute path into the relative form os.Root takes.
func inRoot(chrootPath string) string { return strings.TrimPrefix(chrootPath, "/") }

// jailFor validates the id, which becomes a path that is deleted recursively.
func (d *Driver) jailFor(sandboxID string) (jailDirs, error) {
	if !ids.ValidSandboxID(sandboxID) {
		return jailDirs{}, fmt.Errorf("refusing hostile sandbox id %q", sandboxID)
	}
	if !filepath.IsAbs(d.cfg.JailBaseDir) {
		return jailDirs{}, fmt.Errorf("jail base dir %q must be absolute", d.cfg.JailBaseDir)
	}
	return jailDirs{base: d.cfg.JailBaseDir, id: sandboxID}, nil
}

// dialInJail connects to a Unix socket inside the chroot without following any
// symlink. The VMM owns those directories, so a compromised one could otherwise
// point vsock.sock at another tenant's socket and have noded talk to that guest.
func dialInJail(j jailDirs, inChroot string) dialFunc {
	return func(ctx context.Context) (net.Conn, error) {
		rootFD, err := unix.Open(j.root(), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("open jail root: %w", err)
		}
		defer unix.Close(rootFD)
		fd, err := unix.Openat2(rootFD, inRoot(inChroot), &unix.OpenHow{
			Flags:   unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS,
		})
		if err != nil {
			return nil, fmt.Errorf("open %s in jail: %w", inChroot, err)
		}
		defer unix.Close(fd)
		// Going through the descriptor connects to exactly the inode opened
		// above, and keeps deep jail paths clear of the 108 byte socket limit.
		var nd net.Dialer
		return nd.DialContext(ctx, "unix", "/proc/self/fd/"+strconv.Itoa(fd))
	}
}

// resetChroot clears everything a previous boot left behind, except the disk and
// the pause images.
//
// The jailer creates its device nodes, pidfile and (on arm64) sysfs copies with
// O_EXCL semantics, and Firecracker binds its sockets the same way, so any
// leftover makes the next start fail. Keeping a list of what to retain, not of
// what to delete, also discards whatever a compromised VMM may have planted.
func resetChroot(r *os.Root) error {
	entries, err := fs.ReadDir(r.FS(), ".")
	if err != nil {
		return err
	}
	for _, e := range entries {
		if n := "/" + e.Name(); n == fcFsInChroot || n == fcSnapshotsInChroot {
			continue
		}
		if err := r.RemoveAll(e.Name()); err != nil {
			return fmt.Errorf("clear %s from jail: %w", e.Name(), err)
		}
	}
	return nil
}

// own gives a path in the chroot to the VMM and to nobody else.
func (d *Driver) own(r *os.Root, name string, uid, gid uint32, mode os.FileMode) error {
	if err := r.Chmod(name, mode); err != nil {
		return err
	}
	return d.chown(r, name, int(uid), int(gid))
}

// ensureVMMDir creates a directory in the chroot owned by the VMM.
func (d *Driver) ensureVMMDir(r *os.Root, chrootPath string, uid, gid uint32) error {
	name := inRoot(chrootPath)
	if err := r.Mkdir(name, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := r.Lstat(name)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("jail entry %s is not a directory; the jail was tampered with", chrootPath)
	}
	return d.own(r, name, uid, gid, 0o700)
}

// openRegular opens a file in the chroot for reading and refuses anything that
// is not a plain file there: a FIFO would block a root process forever.
func openRegular(r *os.Root, chrootPath string) (*os.File, error) {
	name := inRoot(chrootPath)
	fi, err := r.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s in jail is not a regular file", chrootPath)
	}
	return r.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0)
}

// openArtifact opens a host file an operator registered. Roots are checked here,
// at use, because a symlink may have been repointed since registration.
func openArtifact(path string, roots []string) (*os.File, error) {
	real, err := pathguard.Resolve(path, roots)
	if err != nil {
		return nil, err
	}
	return openHostRegular(real)
}

func openHostRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && !fi.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a regular file", path)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// stageDisk makes sure the sandbox has its own root disk.
//
// The template is copied once in the sandbox's life. Create also runs after a
// crash, when the disk holds the tenant's data, and copying again would erase
// it. The marker says the disk is the sandbox's own from then on; if it then
// goes missing that is an error to report, never a reason to start afresh.
func (d *Driver) stageDisk(ctx context.Context, j jailDirs, r *os.Root, rootfs string, uid, gid uint32) error {
	disk := inRoot(fcDiskInChroot)
	ready, err := d.diskReady(j, r)
	if err != nil {
		return err
	}
	if !ready {
		if rootfs == "" {
			return fmt.Errorf("template has no rootfs; a microVM cannot boot without one")
		}
		src, err := openArtifact(rootfs, d.cfg.TemplateRoots)
		if err != nil {
			return fmt.Errorf("template rootfs: %w", err)
		}
		defer src.Close()
		// The disk must be on stable storage before the marker is, or a power
		// cut could leave a marker that vouches for a half-written disk.
		if err := copyIntoJail(ctx, r, src, disk, 0o600, true); err != nil {
			return fmt.Errorf("stage rootfs: %w", err)
		}
		if err := syncInRoot(r, fcFsInChroot); err != nil {
			return fmt.Errorf("stage rootfs: %w", err)
		}
		if err := writeFileAtomic(j.diskMarker(), []byte("1\n")); err != nil {
			return fmt.Errorf("record staged rootfs: %w", err)
		}
	}
	return d.own(r, disk, uid, gid, 0o600)
}

// diskReady reports whether the sandbox already owns a disk. It is an error for
// the marker to exist without the disk.
func (d *Driver) diskReady(j jailDirs, r *os.Root) (bool, error) {
	if _, err := os.Stat(j.diskMarker()); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	fi, err := r.Lstat(inRoot(fcDiskInChroot))
	if err != nil {
		return false, fmt.Errorf("sandbox disk is missing (%w); refusing to re-seed it from the template, which would silently discard the sandbox's data", err)
	}
	if !fi.Mode().IsRegular() {
		return false, fmt.Errorf("sandbox disk is not a regular file; the jail was tampered with")
	}
	return true, nil
}

// stageKernel copies the kernel into the chroot. It is a copy and stays owned by
// root: a hard link would let one compromised VMM's uid be handed the image that
// every other sandbox on the node boots.
func (d *Driver) stageKernel(ctx context.Context, r *os.Root, kernel string) error {
	var src *os.File
	var err error
	switch {
	case kernel != "":
		src, err = openArtifact(kernel, d.cfg.TemplateRoots)
	case d.cfg.KernelImage != "":
		// Set by the operator in the node's own config, so no root applies.
		src, err = openHostRegular(d.cfg.KernelImage)
	default:
		return fmt.Errorf("template has no kernel and the node has no default kernel image")
	}
	if err != nil {
		return fmt.Errorf("guest kernel: %w", err)
	}
	defer src.Close()
	if err := copyIntoJail(ctx, r, src, inRoot(fcKernelInChroot), 0o444, false); err != nil {
		return fmt.Errorf("stage kernel: %w", err)
	}
	return nil
}

// copyIntoJail copies src to name through a temporary file, so a half-finished
// copy never appears under the real name.
func copyIntoJail(ctx context.Context, r *os.Root, src *os.File, name string, mode os.FileMode, sync bool) (err error) {
	tmp := name + ".partial"
	if err := r.RemoveAll(tmp); err != nil {
		return err
	}
	dst, err := r.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			dst.Close()
			_ = r.Remove(tmp)
		}
	}()
	if err := dst.Chmod(mode); err != nil { // the umask may have narrowed it
		return err
	}
	if err := cloneFile(ctx, dst, src, sync); err != nil {
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	return r.Rename(tmp, name)
}

// cloneFile copies src to the empty file dst: as a reflink where the filesystem
// supports it, otherwise block by block. Holes stay holes, because rootfs and
// memory images are mostly zeros and would otherwise grow to their full size.
func cloneFile(ctx context.Context, dst, src *os.File, sync bool) error {
	if err := unix.IoctlFileClone(int(dst.Fd()), int(src.Fd())); err != nil {
		if err := copySparse(ctx, dst, src); err != nil {
			return err
		}
	}
	if sync {
		return dst.Sync()
	}
	return nil
}

func copySparse(ctx context.Context, dst, src *os.File) error {
	buf := make([]byte, 256<<10)
	zero := make([]byte, len(buf))
	var off int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := src.ReadAt(buf, off)
		if n > 0 && !bytes.Equal(buf[:n], zero[:n]) {
			if _, err := dst.WriteAt(buf[:n], off); err != nil {
				return err
			}
		}
		off += int64(n)
		if errors.Is(err, io.EOF) {
			return dst.Truncate(off) // restores a trailing hole
		}
		if err != nil {
			return err
		}
	}
}

// writeFileAtomic durably creates or replaces a small root-only file.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op once renamed
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// firstUID is the start of the range sandboxes draw their uids from.
const (
	firstUID = 100000
	lastUID  = 4000000000
)

// uidFor returns the sandbox's uid and gid, choosing them on first use.
//
// They are kept on disk for the sandbox's whole life. A new uid on every start
// would lose access to the sandbox's own files, and a counter that restarted
// with noded would hand a running sandbox's uid to a second tenant.
func (d *Driver) uidFor(j jailDirs) (uid, gid uint32, err error) {
	d.uidMu.Lock()
	defer d.uidMu.Unlock()
	uid, gid, err = readUIDFile(j.uidFile())
	if err == nil {
		return uid, gid, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return 0, 0, err
	}
	if uid, gid, err = d.newUIDLocked(j.id); err != nil {
		return 0, 0, err
	}
	if err := writeFileAtomic(j.uidFile(), fmt.Appendf(nil, "%d %d\n", uid, gid)); err != nil {
		return 0, 0, fmt.Errorf("record sandbox uid: %w", err)
	}
	return uid, gid, nil
}

func (d *Driver) newUIDLocked(sandboxID string) (uid, gid uint32, err error) {
	if d.cfg.UIDAlloc != nil {
		uid, gid = d.cfg.UIDAlloc(sandboxID)
		if uid == 0 || gid == 0 {
			return 0, 0, fmt.Errorf("uid allocator returned root for %s", sandboxID)
		}
		return uid, gid, nil
	}
	if d.usedUIDs == nil {
		used, err := scanUIDs(d.cfg.JailBaseDir)
		if err != nil {
			return 0, 0, err
		}
		d.usedUIDs, d.nextUID = used, firstUID
	}
	for range len(d.usedUIDs) + 1 {
		if d.nextUID >= lastUID {
			d.nextUID = firstUID
		}
		u := d.nextUID
		d.nextUID++
		if !d.usedUIDs[u] {
			d.usedUIDs[u] = true
			return u, u, nil
		}
	}
	return 0, 0, fmt.Errorf("sandbox uid space exhausted")
}

// freeUID makes a destroyed sandbox's uid available again.
func (d *Driver) freeUID(uid uint32) {
	d.uidMu.Lock()
	defer d.uidMu.Unlock()
	delete(d.usedUIDs, uid)
}

// scanUIDs collects the uids already given out on this node. An unreadable file
// is an error: guessing could make two tenants share a uid.
func scanUIDs(base string) (map[uint32]bool, error) {
	used := map[uint32]bool{}
	entries, err := os.ReadDir(base)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		if !e.IsDir() || !ids.ValidSandboxID(e.Name()) {
			continue
		}
		uid, _, err := readUIDFile(jailDirs{base: base, id: e.Name()}.uidFile())
		if errors.Is(err, fs.ErrNotExist) {
			continue // interrupted before a uid was chosen
		}
		if err != nil {
			return nil, err
		}
		used[uid] = true
	}
	return used, nil
}

func readUIDFile(path string) (uid, gid uint32, err error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, 0, err
	}
	if _, err := fmt.Sscanf(string(b), "%d %d\n", &uid, &gid); err != nil || uid == 0 || gid == 0 {
		return 0, 0, fmt.Errorf("%s does not hold a valid uid and gid", path)
	}
	return uid, gid, nil
}
