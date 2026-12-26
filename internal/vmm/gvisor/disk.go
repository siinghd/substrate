package gvisor

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// Every sandbox has a directory below Config.DiskDir:
//
//	disk.img  sparse ext4 image, as large as the sandbox may grow
//	template  key of the prepared template under it; see markReady
//	fs        where the image is mounted
//	rootfs    where the overlay of template and image is mounted
//
// and the image contains:
//
//	upper     what the guest changed
//	work      overlayfs's own
//	spare     a little space the guest cannot use; see fillSpare
const (
	imageFile    = "disk.img"
	templateFile = "template"
	fsDir        = "fs"
	mergedDir    = "rootfs"
	upperDir     = "upper"
	workDir      = "work"
	spareDir     = "spare"
)

// diskOps are the steps that need root, or tools of the host. Tests replace them.
type diskOps interface {
	// check reports what this host is missing. It changes nothing.
	check() error
	mkfs(ctx context.Context, image string, sizeMiB int) error
	// fsck repairs what can be repaired without losing files, or fails.
	fsck(ctx context.Context, image string) error
	// mountImage attaches the open image to a loop device and mounts it. The
	// device must keep the open file itself, whose lock guards the image, and
	// must detach by itself once nothing uses the filesystem.
	mountImage(image *os.File, dir string) error
	mountOverlay(lower, upper, work, dir string) error
	// unmount detaches everything mounted on dir. Nothing mounted is fine.
	unmount(dir string) error
}

// diskStore keeps the disks of all sandboxes. A disk lives until remove, however
// often its sandbox stops. Calls for one sandbox must not overlap.
type diskStore struct {
	cfg *Config
	ops diskOps
	// freeBytes is what unprivileged writers have left on a volume.
	freeBytes func(dir string) (int64, error)
	// lockWait is how long a stopped sandbox may take to let go of its image:
	// the kernel writes out what is cached first.
	lockWait time.Duration

	mu   sync.Mutex // makes admission and the creation of an image one step
	held int64      // set aside for pause images being written; see hold
}

func newDiskStore(cfg *Config) *diskStore {
	return &diskStore{cfg: cfg, ops: hostDisks{}, freeBytes: freeBytes, lockWait: 10 * time.Second}
}

func (s *diskStore) path(id string, elem ...string) string {
	return filepath.Join(append([]string{s.cfg.DiskDir, id}, elem...)...)
}

// template returns the key of the template a sandbox was made from, or "" if it
// has no disk yet.
func (s *diskStore) template(id string) (string, error) {
	b, err := os.ReadFile(s.path(id, templateFile))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(string(b))
	if raw, err := hex.DecodeString(key); err != nil || len(raw) != templateKeyBytes {
		return "", fmt.Errorf("sandbox disk names an invalid template %q", key)
	}
	return key, nil
}

// attach mounts a sandbox's root filesystem and returns its path. The first call
// creates the disk. No process of the sandbox may be running.
func (s *diskStore) attach(ctx context.Context, id, lower string) (string, error) {
	if err := s.release(id); err != nil {
		return "", err
	}
	image, err := s.open(ctx, id, filepath.Base(lower))
	if err != nil {
		return "", err
	}
	// The loop device has the same open file, so the lock outlives this.
	defer image.Close()

	mnt, merged := s.path(id, fsDir), s.path(id, mergedDir)
	for _, dir := range []string{mnt, merged} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", err
		}
	}
	if err := s.ops.mountImage(image, mnt); err != nil {
		return "", fmt.Errorf("mount sandbox disk: %w", err)
	}
	if err := s.assemble(mnt, lower, merged); err != nil {
		return "", errors.Join(err, s.release(id))
	}
	return merged, nil
}

// open returns the locked image, making it if the sandbox is new.
func (s *diskStore) open(ctx context.Context, id, templateKey string) (*os.File, error) {
	key, err := s.template(id)
	if err != nil {
		return nil, err
	}
	if key == "" {
		return s.create(ctx, id, templateKey)
	}
	image, err := s.lock(id)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("sandbox disk is missing (%w); refusing to start from an empty one, which would hide the loss", err)
	}
	if err != nil {
		return nil, err
	}
	// After a crash of the host this replays the journal. On a clean disk it only
	// reads the superblock. A repair must not be cut short by a node shutting down.
	if err := s.ops.fsck(context.WithoutCancel(ctx), image.Name()); err != nil {
		image.Close()
		return nil, fmt.Errorf("check sandbox disk: %w", err)
	}
	return image, nil
}

// create makes an empty disk. The template key is written last: with it the disk
// may hold a tenant's files, without it nothing ever ran on it.
func (s *diskStore) create(ctx context.Context, id, templateKey string) (_ *os.File, err error) {
	if err := os.RemoveAll(s.path(id)); err != nil { // half made by an earlier attempt
		return nil, err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, os.RemoveAll(s.path(id)))
		}
	}()
	if err := os.MkdirAll(s.path(id), 0o700); err != nil {
		return nil, err
	}
	image, err := s.reserve(id)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			image.Close()
		}
	}()
	if err := tryLock(image); err != nil {
		return nil, err
	}
	if err := s.ops.mkfs(ctx, image.Name(), s.cfg.OverlaySizeMiB); err != nil {
		return nil, fmt.Errorf("create sandbox disk: %w", err)
	}
	// On stable storage before the key is, or a power cut could leave a key that
	// vouches for half a filesystem.
	if err := image.Sync(); err != nil {
		return nil, err
	}
	if err := s.markReady(id, templateKey); err != nil {
		return nil, fmt.Errorf("record sandbox disk: %w", err)
	}
	return image, nil
}

func (s *diskStore) markReady(id, templateKey string) error {
	tmp := s.path(id, templateFile+".new")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(templateKey + "\n")
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path(id, templateFile)); err != nil {
		return err
	}
	return errors.Join(syncDir(s.path(id)), syncDir(s.cfg.DiskDir))
}

// reserve creates the image file if the volume has room for it.
//
// Images are sparse, so nothing else stops the node from promising more than it
// has. When the volume is then full, every sandbox on it gets write errors, not
// only the one that filled it.
func (s *diskStore) reserve(id string) (*os.File, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	promised, used, err := s.usage()
	if err != nil {
		return nil, fmt.Errorf("measure sandbox disks: %w", err)
	}
	free, err := s.freeBytes(s.cfg.DiskDir)
	if err != nil {
		return nil, fmt.Errorf("check free disk: %w", err)
	}
	free -= s.held
	size, keep := int64(s.cfg.OverlaySizeMiB)<<20, int64(s.cfg.DiskReserveMiB)<<20
	room := float64(free+used-keep) * s.cfg.DiskOvercommit
	if free < keep || float64(promised+size) > room {
		return nil, fmt.Errorf("%w: no room for another disk of %d MiB: %d MiB promised, %d MiB free",
			vmm.ErrNoCapacity, s.cfg.OverlaySizeMiB, promised>>20, free>>20)
	}
	image, err := os.OpenFile(s.path(id, imageFile), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := image.Truncate(size); err != nil {
		image.Close()
		return nil, err
	}
	return image, nil
}

// usage adds up what all disks may grow to, and what they occupy now.
func (s *diskStore) usage() (promised, used int64, err error) {
	entries, err := readDirIfExists(s.cfg.DiskDir)
	if err != nil {
		return 0, 0, err
	}
	for _, e := range entries {
		if !ids.ValidSandboxID(e.Name()) {
			continue
		}
		var st unix.Stat_t
		err := unix.Lstat(s.path(e.Name(), imageFile), &st)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return 0, 0, err
		}
		promised += st.Size
		used += int64(st.Blocks) * 512
	}
	return promised, used, nil
}

// lock opens the image and makes sure that nothing else uses it. A loop device
// holds on to the open file it was given, and with it to the lock, until it is
// detached. That includes devices of an earlier noded, and mounts that only a
// dying sandbox still sees. Mounting an image twice would destroy it.
func (s *diskStore) lock(id string) (*os.File, error) {
	image, err := os.OpenFile(s.path(id, imageFile), os.O_RDWR|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	for deadline := time.Now().Add(s.lockWait); ; time.Sleep(20 * time.Millisecond) {
		err := tryLock(image)
		if err == nil {
			return image, nil
		}
		if !errors.Is(err, unix.EWOULDBLOCK) || time.Now().After(deadline) {
			image.Close()
			return nil, fmt.Errorf("sandbox disk is still in use: %w", err)
		}
	}
}

func tryLock(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }

// assemble puts the template under the mounted disk.
func (s *diskStore) assemble(mnt, lower, merged string) error {
	if err := os.RemoveAll(filepath.Join(mnt, spareDir)); err != nil {
		return fmt.Errorf("free spare space: %w", err)
	}
	upper, work := filepath.Join(mnt, upperDir), filepath.Join(mnt, workDir)
	if err := makeUpper(upper, lower); err != nil {
		return fmt.Errorf("prepare sandbox disk: %w", err)
	}
	if err := os.Mkdir(work, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("prepare sandbox disk: %w", err)
	}
	if err := s.ops.mountOverlay(lower, upper, work, merged); err != nil {
		return fmt.Errorf("mount sandbox root: %w", err)
	}
	if err := restoreMountPoints(merged); err != nil {
		return fmt.Errorf("restore mount points: %w", err)
	}
	fillSpare(filepath.Join(mnt, spareDir))
	return nil
}

// makeUpper creates the guest's layer. Its owner and mode become those of the
// guest's root directory, so they are the template's.
func makeUpper(upper, lower string) error {
	if _, err := os.Lstat(upper); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var st unix.Stat_t
	if err := unix.Stat(lower, &st); err != nil {
		return err
	}
	tmp := upper + ".new"
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return err
	}
	if err := errors.Join(os.Chown(tmp, int(st.Uid), int(st.Gid)), unix.Chmod(tmp, uint32(st.Mode)&0o7777)); err != nil {
		return err
	}
	return os.Rename(tmp, upper)
}

// fillSpare takes a little space and a few inodes out of the guest's reach until
// the next start. Mounting an overlay creates files, so without this a sandbox
// that filled its disk could not start again to be cleaned up. ext4's own reserve
// does not help: overlayfs writes with noded's privileges, which may use it.
//
// If the disk is full there is less to put back; then there is less next time.
func fillSpare(dir string) {
	const files, size = 16, 64 << 10
	if os.Mkdir(dir, 0o700) != nil {
		return
	}
	for i := range files {
		f, err := os.OpenFile(filepath.Join(dir, strconv.Itoa(i)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return
		}
		err = unix.Fallocate(int(f.Fd()), 0, 0, size)
		if f.Close() != nil || err != nil {
			return
		}
	}
}

// release takes a sandbox's mounts out of noded's view. Its files stay. Whatever
// still uses them, such as a sandbox that could not be killed, keeps its own
// reference, and the loop device goes when the last one does.
func (s *diskStore) release(id string) error {
	for _, dir := range []string{mergedDir, fsDir} {
		if err := s.ops.unmount(s.path(id, dir)); err != nil {
			return fmt.Errorf("unmount sandbox disk: %w", err)
		}
	}
	return nil
}

// remove deletes a sandbox's disk with every file in it. Until nothing uses the
// image its space would not come back, so that is an error to retry.
func (s *diskStore) remove(id string) error {
	if err := s.release(id); err != nil {
		return err // and never delete through a mount
	}
	image, err := s.lock(id)
	switch {
	case err == nil:
		defer image.Close()
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	return os.RemoveAll(s.path(id))
}

func freeBytes(dir string) (int64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return int64(st.Bavail) * int64(st.Bsize), nil
}

func syncDir(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close())
}
