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
	"time"

	"golang.org/x/sys/unix"
)

const (
	mkfsBin = "mkfs.ext4"
	fsckBin = "e2fsck"

	// The host never runs a guest's setuid program or opens its device nodes, and
	// these make sure of it. Inside the sandbox nothing changes: gVisor keeps the
	// mode bits, and noNewPrivileges already ignores them. noexec is not possible,
	// because gVisor maps the guest's programs from these files.
	diskMountFlags = unix.MS_NOSUID | unix.MS_NODEV

	// errors=remount-ro: a damaged image must never be able to panic the host,
	// which its superblock could otherwise ask for. discard: deleting files in a
	// sandbox gives the space back to the node. noinit_itable: do not write zeros
	// into tables that a sparse file already reads as zero.
	ext4Options = "errors=remount-ro,discard,noinit_itable"

	// redirect_dir: without it, renaming a directory that came with the image
	// fails with EXDEV, which package managers do not expect. The others are
	// pinned so that a host's defaults cannot change the format of a disk.
	overlayFeatures = "redirect_dir=on,metacopy=off,index=off"

	// diskToolTimeout is long because a repair must not be cut short.
	diskToolTimeout = 5 * time.Minute
)

// hostDisks is the real diskOps.
type hostDisks struct{}

func (hostDisks) check() error {
	var errs []error
	for _, tool := range []string{mkfsBin, fsckBin} {
		if _, err := exec.LookPath(tool); err != nil {
			errs = append(errs, fmt.Errorf("%w (install e2fsprogs)", err))
		}
	}
	if err := checkLoop(); err != nil {
		errs = append(errs, err)
	}
	for _, name := range []string{"ext4", "overlay"} {
		// Loads the module if need be, and mounts nothing.
		fd, err := unix.Fsopen(name, unix.FSOPEN_CLOEXEC)
		if err != nil {
			errs = append(errs, fmt.Errorf("filesystem %s is not available: %w", name, err))
			continue
		}
		unix.Close(fd)
	}
	return errors.Join(errs...)
}

func checkLoop() error {
	var uts unix.Utsname
	if err := unix.Uname(&uts); err != nil {
		return err
	}
	if release := unix.ByteSliceToString(uts.Release[:]); !hasLoopConfigure(release) {
		return fmt.Errorf("sandbox disks need Linux 5.8 or later, this is %s", release)
	}
	ctl, err := os.OpenFile("/dev/loop-control", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("loop devices are not available: %w", err)
	}
	return ctl.Close()
}

func hasLoopConfigure(release string) bool {
	var major, minor int
	if _, err := fmt.Sscanf(release, "%d.%d", &major, &minor); err != nil {
		return false
	}
	return major > 5 || major == 5 && minor >= 8
}

func (hostDisks) mkfs(ctx context.Context, image string, sizeMiB int) error {
	_, err := diskTool(ctx, mkfsBin, "-q", "-F",
		// Many small files are normal here: a node_modules directory runs out of
		// the default's inodes long before its space.
		"-b", "4096", "-i", "8192",
		// The journal keeps the filesystem consistent when the host crashes. The
		// default size would cost a 2 GiB disk 64 MiB.
		"-J", "size="+strconv.Itoa(min(16, max(4, sizeMiB/32))),
		"-m", "0", // see fillSpare
		image)
	return err
}

func (hostDisks) fsck(ctx context.Context, image string) error {
	code, err := diskTool(ctx, fsckBin, "-p", image)
	if code > 0 && code < 4 { // everything it found is corrected
		return nil
	}
	return err
}

// diskTool runs a program of e2fsprogs. The exit code is -1 if it did not end by
// itself.
func diskTool(ctx context.Context, name string, args ...string) (code int, err error) {
	ctx, cancel := context.WithTimeout(ctx, diskToolTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err == nil {
		return 0, nil
	}
	code = -1
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		code = exit.ExitCode()
	}
	return code, fmt.Errorf("%s: %w: %s", name, err, truncate(out))
}

func (hostDisks) mountImage(image *os.File, dir string) error {
	dev, err := attachLoop(image)
	if err != nil {
		return err
	}
	// From here on only the mount keeps the device; without one it goes at once.
	defer dev.Close()
	if err := limitUnwritten(dev.Name()); err != nil {
		return err
	}
	if err := unix.Mount(dev.Name(), dir, "ext4", diskMountFlags, ext4Options); err != nil {
		return fmt.Errorf("mount %s: %w", dev.Name(), err)
	}
	return nil
}

// limitUnwritten makes whoever writes to a loop device wait for it earlier. Files
// that wait to be written count as memory of the sandbox. Usually the kernel lets a
// writer go on while the whole machine has room for more, and newer ones (seen with
// 7.0) then kill a sandbox that writes faster than the disk. With strict_limit the
// share of this one device counts.
//
// A memory.high below memory.max helps too, but makes a sandbox that really runs out
// of memory crawl for a minute before it ends.
//
// The setting stays with the device when something else uses it next. That costs the
// next user some caching at most.
func limitUnwritten(dev string) error {
	err := writeExisting(filepath.Join("/sys/block", filepath.Base(dev), "bdi", "strict_limit"), "1")
	if errors.Is(err, os.ErrNotExist) { // before Linux 6.2
		return nil
	}
	if err != nil {
		return fmt.Errorf("limit unwritten data of %s: %w", dev, err)
	}
	return nil
}

// attachLoop connects an image to a free loop device, which disconnects itself
// after its last user.
//
// The device bypasses the page cache of the image. That cache would hold everything
// the sandbox's own file cache holds a second time, and count against the sandbox's
// memory: newer kernels (seen with 7.0) then kill a sandbox that writes faster than
// the disk, because the loop driver may not wait for the disk to free that memory.
// Where the host's filesystem has no direct I/O the kernel silently uses the cache.
func attachLoop(image *os.File) (*os.File, error) {
	ctl, err := os.OpenFile("/dev/loop-control", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	defer ctl.Close()
	for range 100 {
		n, err := unix.IoctlRetInt(int(ctl.Fd()), unix.LOOP_CTL_GET_FREE)
		if err != nil {
			return nil, fmt.Errorf("find a free loop device: %w", err)
		}
		dev, err := os.OpenFile(fmt.Sprintf("/dev/loop%d", n), os.O_RDWR, 0)
		if err != nil {
			return nil, err
		}
		err = unix.IoctlLoopConfigure(int(dev.Fd()), &unix.LoopConfig{
			Fd: uint32(image.Fd()),
			// Direct I/O must be aligned to the sectors of the disk below, which are
			// 512 or 4096 bytes. The filesystem in the image has blocks of 4096.
			Size: 4096,
			Info: unix.LoopInfo64{Flags: unix.LO_FLAGS_AUTOCLEAR | unix.LO_FLAGS_DIRECT_IO},
		})
		if err == nil {
			return dev, nil
		}
		dev.Close()
		if !errors.Is(err, unix.EBUSY) { // someone else took it first
			return nil, fmt.Errorf("attach %s: %w", dev.Name(), err)
		}
	}
	return nil, errors.New("no loop device stayed free long enough")
}

func (hostDisks) mountOverlay(lower, upper, work, dir string) error {
	for _, p := range []string{lower, upper, work} {
		if err := checkOverlayPath(p); err != nil {
			return err
		}
	}
	opts := "lowerdir=" + lower + ",upperdir=" + upper + ",workdir=" + work + "," + overlayFeatures
	return unix.Mount("substrate", dir, "overlay", diskMountFlags, opts)
}

// checkOverlayPath refuses paths that would be read as further options or layers.
func checkOverlayPath(path string) error {
	if strings.ContainsAny(path, `,:\`) {
		return fmt.Errorf("path %q contains a character that overlayfs options cannot hold", path)
	}
	return nil
}

func (hostDisks) unmount(dir string) error { return unmountAll(dir) }
