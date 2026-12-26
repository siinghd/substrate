package gvisor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// sockMountOpts bounds what a guest can write through /sock. The directory is
// a writable bind of a host path, and runsc's overlay cap covers only the root
// mount, so without this a guest could fill the host's /run. It has to hold
// one socket and one short-lived token.
const sockMountOpts = "size=64k,nr_inodes=16,mode=0700"

func mountSockTmpfs(dir string) error {
	return unix.Mount("substrate-sock", dir, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, sockMountOpts)
}

// unmountAll removes every mount stacked on dir. Not being mounted is fine.
func unmountAll(dir string) error {
	for {
		err := unix.Unmount(dir, unix.MNT_DETACH|unix.UMOUNT_NOFOLLOW)
		switch {
		case err == nil:
			continue
		case errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENOENT):
			return nil
		default:
			return err
		}
	}
}

func (d *Driver) sockPath(sandboxID string) string {
	return filepath.Join(d.cfg.SockDir, sandboxID)
}

// newSockDir gives the sandbox an empty, private socket directory.
//
// The guest is root in its own sandbox and can write here, so anything left by
// a previous run is hostile: a symlink planted at the token's name would
// redirect our root-owned write anywhere on the host. Hence remove first, and
// Mkdir rather than MkdirAll so a directory that survived is an error. The
// caller must already have stopped the previous container.
func (d *Driver) newSockDir(sandboxID string) (string, error) {
	// 0700: whoever can connect to the socket IS the guest agent.
	if err := os.MkdirAll(d.cfg.SockDir, 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(d.cfg.SockDir, 0o700); err != nil { // may predate us with a wider mode
		return "", err
	}
	if err := d.removeSockDir(sandboxID); err != nil {
		return "", err
	}
	dir := d.sockPath(sandboxID)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	if err := d.mountSock(dir); err != nil {
		return "", errors.Join(fmt.Errorf("mount agent socket tmpfs: %w", err), os.Remove(dir))
	}
	return dir, nil
}

func (d *Driver) removeSockDir(sandboxID string) error {
	dir := d.sockPath(sandboxID)
	if err := d.unmountSock(dir); err != nil {
		return fmt.Errorf("unmount agent socket dir: %w", err)
	}
	return os.RemoveAll(dir)
}

// writeToken creates the agent's credential. O_EXCL and O_NOFOLLOW mean a file
// or link already at that name fails the create instead of being written through.
func writeToken(path, token string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(token)
	return errors.Join(werr, f.Close())
}
