package firecracker

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

var (
	errProcGone  = errors.New("process has exited")
	errProcOther = errors.New("process does not belong to this jail")
)

// killWait bounds how long a SIGKILLed VMM may take to exit. It normally takes
// milliseconds; longer means it is stuck in the kernel and still holds its disk
// and tap, so nothing may be started in its place.
const killWait = 5 * time.Second

// vmmProc is a verified handle on one VMM process.
//
// It holds a pidfd, which names the process itself. A pid is only a number that
// the kernel hands to somebody else after the VMM exits, and noded runs as root,
// so signalling a stale one could kill another tenant's VMM or a host daemon.
type vmmProc struct {
	pid int

	mu   sync.Mutex
	fd   int
	gone bool
}

// openVMMProc returns a handle on pid if, and only if, it is confined to
// jailRoot.
//
// Identity is the inode of the process's root directory. The link text cannot be
// used: the jailer enters its own mount namespace and calls pivot_root, so from
// the host /proc/PID/root reads as "/" for every jailed VMM. The executable name
// is deliberately not checked either. The VMM owns its chroot, so a compromised
// one could rename its binary and become unkillable, and anything running inside
// this jail is ours to stop whatever it is called.
func openVMMProc(pid int, link, jailRoot string) (*vmmProc, error) {
	jail, err := os.Stat(jailRoot)
	if err != nil {
		return nil, fmt.Errorf("stat jail root: %w", err)
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if errors.Is(err, unix.ESRCH) || errors.Is(err, unix.EINVAL) {
		return nil, errProcGone
	}
	if err != nil {
		return nil, fmt.Errorf("pidfd_open %d: %w", pid, err)
	}
	p := &vmmProc{pid: pid, fd: fd}
	root, err := procRoot(pid, link)
	if p.exited() || errors.Is(err, os.ErrNotExist) {
		// Checked after reading /proc: if the pidfd's process is still running
		// now, then it is the one /proc just described and not a reused pid.
		// Having no root left at all means it is in the middle of exiting.
		p.release()
		return nil, errProcGone
	}
	if err != nil {
		p.release()
		return nil, fmt.Errorf("identify pid %d: %w", pid, err)
	}
	if !os.SameFile(root, jail) {
		p.release()
		return nil, errProcOther
	}
	return p, nil
}

// procRoot stats the directory behind /proc/PID/<link>. The trailing slash makes
// the kernel cross into the process's own mount namespace.
//
// The entry disappears when the main thread exits, even if other threads carry
// on, so those are asked next: a compromised VMM must not be able to hide by
// ending its main thread.
func procRoot(pid int, link string) (os.FileInfo, error) {
	dir := "/proc/" + strconv.Itoa(pid)
	fi, err := os.Stat(dir + "/" + link + "/")
	if !errors.Is(err, os.ErrNotExist) {
		return fi, err
	}
	threads, _ := os.ReadDir(dir + "/task") // fails only if the process is gone
	for _, t := range threads {
		if fi, terr := os.Stat(dir + "/task/" + t.Name() + "/" + link + "/"); terr == nil {
			return fi, nil
		}
	}
	return nil, err
}

// exited reports whether the process has ended.
func (p *vmmProc) exited() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.waitLocked(0)
}

// kill sends SIGKILL and waits for the exit, so that the disk, tap and sockets
// are really free when it returns nil.
func (p *vmmProc) kill() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.gone {
		return nil
	}
	err := unix.PidfdSendSignal(p.fd, unix.SIGKILL, nil, 0)
	if err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("kill vmm pid %d: %w", p.pid, err)
	}
	if !p.waitLocked(killWait) {
		return fmt.Errorf("vmm pid %d is still running %s after SIGKILL", p.pid, killWait)
	}
	return nil
}

// waitLocked waits up to timeout for the exit. Callers hold p.mu.
func (p *vmmProc) waitLocked(timeout time.Duration) bool {
	if p.gone {
		return true
	}
	deadline := time.Now().Add(timeout)
	for {
		fds := []unix.PollFd{{Fd: int32(p.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, int(max(time.Until(deadline), 0).Milliseconds()))
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || n == 0 {
			return false
		}
		unix.Close(p.fd)
		p.gone = true
		return true
	}
}

// release drops the handle without touching the process.
func (p *vmmProc) release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.gone {
		unix.Close(p.fd)
		p.gone = true
	}
}

// findJailProcs returns every process confined to jailRoot. It scans /proc
// instead of trusting the pidfile, which lives in a directory the VMM can write.
func findJailProcs(link, jailRoot string) ([]*vmmProc, error) {
	jail, err := os.Stat(jailRoot)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat jail root: %w", err)
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("scan processes: %w", err)
	}
	var found []*vmmProc
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 1 {
			continue
		}
		root, err := procRoot(pid, link)
		if err != nil || !os.SameFile(root, jail) {
			// Unreadable means exited, or not ours. checkHost refuses to run
			// without the privilege to read every process.
			continue
		}
		p, err := openVMMProc(pid, link, jailRoot)
		if errors.Is(err, errProcGone) || errors.Is(err, errProcOther) {
			continue
		}
		if err != nil {
			for _, q := range found {
				q.release()
			}
			return nil, err
		}
		found = append(found, p)
	}
	return found, nil
}

// killJail stops every process in the sandbox's jail and returns nil only when
// none is left. Callers must not touch or reuse the jail on error: two VMMs on
// one ext4 image destroy it.
func (d *Driver) killJail(j jailDirs) error {
	// More than one pass, because a jailer caught between its two forks can
	// leave a child behind the first scan did not see.
	for range 5 {
		procs, err := findJailProcs(d.rootLink, j.root())
		if err != nil {
			return err
		}
		if len(procs) == 0 {
			return nil
		}
		var errs []error
		for _, p := range procs {
			d.log.Warn("stopping a leftover vmm", "sandbox", j.id, "pid", p.pid)
			if err := p.kill(); err != nil {
				errs = append(errs, err)
				p.release()
			}
		}
		if len(errs) > 0 {
			return errors.Join(errs...)
		}
	}
	return fmt.Errorf("processes keep appearing in jail %s", filepath.Base(j.tree()))
}
