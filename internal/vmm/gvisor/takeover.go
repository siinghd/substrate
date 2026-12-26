package gvisor

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Sandboxes outlive a noded that crashes, and their agents keep dialling. The next
// noded takes them over with what is recorded here.

// recoverParallelism bounds how many survivors are worked on at once. Waiting for
// their agents does not count: guests decide how long that takes, and sandboxes
// that wait in turn would add it up.
const recoverParallelism = 16

// recovery is what the take-overs of one Recover have in common.
type recovery struct {
	// current names the configured runsc if sandboxes may not run on another one.
	// Empty means that they may, or that it could not be found out.
	current string
	swap    bool
	end     time.Time // no take-over goes on after it
	slots   chan struct{}
}

// work runs f when there is a free place. Places are given in the order they are
// asked for, so every sandbox gets its socket before the slower steps begin.
func (r *recovery) work(f func() error) error {
	r.slots <- struct{}{}
	defer func() { <-r.slots }()
	return f()
}

// liveRecord is what the host has to know about a running sandbox to take it over.
// It exists only while the sandbox runs, in a directory that no guest can see.
type liveRecord struct {
	versions
	// Token recognises the agent. Its file is long gone.
	Token string `json:"token"`
	// BootID, the pid and its start time together name one process for good.
	BootID      string `json:"boot_id"`
	SentryPID   int    `json:"sentry_pid"`
	SentryStart uint64 `json:"sentry_start"`
	// SockDev and SockIno identify the root of the sandbox's socket tmpfs.
	SockDev uint64 `json:"sock_dev"`
	SockIno uint64 `json:"sock_ino"`

	MemoryBytes int64 `json:"memory_bytes"`
	CPUQuotaUS  int64 `json:"cpu_quota_us"`
	PIDs        int64 `json:"pids"`
}

func (r liveRecord) limits() limits {
	return limits{memoryBytes: r.MemoryBytes, cpuQuotaUS: r.CPUQuotaUS, pids: r.PIDs}
}

func (d *Driver) liveDir() string           { return filepath.Join(d.cfg.BundleDir, "live") }
func (d *Driver) livePath(id string) string { return filepath.Join(d.liveDir(), id) }

func bootID() (string, error) { return readTrim("/proc/sys/kernel/random/boot_id") }

// recordLive makes a machine one that a later noded can take over.
func (d *Driver) recordLive(m *machine, sockDir string, v versions, lim limits) error {
	if m.sentry.startTime == 0 {
		return errors.New("its process is not known")
	}
	boot, err := bootID()
	if err != nil {
		return err
	}
	var st unix.Stat_t
	if err := unix.Lstat(sockDir, &st); err != nil {
		return err
	}
	return writeRecord(d.livePath(m.id), liveRecord{
		versions: v, Token: m.token,
		BootID: boot, SentryPID: m.sentry.pid, SentryStart: m.sentry.startTime,
		SockDev: st.Dev, SockIno: st.Ino,
		MemoryBytes: lim.memoryBytes, CPUQuotaUS: lim.cpuQuotaUS, PIDs: lim.pids,
	})
}

func (d *Driver) forgetLive(id string) error {
	if err := os.Remove(d.livePath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (d *Driver) readLive(id string) (rec liveRecord, err error) {
	if err := readRecord(d.livePath(id), &rec); err != nil {
		return rec, err
	}
	// An empty token would let any guest process pass for the agent.
	if raw, err := hex.DecodeString(rec.Token); err != nil || len(raw) != agentTokenBytes {
		return rec, errors.New("its record has no valid agent token")
	}
	boot, err := bootID()
	if err != nil {
		return rec, err
	}
	if rec.BootID != boot {
		return rec, errors.New("its record is from before the host was restarted")
	}
	return rec, nil
}

// adopt takes over a sandbox that the previous noded left running. After an error
// the sandbox is awake or on its way out; the caller decides whether to stop it.
func (d *Driver) adopt(ctx context.Context, id string, r *recovery) (_ *machine, err error) {
	var (
		rec liveRecord
		ln  *net.UnixListener
	)
	err = r.work(func() (err error) {
		rec, ln, err = d.reopen(id, r)
		return err
	})
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			ln.Close()
		}
	}()
	if err := r.work(func() error { return d.wake(ctx, containerID(id), r.end) }); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	wait := min(d.adoptWait, time.Until(r.end))
	sess, _, err := acceptAgent(ln, rec.Token, wait, "sandbox_adopt", true)
	if err != nil {
		return nil, fmt.Errorf("guest agent did not connect: %w", err)
	}
	if !stop() {
		sess.Close()
		return nil, ctx.Err()
	}
	m := &machine{
		id: id, cid: containerID(id), sess: sess, drv: d,
		bundle: d.bundlePath(id), done: make(chan struct{}),
		sentry: sentry{pid: rec.SentryPID, startTime: rec.SentryStart}, ln: ln, token: rec.Token, versions: rec.versions, limits: rec.limits(),
	}
	m.touch()
	d.track(id, m)
	go m.supervise()
	return m, nil
}

// reopen checks that a sandbox may run on and gives its agent a socket to find.
func (d *Driver) reopen(id string, r *recovery) (rec liveRecord, ln *net.UnixListener, err error) {
	if rec, err = d.readLive(id); err != nil {
		return rec, nil, err
	}
	s := sentry{pid: rec.SentryPID, startTime: rec.SentryStart}
	if s.liveness() != running {
		return rec, nil, errors.New("its process has ended")
	}
	if r.current != "" && rec.Runsc != r.current {
		return rec, nil, errors.New("it runs on another version of runsc")
	}
	lim := rec.limits()
	if err := d.cg.limitCPU(id, lim); err != nil {
		return rec, nil, err
	}
	if err := d.cg.verify(id, lim, r.swap); err != nil {
		return rec, nil, err
	}
	// The previous noded may have died before it let go of the disk; see start.
	if err := d.disks.release(id); err != nil {
		return rec, nil, err
	}
	if ln, err = d.listenAgain(id, rec); err != nil {
		return rec, nil, fmt.Errorf("listen for guest agent: %w", err)
	}
	return rec, ln, nil
}

// wake lets a sandbox run on that was frozen for a pause when noded died. Once end
// has passed it fails, and the caller stops the sandbox.
func (d *Driver) wake(ctx context.Context, cid string, end time.Time) error {
	// Not even a noded that is told to stop meanwhile leaves one frozen: without a
	// running agent it would stay for ever.
	ctx, cancel := context.WithDeadline(context.WithoutCancel(ctx), end)
	defer cancel()
	st, err := d.state(ctx, cid)
	if err != nil {
		return err
	}
	switch st.Status {
	case "running":
		return nil
	case "paused":
		return d.resume(ctx, cid)
	default:
		return fmt.Errorf("runsc says it is %q", st.Status)
	}
}

// listenAgain puts a new agent socket where the sandbox sees it, in place of the
// one that ended with the previous noded.
//
// The guest is root in there and may be changing the directory at this moment. So
// everything goes through a descriptor of the directory, and nothing it contains
// is followed: Root.RemoveAll deletes a link itself, bind refuses a name that
// exists, and the socket gets its mode before it gets its name.
func (d *Driver) listenAgain(id string, rec liveRecord) (*net.UnixListener, error) {
	dir, err := d.openSock(id, rec.SockDev)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil {
		return nil, err
	}
	if st.Dev != rec.SockDev || st.Ino != rec.SockIno {
		return nil, errors.New("the directory found is not the sandbox's own")
	}
	// Short whatever the directory's real path is, which may not even exist here.
	inDir := fmt.Sprintf("/proc/self/fd/%d", dir.Fd())
	root, err := os.OpenRoot(inDir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var cerr error
		err := c.Control(func(fd uintptr) { cerr = unix.Fchmod(int(fd), 0o600) })
		return errors.Join(err, cerr)
	}}
	for range 10 { // the guest may put something back at once
		if err = root.RemoveAll(agentSock); err != nil {
			continue
		}
		var ln net.Listener
		if ln, err = lc.Listen(context.Background(), "unix", filepath.Join(inDir, agentSock)); err == nil {
			ul := ln.(*net.UnixListener)
			// By then the path would name whatever has the descriptor's number.
			ul.SetUnlinkOnClose(false)
			return ul, nil
		}
	}
	return nil, err
}

// openSandboxSock opens the socket directory of a running sandbox: the root of the
// tmpfs with device number dev.
//
// It cannot be opened below SockDir. Under systemd noded has a mount namespace of
// its own, so that mount ended with the previous noded, and only the sandbox still
// has it. One of its processes, the gofer, leads there.
func (d *Driver) openSandboxSock(id string, dev uint64) (*os.File, error) {
	procs, err := readTrim(filepath.Join(d.cg.leaf(id), "cgroup.procs"))
	if err != nil {
		return nil, err
	}
	for _, f := range strings.Fields(procs) {
		pid, err := strconv.Atoi(f)
		if err != nil {
			return nil, err
		}
		if dir, err := openMountOf(pid, dev); err == nil {
			return dir, nil
		}
	}
	return nil, errors.New("no process of the sandbox has its socket directory")
}

// openMountOf opens the root of filesystem dev the way process pid sees it.
func openMountOf(pid int, dev uint64) (*os.File, error) {
	mounts, err := os.Open(fmt.Sprintf("/proc/%d/mountinfo", pid))
	if err != nil {
		return nil, err
	}
	defer mounts.Close()
	want, where := fmt.Sprintf("%d:%d", unix.Major(dev), unix.Minor(dev)), ""
	for sc := bufio.NewScanner(mounts); sc.Scan(); {
		// ID PARENT MAJOR:MINOR ROOT MOUNTPOINT ...
		if f := strings.Fields(sc.Text()); len(f) > 4 && f[2] == want && f[3] == "/" {
			where = f[4]
		}
	}
	if where == "" {
		return nil, os.ErrNotExist
	}
	root, err := unix.Open(fmt.Sprintf("/proc/%d/root", pid), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(root)
	// Its root is the guest's filesystem, so no links.
	fd, err := unix.Openat2(root, where, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), where), nil
}
