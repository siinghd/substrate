package firecracker

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/substrate-sh/substrate/internal/vmm"
)

// supportedLine is the only Firecracker release line this driver accepts.
//
// The jailer's arguments, the files it refuses to overwrite and the snapshot
// format all change between minor releases, so an untested line is refused and
// not merely warned about. To move it, re-check launch.go, client.go and the
// test doubles against the new sources, then run the kvm-tagged suite.
const supportedLine = "v1.18."

const (
	parentCgroup  = "substrate"
	cpuPeriodUsec = 100000

	// vmmOverheadMiB is what the VMM may use beyond guest RAM. A starting
	// point: measure it on real hardware before lowering it.
	vmmOverheadMiB = 128

	// vmmExtraPids covers the VMM's own threads on top of one per vCPU.
	vmmExtraPids = 32
)

// hostPaths are the host prerequisites, as fields so tests can point elsewhere.
type hostPaths struct{ kvm, tun, cgroup string }

var defaultHostPaths = hostPaths{kvm: "/dev/kvm", tun: "/dev/net/tun", cgroup: "/sys/fs/cgroup"}

// Ready reports whether this node can run microVMs: the host prerequisites are
// there, and both binaries are present, usable and of the supported release.
func (d *Driver) Ready(ctx context.Context) error {
	if err := d.checkHost(); err != nil {
		return err
	}
	_, _, err := d.runtimeBins(ctx)
	return err
}

// checkHost verifies everything a jailed VMM needs from the host.
func (d *Driver) checkHost() error {
	base := d.cfg.JailBaseDir
	if !filepath.IsAbs(base) {
		return fmt.Errorf("jail base dir %q must be absolute", base)
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("the firecracker driver needs root: the jailer creates device nodes and changes uid")
	}
	// Reading another process's root needs CAP_SYS_PTRACE. Without it a running
	// VMM looks like no VMM, and a second one would be started on its disk.
	if _, err := procRoot(1, d.rootLink); err != nil {
		return fmt.Errorf("cannot inspect other processes (is CAP_SYS_PTRACE missing?): %w", err)
	}
	return checkHostPaths(d.host, base)
}

func checkHostPaths(h hostPaths, jailBase string) error {
	// Opening matters: the node can exist while the kernel has no KVM.
	kvm, err := os.OpenFile(h.kvm, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("kvm is not usable: %w", err)
	}
	kvm.Close()
	if _, err := os.Stat(h.tun); err != nil {
		return fmt.Errorf("tun device: %w", err)
	}
	b, err := os.ReadFile(filepath.Join(h.cgroup, "cgroup.controllers"))
	if err != nil {
		return fmt.Errorf("cgroup v2 is not mounted at %s: %w", h.cgroup, err)
	}
	have := " " + strings.Join(strings.Fields(string(b)), " ") + " "
	for _, c := range []string{"cpu", "memory", "pids"} {
		if !strings.Contains(have, " "+c+" ") {
			return fmt.Errorf("cgroup controller %q is not available; VMMs would run without limits", c)
		}
	}
	if err := os.MkdirAll(jailBase, 0o700); err != nil {
		return fmt.Errorf("jail base dir: %w", err)
	}
	var st unix.Statfs_t
	if err := unix.Statfs(jailBase, &st); err != nil {
		return fmt.Errorf("jail base dir: %w", err)
	}
	if st.Flags&(unix.ST_NODEV|unix.ST_NOEXEC) != 0 {
		return fmt.Errorf("jail base dir %s is on a nodev or noexec mount; the jail needs /dev/kvm and an executable", jailBase)
	}
	return nil
}

// runtimeBins returns the verified Firecracker and jailer binaries.
//
// Every start goes through it, so an unsupported pair is refused even if nobody
// called Ready. The result is cached until either file changes.
func (d *Driver) runtimeBins(ctx context.Context) (fcBin, jailerBin string, err error) {
	fcBin, fcInfo, err := findBin(d.cfg.FirecrackerBin)
	if err != nil {
		return "", "", fmt.Errorf("firecracker binary: %w", err)
	}
	jailerBin, jInfo, err := findBin(d.cfg.JailerBin)
	if err != nil {
		return "", "", fmt.Errorf("jailer binary: %w", err)
	}
	// The jailer resolves symlinks before taking the name, as findBin does.
	if filepath.Base(fcBin) != execName {
		return "", "", fmt.Errorf("firecracker binary resolves to %s; its file name must be %q, because the jailer names every sandbox's directory after it", fcBin, execName)
	}

	d.binsMu.Lock()
	defer d.binsMu.Unlock()
	if sameBuild(d.checkedFC, fcInfo) && sameBuild(d.checkedJailer, jInfo) {
		return fcBin, jailerBin, nil
	}
	fcVer, err := binVersion(ctx, fcBin, "Firecracker")
	if err != nil {
		return "", "", err
	}
	jVer, err := binVersion(ctx, jailerBin, "Jailer")
	if err != nil {
		return "", "", err
	}
	if !strings.HasPrefix(fcVer, supportedLine) {
		return "", "", fmt.Errorf("firecracker %s is not supported; install a %sx release", fcVer, supportedLine)
	}
	if fcVer != jVer {
		return "", "", fmt.Errorf("firecracker %s and jailer %s must come from the same release", fcVer, jVer)
	}
	d.checkedFC, d.checkedJailer = fcInfo, jInfo
	return fcBin, jailerBin, nil
}

func sameBuild(a, b os.FileInfo) bool {
	return a != nil && os.SameFile(a, b) && a.ModTime().Equal(b.ModTime()) && a.Size() == b.Size()
}

func findBin(name string) (string, os.FileInfo, error) {
	p, err := exec.LookPath(name)
	if err != nil {
		return "", nil, err
	}
	if p, err = filepath.EvalSymlinks(p); err != nil {
		return "", nil, err
	}
	if p, err = filepath.Abs(p); err != nil {
		return "", nil, err
	}
	fi, err := os.Stat(p)
	return p, fi, err
}

// binVersion runs `<bin> --version`, whose first line is "<name> v<semver>".
func binVersion(ctx context.Context, bin, name string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--version")
	cmd.Env = cleanEnv()
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s --version: %w", bin, err)
	}
	first, _, _ := strings.Cut(string(out), "\n")
	ver, ok := strings.CutPrefix(strings.TrimSpace(first), name+" ")
	if !ok || !strings.HasPrefix(ver, "v") {
		return "", fmt.Errorf("%s --version printed %q, not a %s version", bin, truncateLog(out), name)
	}
	return ver, nil
}

func cleanEnv() []string {
	return []string{"PATH=/usr/local/bin:/usr/bin:/bin"}
}

// jailerArgs builds the jailer command line. Everything after "--" goes to
// Firecracker; the jailer adds --id itself.
func jailerArgs(j jailDirs, fcBin, netns string, uid, gid uint32, memMiB, vcpus int, diskBytes int64) []string {
	// A VMM writes two large files, its disk and the memory image taken on
	// pause, and neither can legitimately grow past its current size.
	fsize := max(diskBytes, int64(memMiB)<<20)
	args := []string{
		"--id", j.jailID(),
		"--exec-file", fcBin,
		"--uid", strconv.FormatUint(uint64(uid), 10),
		"--gid", strconv.FormatUint(uint64(gid), 10),
		"--chroot-base-dir", j.chrootBase(),
		"--daemonize",
		"--cgroup-version", "2",
		"--parent-cgroup", parentCgroup,
		"--cgroup", fmt.Sprintf("memory.max=%d", int64(memMiB+vmmOverheadMiB)<<20),
		"--cgroup", fmt.Sprintf("cpu.max=%d %d", vcpus*cpuPeriodUsec, cpuPeriodUsec),
		"--cgroup", fmt.Sprintf("pids.max=%d", vcpus+vmmExtraPids),
		"--resource-limit", fmt.Sprintf("fsize=%d", fsize),
	}
	if netns != "" {
		args = append(args, "--netns", netns)
	}
	return append(args, "--", "--api-sock", fcAPISockInChroot, "--log-path", fcLogInChroot)
}

func (d *Driver) netnsPath(n *vmm.NetInfo) string {
	switch {
	case n == nil:
		return ""
	case n.NSPath != "":
		return n.NSPath
	default:
		return filepath.Join(d.cfg.NetnsDir, n.NSName)
	}
}

// launched is a running Firecracker process that no machine owns yet.
type launched struct {
	j    jailDirs
	proc *vmmProc
	cli  *Client
}

// abandon stops a VMM whose start failed part way. The jailer daemonizes, so
// simply returning the error would leave it running with nothing tracking it.
func (l *launched) abandon(sess *vmm.GuestSession, cause error) error {
	if sess != nil {
		sess.Close()
	}
	l.cli.Close()
	if err := l.proc.kill(); err != nil {
		l.proc.release()
		return errors.Join(cause, err)
	}
	return cause
}

// launch prepares the jail, lets stage put this start's files in place, and
// starts Firecracker. On error nothing is left running.
func (d *Driver) launch(ctx context.Context, j jailDirs, spec vmm.Spec, stage func(r *os.Root, uid, gid uint32) error) (*launched, error) {
	if spec.Template.MemMiB <= 0 || spec.Template.VCPUs <= 0 {
		return nil, fmt.Errorf("invalid size: %d MiB, %d vcpus", spec.Template.MemMiB, spec.Template.VCPUs)
	}
	if err := d.hostCheck(); err != nil {
		return nil, err
	}
	fcBin, jailerBin, err := d.runtimeBins(ctx)
	if err != nil {
		return nil, err
	}
	// Before any file is touched: a VMM that outlived a previous noded may
	// still be writing this disk.
	if err := d.killJail(j); err != nil {
		return nil, fmt.Errorf("a previous vmm for %s could not be stopped: %w", j.id, err)
	}
	if err := os.MkdirAll(j.root(), 0o700); err != nil {
		return nil, err
	}
	uid, gid, err := d.uidFor(j)
	if err != nil {
		return nil, err
	}
	r, err := j.openRoot()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	if err := resetChroot(r); err != nil {
		return nil, err
	}
	for _, dir := range []string{fcFsInChroot, fcSnapshotsInChroot} {
		if err := d.ensureVMMDir(r, dir, uid, gid); err != nil {
			return nil, err
		}
	}
	if err := stage(r, uid, gid); err != nil {
		return nil, err
	}
	disk, err := r.Stat(inRoot(fcDiskInChroot))
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, jailerBin, jailerArgs(j, fcBin, d.netnsPath(spec.Net),
		uid, gid, spec.Template.MemMiB, spec.Template.VCPUs, disk.Size())...)
	cmd.Env = cleanEnv()
	// Without this, Wait would block on a daemon that kept the output pipe open.
	cmd.WaitDelay = 5 * time.Second
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, errors.Join(fmt.Errorf("jailer: %w: %s", err, truncateLog(out)), d.killJail(j))
	}

	proc, err := d.waitVMM(ctx, j, r)
	if err != nil {
		return nil, errors.Join(err, d.killJail(j))
	}
	l := &launched{j: j, proc: proc, cli: NewClient(dialInJail(j, fcAPISockInChroot))}
	if err := l.cli.WaitReady(ctx, 10*time.Second, func() bool { return !proc.exited() }); err != nil {
		return nil, l.abandon(nil, fmt.Errorf("%w: %s", err, logTail(r)))
	}
	return l, nil
}

// waitVMM finds the process the jailer started. The jailer's parent exits before
// its grandchild has written the pidfile, so the file has to be waited for.
func (d *Driver) waitVMM(ctx context.Context, j jailDirs, r *os.Root) (*vmmProc, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for {
		if pid := readPidFile(r); pid > 0 {
			p, err := openVMMProc(pid, d.rootLink, j.root())
			if err == nil {
				return p, nil
			}
			if errors.Is(err, errProcGone) {
				return nil, fmt.Errorf("firecracker exited at startup: %s", logTail(r))
			}
			return nil, fmt.Errorf("vmm process: %w", err)
		}
		if !sleepCtx(ctx, 2*time.Millisecond) {
			return nil, fmt.Errorf("the jailer never recorded a vmm pid: %w", ctx.Err())
		}
	}
}

// readPidFile returns the pid the jailer recorded, or 0. The content is only a
// hint: the VMM can rewrite it, so openVMMProc verifies the process.
func readPidFile(r *os.Root) int {
	f, err := openRegular(r, fcPidFileInChroot)
	if err != nil {
		return 0
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 32))
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n <= 1 {
		return 0
	}
	return n
}

// logTail returns the end of Firecracker's log, usually the only place that says
// why a start failed.
func logTail(r *os.Root) string {
	f, err := openRegular(r, fcLogInChroot)
	if err != nil {
		return "no firecracker log"
	}
	defer f.Close()
	const tail = 300
	if fi, err := f.Stat(); err == nil && fi.Size() > tail {
		if _, err := f.Seek(-tail, io.SeekEnd); err != nil {
			return "unreadable firecracker log"
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, tail))
	if err != nil {
		return "unreadable firecracker log"
	}
	return strings.TrimSpace(string(b))
}

// removeCgroup deletes the sandbox's cgroup. The kernel can report a cgroup busy
// for a moment after its last process has exited.
func (d *Driver) removeCgroup(ctx context.Context, j jailDirs) error {
	dir := filepath.Join(d.host.cgroup, parentCgroup, j.jailID())
	for i := 0; ; i++ {
		err := unix.Rmdir(dir)
		if err == nil || errors.Is(err, unix.ENOENT) {
			return nil
		}
		if !errors.Is(err, unix.EBUSY) || i >= 50 || !sleepCtx(ctx, 20*time.Millisecond) {
			return fmt.Errorf("remove cgroup %s: %w", dir, err)
		}
	}
}
