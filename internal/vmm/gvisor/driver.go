// Package gvisor implements the tier-`kernel` isolation driver (plan §2.2,
// Phase 3): sandboxes run inside a gVisor sandbox (runsc), which interposes a
// userspace kernel between guest code and the host.
//
// It exists because a large class of cheap servers has no /dev/kvm — every
// nested VPS, most shared cloud instances — and on those the only other option
// was the `process` tier, which is not an isolation boundary at all: code there
// runs as the node agent's own uid, so on a box where that user has sudo it is
// one command from host root. gVisor's systrap platform needs no KVM, so this
// tier makes those machines usable for untrusted code.
//
// It is a WEAKER boundary than tier-`hv` and is labelled as such: gVisor is a
// userspace kernel, so the host kernel remains reachable through a filtered
// syscall surface. The tier is never substituted silently — a caller asking for
// `hv` on a node running this driver is refused (see handleCreateSandbox).
//
// The guest agent is the same `substrate-shim` speaking the same SGP/1 protocol
// as every other tier; only the containment around it differs. The shim is
// bind-mounted read-only into the sandbox and reached over a unix socket in a
// directory shared with the host, which keeps the protocol, exec, fs and ports
// paths identical across tiers.
package gvisor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/proto"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// Config wires the driver to its binaries and state.
type Config struct {
	// RunscBin is the gVisor runtime. Defaults to "runsc" on PATH.
	RunscBin string
	// ShimBin is the static substrate-shim, bind-mounted read-only into each
	// sandbox. It is NOT copied: see the mount in writeOCIConfig.
	ShimBin string
	// TemplateDir holds node-prepared, SHARED, read-only template rootfs
	// trees. One per distinct template, not one per sandbox.
	TemplateDir string
	// DiskDir holds one disk per sandbox, with everything its guest wrote.
	DiskDir string
	// OverlaySizeMiB is the size of a new disk, which caps how much a single
	// sandbox may write. Existing disks keep the size they were made with.
	OverlaySizeMiB int
	// DiskReserveMiB of DiskDir's volume are never promised to sandboxes.
	DiskReserveMiB int
	// DiskOvercommit is how many times over the rest may be promised. Below 1
	// means 1: every disk can be filled.
	DiskOvercommit float64
	// TemplateRoots are the only directories a template rootfs may come from.
	// Empty refuses every template: noded copies the tree as root.
	TemplateRoots []string
	// DNS lists resolver addresses for a generated, read-only
	// /etc/resolv.conf. Empty leaves the template's own file in place.
	DNS []string
	// CgroupParent names the cgroup v2 slice, directly under the cgroup root,
	// that holds every sandbox and carries the aggregate cap.
	CgroupParent string
	// SliceMemoryMiB and SliceCPUMillis cap all sandboxes together. Zero means
	// the host's capacity minus a reserve.
	SliceMemoryMiB int
	SliceCPUMillis int
	// StateDir holds runsc's own container state (its --root).
	StateDir string
	// BundleDir is where per-sandbox OCI bundles are built.
	BundleDir string
	// SockDir holds the per-sandbox agent sockets. It is SEPARATE from
	// BundleDir and deliberately short: a unix socket path cannot exceed
	// ~108 bytes, and a bundle path under a deep data_dir blows that limit
	// with a bare "bind: invalid argument" that names nothing useful.
	SockDir string
	// Platform is gVisor's platform; systrap needs no KVM and is the reason
	// this tier works on the machines it is for.
	Platform string
	// Network is passed to runsc. "none" until the netns layer is wired in;
	// see internal/netns, which is correct but not yet in the data path.
	Network string
	// RefuseOldRunsc starts sandboxes from their disks rather than run them on
	// another version of runsc than RunscBin. That loses their memory, but an old
	// version kept for it also keeps its security bugs.
	RefuseOldRunsc bool
	Log            func(string, ...any)
	// Warn receives failures an operator must see. Defaults to Log.
	Warn func(string, ...any)
}

type Driver struct {
	cfg Config
	cg  *cgroupSlice
	// disks holds what outlives a container.
	disks *diskStore

	// Mounting needs root; tests replace these.
	mountSock   func(dir string) error
	unmountSock func(dir string) error
	openSock    func(id string, dev uint64) (*os.File, error)

	// reacceptWindow must be comfortably shorter than the agent's own give-up
	// window (10 minutes), so the host is still listening while the agent still dials.
	// reacceptPoll bounds how long a DEAD sandbox can look alive.
	reacceptWindow time.Duration
	reacceptPoll   time.Duration
	// adoptWait is how long the agent of a sandbox that is taken over may take to
	// connect. If noded died in the middle of a pause, the agent notices that only
	// when it next has something to report, after up to 15s.
	adoptWait time.Duration
	// recoverWait is when Recover stops taking over sandboxes, however many are
	// left: noded serves nobody before it returns.
	recoverWait time.Duration

	mu   sync.Mutex
	live map[string]*machine
	// unstopped are containers that Recover found and could not stop.
	unstopped map[string]bool

	// tmplMu guards the prepared-template cache. Preparation happens once per
	// template per node, so a single mutex is the right trade: it can briefly
	// serialize the FIRST create of two different templates, and in exchange
	// there is no per-key lock table to get wrong.
	tmplMu sync.Mutex
	tmpl   map[string]string

	// versionsMu guards the copies of runsc and the agent and the records of who
	// uses them. runscStamp tells whether runscName is still the configured runsc.
	versionsMu sync.Mutex
	runscStamp string
	runscName  string
}

func NewDriver(cfg Config) *Driver {
	if cfg.RunscBin == "" {
		cfg.RunscBin = "runsc"
	}
	if cfg.Platform == "" {
		cfg.Platform = "systrap"
	}
	if cfg.Network == "" {
		cfg.Network = "none"
	}
	if cfg.StateDir == "" {
		cfg.StateDir = "/run/substrate-gvisor"
	}
	if cfg.BundleDir == "" {
		cfg.BundleDir = "/var/lib/substrate/gvisor"
	}
	if cfg.SockDir == "" {
		cfg.SockDir = "/run/substrate-gvisor/sock"
	}
	if cfg.TemplateDir == "" {
		cfg.TemplateDir = "/var/lib/substrate/gvisor/templates"
	}
	if cfg.DiskDir == "" {
		cfg.DiskDir = "/var/lib/substrate/gvisor-disks"
	}
	if !(cfg.DiskOvercommit >= 1) {
		cfg.DiskOvercommit = 1
	}
	if cfg.OverlaySizeMiB <= 0 {
		// A default that is generous for real work and still bounded. Without
		// ANY ceiling one guest filled the node's data volume for every other
		// tenant on it, and `df` inside the sandbox reported the host's free
		// space, so the guest could see exactly how much there was to take.
		cfg.OverlaySizeMiB = 2048
	}
	if cfg.Log == nil {
		cfg.Log = func(string, ...any) {}
	}
	if cfg.Warn == nil {
		cfg.Warn = cfg.Log
	}
	if cfg.CgroupParent == "" {
		cfg.CgroupParent = defaultCgroupParent
	}
	d := &Driver{
		cfg: cfg,
		cg: &cgroupSlice{
			root: defaultCgroupRoot, parent: cfg.CgroupParent,
			memoryMiB: cfg.SliceMemoryMiB, cpuMillis: cfg.SliceCPUMillis,
		},
		mountSock: mountSockTmpfs, unmountSock: unmountAll,
		reacceptWindow: 45 * time.Second, reacceptPoll: 2 * time.Second,
		adoptWait: 30 * time.Second, recoverWait: 90 * time.Second,
		live: map[string]*machine{}, unstopped: map[string]bool{}, tmpl: map[string]string{},
	}
	d.openSock = d.openSandboxSock
	d.disks = newDiskStore(&d.cfg)
	return d
}

var _ vmm.Driver = (*Driver)(nil)

// tierName labels every metric this driver emits.
const tierName = "kernel"

func (d *Driver) Name() string { return "gvisor" }

// Caps reports no snapshots: a copy of a running sandbox would share its agent
// token and identity with the original.
func (d *Driver) Caps() vmm.Caps {
	return vmm.Caps{Tier: "kernel", Pause: true, Snapshot: false, LiveFork: false}
}

const containerPrefix = "substrate-"

// containerID is the runsc container id for a sandbox, and the name of its
// cgroup. Callers validate the sandbox id, because this reaches exec arguments
// and host paths.
func containerID(sandboxID string) string { return containerPrefix + sandboxID }

func (d *Driver) bundlePath(sandboxID string) string {
	return filepath.Join(d.cfg.BundleDir, sandboxID)
}

// runscTimeout bounds one runsc command. Teardown callers often pass a context
// with no deadline, and a wedged runsc must not hold a sandbox's lock forever.
const runscTimeout = 20 * time.Second

// runsc runs one short command of the configured version and returns its stdout.
// For a command about one sandbox, use runscOn.
func (d *Driver) runsc(ctx context.Context, args ...string) ([]byte, error) {
	return d.runscFor(ctx, d.cfg.RunscBin, runscTimeout, args...)
}

// runscOn is runsc in the version that container cid runs on.
func (d *Driver) runscOn(ctx context.Context, cid string, args ...string) ([]byte, error) {
	id, _ := sandboxOf(cid)
	return d.runscFor(ctx, d.runscOf(id), runscTimeout, args...)
}

// runscFor runs bin. Stderr is kept apart because runsc writes warnings there that
// would corrupt parsed output.
func (d *Driver) runscFor(ctx context.Context, bin string, timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	full := append([]string{"--root", d.cfg.StateDir}, args...)
	cmd := exec.CommandContext(ctx, bin, full...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// A killed runsc may leave children holding the pipes open.
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("runsc %s: %w: %s", strings.Join(args, " "), err, truncate(stderr.Bytes()))
	}
	return stdout.Bytes(), nil
}

// destroyContainer stops and removes a sandbox's container. A nil error means
// no process of it is left, which callers rely on before touching its files.
func (d *Driver) destroyContainer(ctx context.Context, sandboxID string) error {
	cid := containerID(sandboxID)
	_, err := d.runscOn(ctx, cid, "delete", "-force", cid)
	if err != nil && !alreadyGone(err) {
		metrics.IncDriverError(tierName, "delete")
		d.cfg.Warn("runsc could not delete a sandbox; killing its cgroup", "sandbox", sandboxID, "err", err.Error())
		// The caller's deadline may be what failed the delete.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), runscTimeout)
		defer cancel()
		if kerr := d.cg.kill(sandboxID); kerr != nil {
			return errors.Join(err, fmt.Errorf("kill sandbox cgroup: %w", kerr))
		}
		// With its processes dead, runsc only has the record left to remove.
		if _, err := d.runscOn(ctx, cid, "delete", "-force", cid); err != nil && !alreadyGone(err) {
			return fmt.Errorf("remove container: %w", err)
		}
	}
	// Also needed when the delete succeeded: runsc forgets a container even
	// if stopping it failed, and a leftover cgroup makes the next run skip
	// every limit.
	rmCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return d.cg.remove(rmCtx, sandboxID)
}

// halt stops a sandbox and unmounts what it used. Its disk stays, so it can be
// started again. If the container survives, so do its socket directory and bundle:
// they are what a retry needs.
func (d *Driver) halt(ctx context.Context, sandboxID string) error {
	if err := d.destroyContainer(ctx, sandboxID); err != nil {
		// Even then nothing here may keep the disk mounted: whenever the last
		// process does die, the kernel cleans up without us.
		return errors.Join(err, d.disks.release(sandboxID))
	}
	return errors.Join(d.forgetLive(sandboxID), d.disks.release(sandboxID), d.removeSockDir(sandboxID))
}

// reap removes everything the driver keeps for a sandbox, its disk included. Only
// for sandboxes that are destroyed or unknown.
func (d *Driver) reap(ctx context.Context, sandboxID string) error {
	if err := d.halt(ctx, sandboxID); err != nil {
		return err
	}
	if err := errors.Join(d.disks.remove(sandboxID), os.RemoveAll(d.bundlePath(sandboxID))); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(d.usesDir(), sandboxID))
}

// runscDetached starts a container that outlives this call.
//
// It must NOT use CombinedOutput: `runsc run --detach` daemonizes, and the
// sentry inherits the pipe, so CombinedOutput waits for an EOF that never
// comes and the create hangs forever. Output goes to a real file in the
// bundle, which also leaves something to read when a sandbox fails to start.
func (d *Driver) runscDetached(ctx context.Context, bin, bundle string, args ...string) error {
	logPath := filepath.Join(bundle, "runsc.log")
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()

	full := append([]string{"--root", d.cfg.StateDir}, args...)
	cmd := exec.CommandContext(ctx, bin, full...)
	cmd.Stdout = lf
	cmd.Stderr = lf
	if err := cmd.Run(); err != nil {
		tail, _ := os.ReadFile(logPath)
		return fmt.Errorf("runsc %s: %w: %s", strings.Join(args, " "), err, truncate(tail))
	}
	return nil
}

// maxUnixPath is the portable ceiling on a unix socket path (sockaddr_un
// sun_path is 108 bytes on Linux, minus the NUL).
const maxUnixPath = 107

func truncate(b []byte) string {
	const max = 400
	if len(b) > max {
		return string(b[:max]) + "…"
	}
	return strings.TrimSpace(string(b))
}

// Create starts a sandbox: a new one on an empty disk, and one that ran before on
// the disk it had. A failed Create leaves the disk, because the guest may have run.
func (d *Driver) Create(ctx context.Context, spec vmm.Spec) (vmm.Machine, error) {
	return d.start(ctx, spec, nil)
}

// start boots a sandbox, or continues it from img if that is not nil.
func (d *Driver) start(ctx context.Context, spec vmm.Spec, img *pauseImage) (_ vmm.Machine, err error) {
	op := "sandbox_create"
	if img != nil {
		op = "sandbox_restore"
	}
	if !ids.ValidSandboxID(spec.ID) {
		return nil, fmt.Errorf("refusing hostile sandbox id %q", spec.ID)
	}
	bundle := d.bundlePath(spec.ID)

	// Cheap refusals first, before anything exists to clean up.
	//
	// The agent must be STATIC. It runs inside a TENANT-supplied rootfs; a
	// dynamically linked agent needs that rootfs to contain a matching loader
	// and libc, which an Alpine (musl), distroless or scratch image does not
	// have. Checked here, not assumed, because the failure it produces is
	// deeply misleading: the container starts, the agent dies instantly in the
	// loader, and the host waits out its 30s accept and reports "guest agent
	// never connected" -- blaming the guest for a build flag on the host.
	if err := requireStatic(d.cfg.ShimBin); err != nil {
		metrics.IncDriverError(tierName, "shim_not_static")
		return nil, err
	}
	// The socket directory lives OUTSIDE the bundle, under a short base: unix
	// socket paths are capped near 108 bytes, and a bundle under a deep
	// data_dir silently blows that with "bind: invalid argument".
	hostSock := filepath.Join(d.sockPath(spec.ID), agentSock)
	if len(hostSock) > maxUnixPath {
		return nil, fmt.Errorf("agent socket path %q is %d bytes; the kernel limit is %d — configure a shorter gvisor sock_dir",
			hostSock, len(hostSock), maxUnixPath)
	}
	t0 := time.Now()
	template, err := d.templateFor(spec.ID, spec.Template.RootfsPath)
	if err != nil {
		metrics.IncDriverError(tierName, "prepare_template")
		return nil, fmt.Errorf("prepare template: %w", err)
	}
	metrics.ObserveStage(op, "stage_rootfs", time.Since(t0))
	swap, err := d.cg.ensure()
	if err != nil {
		metrics.IncDriverError(tierName, "cgroup")
		return nil, fmt.Errorf("prepare sandbox cgroup: %w", err)
	}

	// Stop any previous container of this id BEFORE staging a single file. Its
	// guest could otherwise still be writing to the socket directory, and
	// `runsc run` refuses an id that exists. A failure here must fail the
	// create: we do not know that the old sandbox is dead.
	if m := d.tracked(spec.ID); m != nil {
		if err := m.Kill(); err != nil {
			return nil, fmt.Errorf("stop previous sandbox: %w", err)
		}
	}
	if err := d.destroyContainer(ctx, spec.ID); err != nil {
		return nil, fmt.Errorf("remove previous container: %w", err)
	}

	started := false
	ok := false
	loading := "" // the image, once it is claimed
	defer func() {
		if loading == "" {
			return
		}
		if rerr := os.RemoveAll(loading); rerr != nil {
			d.cfg.Warn("could not remove a used pause image", "sandbox", spec.ID, "err", rerr.Error())
		}
		if err != nil {
			err = fmt.Errorf("%w: %w", vmm.ErrImageLost, err)
		}
	}()
	defer func() {
		if ok {
			return
		}
		// Removing a RUNNING sandbox is not optional, even when an operator
		// asked to keep the files: skipping it would orphan a live sandbox
		// running tenant code with nothing that would ever reap it.
		if started {
			if err := d.halt(context.WithoutCancel(ctx), spec.ID); err != nil {
				d.cfg.Warn("could not clean up after a failed create; keeping its files for a retry", "sandbox", spec.ID, "err", err.Error())
				return
			}
		}
		if err := d.disks.release(spec.ID); err != nil {
			d.cfg.Warn("could not unmount sandbox disk", "sandbox", spec.ID, "err", err.Error())
		}
		if err := d.removeSockDir(spec.ID); err != nil {
			d.cfg.Warn("could not remove agent socket dir", "sandbox", spec.ID, "err", err.Error())
		}
		// A failed start otherwise leaves nothing to look at: the bundle, its
		// config.json and runsc's log are the only evidence of why.
		if os.Getenv("SUBSTRATE_KEEP_FAILED_BUNDLE") == "1" {
			d.cfg.Log("keeping failed sandbox bundle for inspection", "sandbox", spec.ID, "bundle", bundle)
			return
		}
		if err := os.RemoveAll(bundle); err != nil {
			d.cfg.Warn("could not remove failed bundle", "sandbox", spec.ID, "err", err.Error())
		}
	}()

	// The bundle is 0700: only the node agent can traverse into it.
	if err := os.MkdirAll(bundle, 0o700); err != nil {
		return nil, err
	}
	// Before the disk is mounted: Recover finds a crashed sandbox by it.
	sockDir, err := d.newSockDir(spec.ID)
	if err != nil {
		return nil, err
	}
	diskStart := time.Now()
	rootfs, err := d.disks.attach(ctx, spec.ID, template)
	if err != nil {
		if !errors.Is(err, vmm.ErrNoCapacity) {
			metrics.IncDriverError(tierName, "disk")
		}
		return nil, err
	}
	metrics.ObserveStage(op, "attach_disk", time.Since(diskStart))
	lim := limitsFor(spec.Template)
	runsOn, err := d.pin(spec.ID, img)
	if err != nil {
		return nil, err
	}
	if err := d.writeBundle(bundle, sockDir, rootfs, d.agentPath(runsOn.Agent), spec, lim, swap); err != nil {
		return nil, fmt.Errorf("write bundle: %w", err)
	}

	// THE HOST LISTENS; the agent inside the sandbox connects out.
	//
	// The reverse -- agent listens, host dials -- cannot work under gVisor: a
	// unix socket bound inside the sandbox lives in the sentry's own VFS and
	// the gofer does not propagate it, so the host sees an empty directory
	// while the sandbox sees its own socket. Verified directly:
	//
	//	host:    ls /…/sock/  -> (empty)
	//	sandbox: ls /sock/    -> srw------- agent.sock
	//
	// Listening on the host side also removes a race: the socket exists before
	// the sandbox starts, so the agent can never dial too early.
	ln, err := net.Listen("unix", hostSock)
	if err != nil {
		return nil, fmt.Errorf("listen for guest agent: %w", err)
	}
	// THE LISTENER OUTLIVES Create.
	//
	// It used to be closed the moment Create returned, so the agent had
	// exactly one chance to connect and the sandbox died with that connection.
	// It is now owned by the machine and closed by Kill/teardown, so the agent
	// can come back after a transport error. See machine.supervise.
	lnOwned := false
	defer func() {
		if !lnOwned {
			ln.Close()
		}
	}()
	// 0600: the socket is the agent's identity, and anything that can connect
	// to it can run commands and read files inside the sandbox. The sandbox
	// reaches it as the same uid that created it, so owner permission is all it
	// needs.
	if err := os.Chmod(hostSock, 0o600); err != nil {
		return nil, fmt.Errorf("chmod agent socket: %w", err)
	}

	// The agent's credential. Written 0600 into the sandbox's own sock
	// directory; the agent reads it and unlinks it before any guest code can
	// exist (it is PID 1 and the spec starts nothing else), so it never
	// survives anywhere a tenant can read.
	//
	// A restored agent already has its token, and guest code runs beside it: a
	// file with the token would be readable by all of it.
	var token string
	if img != nil {
		token = img.agent.Token
	} else {
		if token, err = newAgentToken(); err != nil {
			return nil, err
		}
		if err := writeToken(filepath.Join(sockDir, agentToken), token); err != nil {
			return nil, fmt.Errorf("write agent token: %w", err)
		}
	}

	// Detached: the container outlives this call and is supervised below.
	// --host-uds=open is the MINIMUM that lets the agent connect out: it grants
	// permission to open an existing host unix socket and nothing more (not
	// "create", not "all"). The reachable set is exactly one socket, because
	// the only host path bind-mounted into the sandbox is its own sock
	// directory. gVisor defaults this to "none", which is why the agent could
	// not connect at all.
	//
	// --pid-file makes runsc write the sentry pid we would otherwise have to
	// ask for. The usage sampler needs that pid on every tick; reading it from
	// a file once, here, is what lets VMMpid() be a field read instead of a
	// subprocess. See machine.VMMpid.
	spawnStart := time.Now()
	pidFile := filepath.Join(bundle, "sentry.pid")
	if err := os.Remove(pidFile); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err // a stale pid would attribute usage to a stranger
	}
	//
	// --overlay2=none: runsc's own overlay would keep the guest's writes in a
	// file that ends with the container. The root filesystem already is an
	// overlay, on a disk that stays and is capped. See diskStore.
	// "none" is a sandbox with NO network at all -- it cannot install a
	// package or call an API, which is most of what a sandbox is for. When the
	// node hands us a namespace, use netstack ("sandbox") so runsc attaches to
	// the addressed veth waiting in it.
	network := d.cfg.Network
	if spec.Net != nil && spec.Net.NSPath != "" {
		network = "sandbox"
	}
	args := []string{"--platform", d.cfg.Platform, "--network", network,
		"--host-uds", "open", "--overlay2", "none"}
	failure := "runsc_run"
	if img == nil {
		args = append(args, "run")
	} else {
		failure = "runsc_restore"
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		size := img.size()
		if loading, err = img.claim(); err != nil {
			return nil, fmt.Errorf("claim pause image: %w", err)
		}
		// The image is used up now, so a shutdown must not interrupt: noded would
		// rather wait and pause the sandbox again than lose its memory.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), transferTimeout(size))
		defer cancel()
		args = append(args, "restore", "--image-path", loading)
	}
	args = append(args, "--detach", "--pid-file", pidFile, "--bundle", bundle, containerID(spec.ID))
	started = true // even a failed run can leave processes and a cgroup
	if err := d.runscDetached(ctx, d.runscPath(runsOn.Runsc), bundle, args...); err != nil {
		metrics.IncDriverError(tierName, failure)
		metrics.IncSandboxStart(tierName, "error")
		return nil, fmt.Errorf("start sandbox: %w", err)
	}
	metrics.ObserveStage(op, "vmm_spawn", time.Since(spawnStart))
	if err := d.cg.verify(spec.ID, lim, swap); err != nil {
		metrics.IncDriverError(tierName, "cgroup")
		metrics.IncSandboxStart(tierName, "error")
		return nil, fmt.Errorf("refusing to run an unbounded sandbox: %w", err)
	}

	m := &machine{
		id: spec.ID, cid: containerID(spec.ID), drv: d,
		bundle: bundle, done: make(chan struct{}),
		sentry: newSentry(readPIDFile(pidFile)),
		ln:     ln, token: token, versions: runsOn, limits: lim,
	}
	// Before anyone can use the sandbox, and so have something in it to lose.
	if err := d.recordLive(m, sockDir, runsOn, lim); err != nil {
		d.cfg.Warn("a crash of noded would cost this sandbox its memory", "sandbox", spec.ID, "err", err.Error())
	}

	sess, hello, err := acceptAgent(ln, token, 30*time.Second, op, img != nil)
	if err != nil && sess == nil {
		metrics.IncDriverError(tierName, "agent_connect")
		metrics.IncSandboxStart(tierName, "error")
		return nil, fmt.Errorf("guest agent never connected: %w", err)
	}
	if err != nil {
		sess.Close()
		metrics.IncDriverError(tierName, "handshake")
		metrics.IncSandboxStart(tierName, "error")
		return nil, fmt.Errorf("guest handshake: %w", err)
	}
	// The sandbox has the disk in a mount namespace of its own by now. Without
	// our mounts the kernel unmounts it and frees the loop device as soon as the
	// sandbox dies, even if noded is killed first, and no other process started
	// here can inherit a reference that would keep the disk busy.
	if err := d.disks.release(spec.ID); err != nil {
		sess.Close()
		return nil, err
	}
	d.cfg.Log("gvisor sandbox ready", "sandbox", spec.ID, "restored", img != nil, "agent", hello.Agent, "platform", d.cfg.Platform)

	m.sess = sess
	m.touch()
	lnOwned = true
	if m.sentry.pid <= 0 {
		// Not fatal -- the sandbox is up and usable -- but it means this
		// sandbox will report no usage for its whole life. Silent zero-billing
		// is the inverse of the "registered but never incremented" defect:
		// the series exists and looks healthy, it is just missing a tenant.
		metrics.IncDriverError(tierName, "pid_file")
		d.cfg.Warn("no sentry pid: usage will not be sampled for this sandbox",
			"sandbox", spec.ID, "pid_file", pidFile)
	}
	d.track(spec.ID, m)
	go m.supervise()

	ok = true
	metrics.IncSandboxStart(tierName, "ok")
	return m, nil
}

// track registers a live machine and removes it when it dies, HOWEVER it dies.
//
// The entry used to be deleted only inside Kill, so a sandbox that stopped on
// its own -- an OOM inside the guest, the sentry crashing, an operator running
// `runsc delete` -- left a permanent entry holding a *machine and its
// GuestSession. At 2,000 sandboxes churning on a host that is an unbounded map
// leak. Mirrors the Firecracker driver's tracker, which already worked this way.
func (d *Driver) track(id string, m *machine) {
	d.mu.Lock()
	d.live[id] = m
	d.mu.Unlock()
	go func() {
		<-m.Done()
		d.mu.Lock()
		if cur, ok := d.live[id]; ok && cur == m {
			delete(d.live, id)
		}
		d.mu.Unlock()
	}()
}

// tracked returns the live machine for a sandbox, or nil.
func (d *Driver) tracked(id string) *machine {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.live[id]
}

// LiveCountForTest reports tracked machines.
func (d *Driver) LiveCountForTest() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.live)
}

// Cleanup removes everything kept for a sandbox, with its files. An error means something may
// still be running or mounted, and the caller must retry. See vmm.Cleaner.
func (d *Driver) Cleanup(ctx context.Context, sandboxID string) error {
	if !ids.ValidSandboxID(sandboxID) {
		return fmt.Errorf("refusing hostile sandbox id %q", sandboxID)
	}
	if m := d.tracked(sandboxID); m != nil {
		if err := m.Kill(); err != nil {
			return err
		}
	}
	if err := d.reap(ctx, sandboxID); err != nil {
		return err
	}
	d.collect() // it may have been the last on an old version
	return nil
}

// readPIDFile reads the sentry pid runsc wrote at start. A container id is
// stable for one machine's whole life and so is its sentry, so this value never
// needs re-reading. Returns 0 if unreadable; VMMpid then reports not-ok and the
// sampler simply records no sample for that sandbox, which is the same thing it
// did when `runsc state` failed.
func readPIDFile(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// requireStatic refuses to stage a guest agent that needs a dynamic loader.
//
// `go build ./...` with the default CGO_ENABLED=1 produces a binary with a
// PT_INTERP header pointing at the HOST's /lib/ld-linux-*.so and a libc.so.6
// dependency. Nothing in this tree needs cgo (the sqlite driver is
// modernc.org/sqlite, pure Go), so that dependency is pure accident -- but it
// makes the kernel tier work only on tenant images whose libc happens to match
// the node's. The Makefile now builds with CGO_ENABLED=0; this is the check
// that catches a binary built some other way, at stage time, with an error
// that names the actual cause.
func requireStatic(path string) error {
	f, err := elf.Open(path)
	if err != nil {
		// Not an ELF we can parse (a wrapper script, a foreign format). Let
		// the sandbox try it rather than inventing a policy for it.
		return nil
	}
	defer f.Close()
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP {
			return fmt.Errorf("guest agent %s is dynamically linked (needs a host loader) and cannot run in a tenant rootfs: rebuild with CGO_ENABLED=0", path)
		}
	}
	return nil
}

// acceptSession waits for the sandbox's agent to connect back.
func acceptSession(ln net.Listener, timeout time.Duration) (*vmm.GuestSession, error) {
	if dl, ok := ln.(interface{ SetDeadline(time.Time) error }); ok {
		if err := dl.SetDeadline(time.Now().Add(timeout)); err != nil {
			return nil, err
		}
	}
	conn, err := ln.Accept()
	if err != nil {
		return nil, err
	}
	return vmm.NewGuestSession(conn), nil
}

// acceptAgent waits for the agent and checks that it is ours. In a new sandbox it
// is the only process, so a failed handshake is final and the session is returned
// with the error. In a restored one other guest code runs too and may connect
// first; it is turned away and the wait goes on.
func acceptAgent(ln net.Listener, token string, timeout time.Duration, op string, restored bool) (*vmm.GuestSession, *proto.Hello, error) {
	const helloTimeout = 10 * time.Second
	start := time.Now()
	for deadline := start.Add(timeout); ; {
		sess, err := acceptSession(ln, time.Until(deadline))
		if err != nil {
			return nil, nil, err
		}
		connected := time.Now()
		hello, err := authenticate(sess, token, helloTimeout)
		if err == nil {
			metrics.ObserveStage(op, "agent_connect", connected.Sub(start))
			metrics.ObserveStage(op, "guest_handshake", time.Since(connected))
		}
		if err == nil || !restored {
			return sess, hello, err
		}
		sess.Close()
		metrics.IncDriverError(tierName, "agent_auth_failed")
	}
}

const agentTokenBytes = 32

// newAgentToken mints the agent's credential: 32 bytes of crypto randomness,
// hex encoded so it survives a text file and a JSON field unchanged.
func newAgentToken() (string, error) {
	b := make([]byte, agentTokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate agent token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// authenticate completes the handshake and proves the peer is OUR agent.
//
// Once the host keeps its listener open so the agent can reconnect, the socket
// is reachable by guest code for the whole life of the sandbox -- it is
// bind-mounted into it. Without this check any process inside the sandbox could
// dial in, be accepted as the agent, and then answer on the sandbox's behalf:
// most importantly it would report the sandbox's own CPU and memory, which is
// what usage is billed from. So the availability fix must not be paid for in
// billing integrity.
//
// The comparison is constant time. Nothing here is timing-sensitive in
// practice, but a token comparison that leaks its prefix is the kind of thing
// that stops being theoretical the moment someone can retry cheaply, and they
// can: dialling a unix socket costs nothing.
func authenticate(sess *vmm.GuestSession, want string, timeout time.Duration) (*proto.Hello, error) {
	hello, err := sess.Hello(timeout)
	if err != nil {
		return nil, err
	}
	if want == "" {
		return hello, nil
	}
	if hello == nil || subtle.ConstantTimeCompare([]byte(hello.Token), []byte(want)) != 1 {
		return nil, fmt.Errorf("agent presented a bad token: refusing the connection")
	}
	return hello, nil
}

// runscState is the subset of `runsc state` output we read.
type runscState struct {
	Status string `json:"status"`
	Pid    int    `json:"pid"`
}

func (d *Driver) state(ctx context.Context, cid string) (runscState, error) {
	out, err := d.runscOn(ctx, cid, "state", cid)
	if err != nil {
		return runscState{}, err
	}
	var st runscState
	if jerr := json.Unmarshal(out, &st); jerr != nil {
		return runscState{}, fmt.Errorf("parse state: %w", jerr)
	}
	return st, nil
}
