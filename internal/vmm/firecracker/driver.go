package firecracker

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/vmm"
)

const tierName = "hv"

// Config parameterizes the driver for one node.
type Config struct {
	FirecrackerBin string // must resolve to a file named "firecracker"
	JailerBin      string
	JailBaseDir    string // /srv/jail
	NetnsDir       string // /var/run/netns; used when NetInfo carries no NSPath
	Log            *logging.Logger

	// TemplateRoots are the only directories template rootfs and kernel paths
	// may resolve into. Empty means every template path is refused.
	TemplateRoots []string

	// KernelImage is the operator's default guest kernel, used when a template
	// names none. The guest kernel needs CONFIG_IP_PNP for networking; see
	// bootArgs.
	KernelImage string

	// CIDAlloc returns a vsock guest CID per cold boot. A restored guest keeps
	// the CID stored in its snapshot.
	CIDAlloc func() (uint32, error)

	// UFFDSocket, when set, is passed as the mem_backend on restore so cold
	// pages fault in from the chunk cache (§3.2). It is a path inside the jail.
	// The handler must open the memory image before it answers: the image is
	// deleted right after loading. Empty = file-backed.
	UFFDSocket string

	// UIDAlloc picks the unprivileged uid and gid for a new sandbox's VMM.
	// It is asked once per sandbox; the answer is kept on disk. Plan §7.2: a
	// VMM escape must land in an unprivileged context, never root.
	UIDAlloc func(sandboxID string) (uid, gid uint32)

	// PollInterval is how often a machine checks that its VMM is alive.
	// Default 2s.
	PollInterval time.Duration
}

type Driver struct {
	cfg  Config
	log  *logging.Logger
	mu   sync.Mutex
	live map[string]*machine

	uidMu    sync.Mutex
	usedUIDs map[uint32]bool // nil until the first allocation scans the disk
	nextUID  uint32

	binsMu                   sync.Mutex
	checkedFC, checkedJailer os.FileInfo

	// The remaining fields never change in production. Tests cannot chroot,
	// change uid or open /dev/kvm, so they point these at stand-ins.
	host      hostPaths
	hostCheck func() error
	rootLink  string // the /proc/PID entry that identifies a jail: "root"
	chown     func(r *os.Root, name string, uid, gid int) error

	guestWait       time.Duration // for the agent to answer after a cold boot
	reconnectWindow time.Duration // see machine.reconnect
}

func NewDriver(cfg Config) *Driver {
	if cfg.Log == nil {
		cfg.Log = logging.New("info")
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.CIDAlloc == nil {
		cfg.CIDAlloc = newCIDAllocator()
	}
	d := &Driver{
		cfg: cfg, log: cfg.Log, live: map[string]*machine{},
		host: defaultHostPaths, rootLink: "root", chown: (*os.Root).Lchown,
		guestWait: 15 * time.Second, reconnectWindow: 45 * time.Second,
	}
	d.hostCheck = d.checkHost
	return d
}

// newCIDAllocator hands out CIDs from 3; 0, 1 and 2 are reserved.
func newCIDAllocator() func() (uint32, error) {
	var mu sync.Mutex
	next := uint32(3)
	return func() (uint32, error) {
		mu.Lock()
		defer mu.Unlock()
		if next >= 0xFFFFFFFE {
			return 0, fmt.Errorf("vsock CID space exhausted")
		}
		cid := next
		next++
		return cid, nil
	}
}

// UIDForTest exposes the uid allocator. Every call allocates afresh; sandboxes
// go through uidFor, which remembers the answer.
func (d *Driver) UIDForTest(sandboxID string) (uint32, uint32) {
	d.uidMu.Lock()
	defer d.uidMu.Unlock()
	uid, gid, err := d.newUIDLocked(sandboxID)
	if err != nil {
		return 0, 0
	}
	return uid, gid
}

func (d *Driver) Name() string { return "firecracker" }

func (d *Driver) Caps() vmm.Caps {
	return vmm.Caps{Tier: tierName, Pause: true, Snapshot: true, LiveFork: false}
}

// The tap link inside a sandbox's namespace. The addresses are the same in every
// sandbox: the namespace translates them to the sandbox's own address, so they
// stay valid when a snapshot is restored. They mirror netns.TapGuestIP and
// netns.TapGatewayIP.
const (
	tapGuestIP   = "169.254.0.2"
	tapGatewayIP = "169.254.0.1"
	tapNetmask   = "255.255.255.252"
	guestIface   = "eth0"
	guestMAC     = "02:00:00:00:00:01"
)

// bootArgs is the guest kernel command line. ip= has the kernel configure the
// interface before init runs, which needs a kernel built with CONFIG_IP_PNP.
func bootArgs(networked bool) string {
	args := "console=ttyS0 reboot=k panic=1 pci=off random.trust_cpu=on quiet"
	if networked {
		// ip=<client>:<server>:<gateway>:<netmask>:<hostname>:<device>:<autoconf>
		args += fmt.Sprintf(" ip=%s::%s:%s::%s:off", tapGuestIP, tapGatewayIP, tapNetmask, guestIface)
	}
	return args
}

// guestdVsockPort is the port guestd listens on inside the guest.
const guestdVsockPort = 5000

// Create cold-boots a sandbox. The first call stages the disk from the template;
// later ones, after a crash or a lost pause image, boot the disk it already has.
func (d *Driver) Create(ctx context.Context, spec vmm.Spec) (vmm.Machine, error) {
	m, err := d.create(ctx, spec)
	countStart(err)
	return m, err
}

func (d *Driver) create(ctx context.Context, spec vmm.Spec) (vmm.Machine, error) {
	j, err := d.jailFor(spec.ID)
	if err != nil {
		return nil, err
	}
	l, err := d.launch(ctx, j, spec, func(r *os.Root, uid, gid uint32) error {
		// This boot changes the disk, so no earlier memory image fits it.
		if err := pruneGenerations(r, ""); err != nil {
			return err
		}
		if err := d.stageDisk(ctx, j, r, spec.Template.RootfsPath, uid, gid); err != nil {
			return err
		}
		return d.stageKernel(ctx, r, spec.Template.KernelPath)
	})
	if err != nil {
		return nil, failed("launch", fmt.Errorf("start %s: %w", spec.ID, err))
	}
	if err := d.configureAndBoot(ctx, l.cli, spec); err != nil {
		return nil, failed("boot", l.abandon(nil, err))
	}
	sess, err := connectGuest(ctx, dialInJail(j, fcVsockUDSInChroot), d.guestWait)
	if err != nil {
		return nil, failed("agent_connect", l.abandon(nil, err))
	}
	if _, err := sess.Hello(d.guestWait); err != nil {
		return nil, failed("handshake", l.abandon(sess, err))
	}
	return d.adopt(spec, l, sess), nil
}

func (d *Driver) configureAndBoot(ctx context.Context, cli *Client, spec vmm.Spec) error {
	if err := cli.PutBootSource(ctx, BootSource{
		KernelImagePath: fcKernelInChroot,
		BootArgs:        bootArgs(spec.Net != nil),
	}); err != nil {
		return err
	}
	if err := cli.PutMachineConfig(ctx, MachineConfig{
		MemSizeMib: spec.Template.MemMiB,
		VcpuCount:  spec.Template.VCPUs,
	}); err != nil {
		return err
	}
	if err := cli.PutDrive(ctx, Drive{
		DriveID:      "rootfs",
		PathOnHost:   fcDiskInChroot,
		IsRootDevice: true,
	}); err != nil {
		return err
	}
	if spec.Net != nil {
		if err := cli.PutNetworkInterface(ctx, NetworkInterface{
			IfaceID: guestIface, GuestMac: guestMAC, HostDevName: spec.Net.TapName,
		}); err != nil {
			return err
		}
	}
	cid, err := d.cfg.CIDAlloc()
	if err != nil {
		return err
	}
	if cid < 3 {
		return fmt.Errorf("vsock: guest CID %d is reserved", cid)
	}
	if err := cli.PutVsock(ctx, Vsock{GuestCID: cid, UDSPath: fcVsockUDSInChroot}); err != nil {
		return err
	}
	return cli.StartInstance(ctx)
}

// Restore resumes a paused sandbox from the ref its Pause returned.
//
// A pause image can be used once. The guest starts changing its disk as soon as
// it resumes, and replaying the old memory over the newer disk would corrupt the
// filesystem, so the image is deleted just before resuming. If it turns out to
// be gone, a previous attempt got that far; the sandbox then boots from its
// disk, which costs the memory state but never the tenant's files.
func (d *Driver) Restore(ctx context.Context, spec vmm.Spec, memFile, snapFile string) (vmm.Machine, error) {
	m, err := d.restore(ctx, spec, memFile, snapFile)
	countStart(err)
	return m, err
}

func (d *Driver) restore(ctx context.Context, spec vmm.Spec, memFile, snapFile string) (vmm.Machine, error) {
	j, err := d.jailFor(spec.ID)
	if err != nil {
		return nil, err
	}
	gen, err := parseRef(j, memFile, snapFile)
	if err != nil {
		return nil, err
	}
	l, err := d.launch(ctx, j, spec, func(r *os.Root, uid, gid uint32) error {
		ready, err := d.diskReady(j, r)
		if err != nil {
			return err
		}
		if !ready {
			return fmt.Errorf("sandbox disk is missing; refusing to re-seed it from the template, which would silently discard the sandbox's data")
		}
		if err := d.own(r, inRoot(fcDiskInChroot), uid, gid, 0o600); err != nil {
			return err
		}
		return d.claimGeneration(r, gen, uid, gid)
	})
	if errors.Is(err, errImageSpent) {
		d.log.Warn("pause image is gone; booting from the sandbox's disk instead", "sandbox", spec.ID)
		return d.create(ctx, spec) // not Create: this is still one start
	}
	if err != nil {
		return nil, failed("launch", fmt.Errorf("restore %s: %w", spec.ID, err))
	}

	load := SnapshotLoad{
		SnapshotPath: gen.state(),
		MemBackend:   MemBackend{BackendType: "File", BackendPath: gen.mem()},
	}
	if d.cfg.UFFDSocket != "" {
		load.MemBackend = MemBackend{BackendType: "Uffd", BackendPath: d.cfg.UFFDSocket}
	}
	// Devices, including the vsock and its guest CID, come back from the
	// snapshot; Firecracker refuses to have them configured again.
	if err := l.cli.LoadSnapshot(ctx, load); err != nil {
		return nil, failed("snapshot_load", l.abandon(nil, err))
	}
	if err := spendImages(j); err != nil {
		return nil, failed("snapshot_load", l.abandon(nil, fmt.Errorf("retire pause image: %w", err)))
	}

	// No way back from here, so a caller who hangs up must not be able to cost
	// the sandbox its memory. Each step below has its own time limit.
	ctx = context.WithoutCancel(ctx)
	if err := l.cli.PatchVM(ctx, VMState{State: "Resumed"}); err != nil {
		return nil, failed("resume", l.abandon(nil, err))
	}
	sess, err := connectGuest(ctx, dialInJail(j, fcVsockUDSInChroot), 10*time.Second)
	if err != nil {
		return nil, failed("agent_connect", l.abandon(nil, err))
	}
	if _, err := sess.Hello(10 * time.Second); err != nil {
		return nil, failed("handshake", l.abandon(sess, err))
	}
	vmgenid := newVMGenID()
	ack, err := sess.Reseed(vmgenid, 10*time.Second)
	if err == nil && strings.HasPrefix(ack.MachineID, "error:") {
		err = errors.New(ack.MachineID) // how guestd reports that it could not reseed
	}
	if err != nil {
		return nil, failed("reseed", l.abandon(sess, fmt.Errorf("uniqueness protocol failed: %w", err)))
	}
	d.log.Info("restore reseeded", "sandbox", spec.ID, "machine_id", ack.MachineID, "vmgenid", vmgenid)
	return d.adopt(spec, l, sess), nil
}

func countStart(err error) {
	outcome := "ok"
	if err != nil {
		outcome = "error"
	}
	metrics.IncSandboxStart(tierName, outcome)
}

// failed counts a failure under the operation that caused it, for the operator
// who has to find out what is wrong with this node.
func failed(op string, err error) error {
	metrics.IncDriverError(tierName, op)
	return err
}

// adopt turns a started VMM into a supervised machine.
func (d *Driver) adopt(spec vmm.Spec, l *launched, sess *vmm.GuestSession) *machine {
	m := &machine{
		drv: d, spec: spec, j: l.j, cli: l.cli, proc: l.proc, sess: sess,
		log: d.log, done: make(chan struct{}),
	}
	d.mu.Lock()
	d.live[spec.ID] = m
	d.mu.Unlock()
	go func() {
		<-m.done
		d.mu.Lock()
		if d.live[spec.ID] == m {
			delete(d.live, spec.ID)
		}
		d.mu.Unlock()
	}()
	go m.supervise()
	return m
}

func (d *Driver) isLive(sandboxID string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.live[sandboxID] != nil
}

// Cleanup removes everything kept for a sandbox. See vmm.Cleaner.
//
// Nothing is deleted while a VMM might still be using it, and the tree goes
// last, so a failed cleanup can be found and repeated.
func (d *Driver) Cleanup(ctx context.Context, sandboxID string) error {
	if err := d.cleanup(ctx, sandboxID); err != nil {
		return failed("delete", err)
	}
	return nil
}

func (d *Driver) cleanup(ctx context.Context, sandboxID string) error {
	j, err := d.jailFor(sandboxID)
	if err != nil {
		return err
	}
	if err := d.killJail(j); err != nil {
		return fmt.Errorf("cleanup %s: %w", sandboxID, err)
	}
	if err := d.removeCgroup(ctx, j); err != nil {
		return err
	}
	uid, _, uidErr := readUIDFile(j.uidFile())
	if err := os.RemoveAll(j.tree()); err != nil {
		return err
	}
	if uidErr == nil {
		d.freeUID(uid)
	} else if !errors.Is(uidErr, fs.ErrNotExist) {
		d.log.Warn("sandbox uid could not be read; it stays reserved until restart", "sandbox", sandboxID, "err", uidErr.Error())
	}
	return nil
}

// connectGuest dials guestd through Firecracker's vsock UDS, retrying while the
// VM boots.
//
// Protocol (docs/vsock.md, host-initiated): connect to the device's uds_path,
// send "CONNECT <port>\n", and read back "OK <hostport>\n". After that the
// stream is the vsock connection.
func connectGuest(ctx context.Context, dial dialFunc, timeout time.Duration) (*vmm.GuestSession, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		conn, err := dial(ctx)
		if err == nil {
			deadline, _ := ctx.Deadline()
			if err = vsockConnect(conn, guestdVsockPort, deadline); err == nil {
				return vmm.NewGuestSession(conn), nil
			}
			conn.Close()
		}
		if !sleepCtx(ctx, 10*time.Millisecond) {
			return nil, fmt.Errorf("guestd not reachable over vsock: %w (last error: %v)", ctx.Err(), err)
		}
	}
}

// vsockConnect performs the CONNECT handshake on an already-dialled UDS.
func vsockConnect(conn net.Conn, port uint32, deadline time.Time) error {
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %d\n", port); err != nil {
		return err
	}
	// The reply is a single short line; read it a byte at a time so no guest
	// payload is consumed along with it.
	var line []byte
	buf := make([]byte, 1)
	for len(line) < 64 {
		n, err := conn.Read(buf)
		if err != nil {
			return err
		}
		if n == 0 {
			continue
		}
		if buf[0] == '\n' {
			break
		}
		line = append(line, buf[0])
	}
	if !strings.HasPrefix(string(line), "OK ") {
		return fmt.Errorf("vsock CONNECT refused: %q", string(line))
	}
	// Clear the handshake deadline; the session manages its own timeouts.
	return conn.SetDeadline(time.Time{})
}

func newVMGenID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

var (
	_ vmm.Driver  = (*Driver)(nil)
	_ vmm.Cleaner = (*Driver)(nil)
)
