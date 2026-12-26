// Package process implements the dev/test isolation tier: sandbox processes
// supervised by the substrate-shim agent over a unix socket speaking SGP/1.
// It exists so the entire platform (API, exec, fs, ports, reconciler, gateway)
// runs end-to-end on KVM-less machines and in CI. It provides NO security
// boundary and is refused unless explicitly enabled (config driver.allow_process).
package process

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/pathguard"
	"github.com/substrate-sh/substrate/internal/vmm"
)

type Driver struct {
	shimBin       string
	templateRoots []string
	sandboxRoot   string
	logf          func(string, ...any)
	warnf         func(string, ...any)
}

// Option configures a Driver.
type Option func(*Driver)

// WithTemplateRoots names the directories a template's rootfs may come from.
// Without it every template that names a rootfs is refused.
func WithTemplateRoots(roots ...string) Option {
	return func(d *Driver) { d.templateRoots = roots }
}

// WithSandboxRoot names the directory that holds every sandbox's workdir. Sweep
// removes the ones it is not told to keep, so nothing else may live there under
// a sandbox's name. Without it Sweep does nothing.
func WithSandboxRoot(dir string) Option {
	return func(d *Driver) { d.sandboxRoot = dir }
}

func NewDriver(shimBin string, opts ...Option) *Driver {
	d := &Driver{shimBin: shimBin, logf: func(string, ...any) {}, warnf: func(string, ...any) {}}
	for _, o := range opts {
		o(d)
	}
	return d
}

func (d *Driver) SetLogger(f func(string, ...any)) { d.logf = f }

// SetWarnLogger is for what an operator should see.
func (d *Driver) SetWarnLogger(f func(string, ...any)) { d.warnf = f }

var (
	_ vmm.Driver  = (*Driver)(nil)
	_ vmm.Readier = (*Driver)(nil)
	_ vmm.Sweeper = (*Driver)(nil)
)

func (d *Driver) Name() string { return "process" }
func (d *Driver) Caps() vmm.Caps {
	return vmm.Caps{Tier: "process", Pause: false, Snapshot: false, LiveFork: false}
}

// Ready reports whether the agent binary can be run.
func (d *Driver) Ready(ctx context.Context) error {
	if _, err := exec.LookPath(d.shimBin); err != nil {
		return fmt.Errorf("process driver: agent binary: %w", err)
	}
	return nil
}

func (d *Driver) Create(ctx context.Context, spec vmm.Spec) (vmm.Machine, error) {
	if spec.WorkDir == "" {
		spec.WorkDir = filepath.Join(os.TempDir(), "substrate-"+spec.ID)
	}
	if err := d.seed(spec); err != nil {
		return nil, err
	}
	for _, sub := range []string{"", "etc", "root", "tmp", "run"} {
		if err := os.MkdirAll(filepath.Join(spec.WorkDir, sub), 0o755); err != nil {
			return nil, err
		}
	}

	m, err := d.startShim(spec)
	if err != nil {
		return nil, err
	}
	sess, err := m.connect(10 * time.Second)
	if err != nil {
		m.Kill()
		return nil, err
	}
	m.sess = sess
	go m.supervise()
	return m, nil
}

// startShim runs the agent. The write end of its stdin is what ties its life to
// ours: see bindToOwner in cmd/shim.
func (d *Driver) startShim(spec vmm.Spec) (*machine, error) {
	m := &machine{
		id: spec.ID, spec: spec, logf: d.logf,
		sock:     filepath.Join(spec.WorkDir, "agent.sock"),
		stopping: make(chan struct{}),
		done:     make(chan struct{}),
	}
	m.shim = exec.Command(d.shimBin, "--unix", m.sock, "--root", spec.WorkDir, "--exit-with-owner")
	m.shim.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if os.Getenv("SUBSTRATE_DEBUG_SSE") == "1" {
		m.shim.Stderr = os.Stderr
	}
	var err error
	if m.lifeline, err = m.shim.StdinPipe(); err != nil {
		return nil, err
	}
	if err := m.shim.Start(); err != nil {
		return nil, fmt.Errorf("start shim: %w", err)
	}
	go func() {
		m.shim.Wait()
		close(m.done)
	}()
	return m, nil
}

func (d *Driver) Restore(ctx context.Context, spec vmm.Spec, memFile, snapFile string) (vmm.Machine, error) {
	return nil, vmm.ErrUnsupported
}

// seedingExt marks a copy of an image that is not complete yet.
const seedingExt = ".seeding"

// seed gives a new sandbox the files of its image. A workdir with anything in it
// has been used: copying again would undo the tenant's changes to those files
// and bring back the ones they deleted.
//
// The copy is made beside the workdir and then renamed, so that one cut short by
// a crash is never taken for a workdir in use.
func (d *Driver) seed(spec vmm.Spec) error {
	if spec.Template.RootfsPath == "" {
		return nil
	}
	entries, err := os.ReadDir(spec.WorkDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if len(entries) > 0 {
		return nil
	}
	src, err := pathguard.Resolve(spec.Template.RootfsPath, d.templateRoots)
	if err != nil {
		return fmt.Errorf("template rootfs: %w", err)
	}
	fi, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("template rootfs: %w", err)
	}
	if !fi.IsDir() {
		// A template for another tier may name an image file, which this tier
		// cannot use and ignores.
		return nil
	}
	staging := filepath.Clean(spec.WorkDir) + seedingExt
	if err := removeTree(staging); err != nil {
		return fmt.Errorf("seed workdir: %w", err)
	}
	if err := os.MkdirAll(staging, 0o755); err != nil {
		return fmt.Errorf("seed workdir: %w", err)
	}
	if out, err := exec.Command("cp", "-a", src+"/.", staging).CombinedOutput(); err != nil {
		_ = removeTree(staging)
		return fmt.Errorf("seed workdir: %v: %s", err, out)
	}
	if err := os.Rename(staging, spec.WorkDir); err != nil {
		_ = removeTree(staging)
		return fmt.Errorf("seed workdir: %w", err)
	}
	return nil
}

// Sweep removes the files of sandboxes that are not in keep, and copies that a
// crash cut short. The agents themselves end with the noded that started them.
func (d *Driver) Sweep(ctx context.Context, keep map[string]bool) error {
	if d.sandboxRoot == "" {
		return nil
	}
	entries, err := os.ReadDir(d.sandboxRoot)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		id, unfinished := strings.CutSuffix(e.Name(), seedingExt)
		if !ids.ValidSandboxID(id) || keep[id] && !unfinished {
			continue
		}
		if err := removeTree(filepath.Join(d.sandboxRoot, e.Name())); err != nil {
			// Files that stay are no reason to keep every other sandbox down.
			d.warnf("files of an unknown sandbox could not be removed", "sandbox", id, "err", err.Error())
		}
	}
	return nil
}

// removeTree is os.RemoveAll, also where the sandbox took away its own write
// permission on a directory.
func removeTree(path string) error {
	if err := os.RemoveAll(path); err == nil {
		return nil
	}
	_ = filepath.WalkDir(path, func(p string, e fs.DirEntry, err error) error {
		if err == nil && e.IsDir() { // a symlink is not, and is not followed
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	return os.RemoveAll(path)
}

type machine struct {
	id   string
	spec vmm.Spec
	logf func(string, ...any)

	sock     string
	shim     *exec.Cmd
	lifeline io.Closer // closing it tells the shim to stop everything and exit

	// sess is REPLACED on reconnect, so every use goes through session().
	sessMu sync.RWMutex
	sess   *vmm.GuestSession

	killOnce sync.Once
	stopping chan struct{} // Kill was called
	done     chan struct{} // the shim process has exited
}

var _ vmm.Machine = (*machine)(nil)

func (m *machine) session() *vmm.GuestSession {
	m.sessMu.RLock()
	defer m.sessMu.RUnlock()
	return m.sess
}

var errStopped = errors.New("sandbox process is gone")

// connect dials the agent until it answers with a valid handshake.
func (m *machine) connect(window time.Duration) (*vmm.GuestSession, error) {
	deadline := time.Now().Add(window)
	backoff := 5 * time.Millisecond
	for {
		sess, err := dialAgent(m.sock)
		if err == nil {
			return sess, nil
		}
		if errors.Is(err, vmm.ErrUnsupportedProto) || time.Now().After(deadline) {
			return nil, fmt.Errorf("agent socket %s: %w", m.sock, err)
		}
		select {
		case <-m.done:
			return nil, errStopped
		case <-m.stopping:
			return nil, errStopped
		case <-time.After(backoff):
		}
		backoff = min(2*backoff, time.Second)
	}
}

func dialAgent(sock string) (*vmm.GuestSession, error) {
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, err
	}
	sess := vmm.NewGuestSession(conn)
	if _, err := sess.Hello(5 * time.Second); err != nil { // closes sess on error
		return nil, err
	}
	return sess, nil
}

// reconnectWindow is how long a sandbox whose session dropped may take to answer
// again before it is stopped.
const reconnectWindow = 45 * time.Second

// supervise replaces a dropped session. A session can end while the agent is
// fine (a missed heartbeat on a loaded host, a write timeout); without this the
// sandbox stayed "running" and billed while every call to it failed. If the
// agent does not come back the shim is stopped, which closes Done, and the
// reconciler starts the sandbox again.
func (m *machine) supervise() {
	for {
		select {
		case <-m.done:
			// Nothing will use the session again; release its waiters.
			m.session().Close()
			return
		case <-m.session().Done():
		}
		sess, err := m.connect(reconnectWindow)
		if err != nil {
			if !errors.Is(err, errStopped) {
				m.logf("guest agent did not come back", "sandbox", m.id, "err", err.Error())
			}
			m.Kill()
			return
		}
		m.sessMu.Lock()
		m.sess = sess
		m.sessMu.Unlock()
		select {
		case <-m.stopping: // Kill may have closed the session we just replaced
			sess.Close()
			return
		default:
		}
		m.logf("guest agent reconnected", "sandbox", m.id)
	}
}

func (m *machine) ID() string { return m.id }
func (m *machine) Caps() vmm.Caps {
	return vmm.Caps{Tier: "process", Pause: false, Snapshot: false}
}

// VMMpid reports the shim host PID for usage sampling (procfs accounting).
func (m *machine) VMMpid() (int, bool) { return m.shim.Process.Pid, true }

func (m *machine) Exec(ctx context.Context, spec vmm.ExecSpec) (*vmm.ExecHandle, error) {
	return m.session().Exec(ctx, spec)
}

func (m *machine) Fs() *vmm.FsClient     { return m.session().Fs() }
func (m *machine) Ports() []vmm.PortInfo { p, _ := m.session().WaitPorts(0); return p }

func (m *machine) Reseed(ctx context.Context, vmgenid string) (vmm.ReseedAck, error) {
	return m.session().Reseed(vmgenid, 5*time.Second)
}

func (m *machine) Metrics(ctx context.Context) (*vmm.GuestMetrics, error) {
	gm, ok := m.session().LatestMetrics()
	if !ok {
		return nil, fmt.Errorf("no metrics yet")
	}
	return gm, nil
}

func (m *machine) Pause(ctx context.Context, destDir string) (string, error) {
	return "", vmm.ErrUnsupported
}

func (m *machine) Shutdown(ctx context.Context) error { return m.Kill() }

// stopGrace is how long the shim gets to kill the sandbox's processes. They are
// in process groups of their own, so killing the shim first would orphan them.
const stopGrace = 5 * time.Second

func (m *machine) Kill() error {
	m.killOnce.Do(func() {
		close(m.stopping)
		if sess := m.session(); sess != nil {
			sess.Close()
		}
		m.lifeline.Close()
		select {
		case <-m.done:
			return
		case <-time.After(stopGrace):
		}
		m.logf("agent did not stop in time; killing it", "sandbox", m.id)
		syscall.Kill(-m.shim.Process.Pid, syscall.SIGKILL)
	})
	return nil
}

func (m *machine) Done() <-chan struct{} { return m.done }

func (m *machine) WorkDir() string { return m.spec.WorkDir }
