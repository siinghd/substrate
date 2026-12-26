package firecracker

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/vmm"
)

var (
	shimOnce sync.Once
	shimDir  string // removed by TestMain
	shimErr  error
)

// shimPath builds the Go guest agent once. It stands in for guestd. It is static
// so that the root-only test can run it inside a chroot.
func shimPath(t *testing.T) string {
	t.Helper()
	shimOnce.Do(func() {
		if shimDir, shimErr = os.MkdirTemp("", "fcshim"); shimErr != nil {
			return
		}
		cmd := exec.Command("go", "build", "-o", filepath.Join(shimDir, "shim"), "../../../cmd/shim")
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			shimErr = err
			t.Logf("build shim: %s", out)
		}
	})
	if shimErr != nil {
		t.Fatalf("build shim: %v", shimErr)
	}
	return filepath.Join(shimDir, "shim")
}

// env is one node: a jail directory, template artifacts, and fake binaries.
type env struct {
	t    *testing.T
	d    *Driver
	cfg  Config
	base string
	ctl  string // faults to inject, and the record of calls
	tmpl string // the template root

	mu     sync.Mutex
	owners map[string]int // chroot path -> uid it was last given to
}

// newEnv starts a node with a guest agent ready to answer.
func newEnv(t *testing.T, opts ...func(*Config)) *env {
	t.Helper()
	// Not t.TempDir: test names make it too long for the shim's socket path.
	dir, err := os.MkdirTemp("", "fc")
	if err != nil {
		t.Fatal(err)
	}
	e := &env{
		t: t, base: filepath.Join(dir, "jail"), ctl: filepath.Join(dir, "ctl"),
		tmpl: filepath.Join(dir, "templates"), owners: map[string]int{},
	}
	t.Cleanup(func() {
		jails, err := e.d.listJails()
		if err != nil {
			t.Errorf("list jails: %v", err)
		}
		for _, j := range jails {
			if err := e.d.killJail(j); err != nil {
				t.Errorf("left a fake vmm behind: %v", err)
			}
		}
		os.RemoveAll(dir)
	})
	for _, p := range []string{e.base, e.ctl, e.tmpl, filepath.Join(e.ctl, "guestfs", "etc"), filepath.Join(dir, "cgroup")} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	e.writeFile(filepath.Join(e.tmpl, "rootfs.ext4"), "PRISTINE-TEMPLATE")
	e.writeFile(filepath.Join(e.tmpl, "vmlinux"), "kernel")

	e.cfg = Config{
		FirecrackerBin: writeFakeBin(t, dir, "firecracker", e.ctl),
		JailerBin:      writeFakeBin(t, dir, "jailer", e.ctl),
		JailBaseDir:    e.base,
		TemplateRoots:  []string{e.tmpl},
		PollInterval:   20 * time.Millisecond,
		Log:            logging.New("error"),
	}
	for _, o := range opts {
		o(&e.cfg)
	}
	e.restartNoded()

	shim := exec.Command(shimPath(t), "--unix", filepath.Join(e.ctl, "guest.sock"), "--root", filepath.Join(e.ctl, "guestfs"))
	if err := shim.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = shim.Process.Kill(); _ = shim.Wait() })
	e.eventually("guest agent socket", func() bool {
		_, err := os.Stat(filepath.Join(e.ctl, "guest.sock"))
		return err == nil
	})
	return e
}

// restartNoded replaces the driver with a new one that remembers nothing, as
// after a crash of noded.
func (e *env) restartNoded() {
	d := NewDriver(e.cfg)
	d.host = hostPaths{cgroup: filepath.Join(filepath.Dir(e.base), "cgroup")}
	d.hostCheck = func() error { return nil }
	d.rootLink = "cwd"
	d.chown = func(r *os.Root, name string, uid, gid int) error {
		e.mu.Lock()
		e.owners["/"+name] = uid
		e.mu.Unlock()
		if os.Geteuid() == 0 {
			return r.Lchown(name, uid, gid)
		}
		return nil
	}
	e.d = d
}

func (e *env) spec(id string) vmm.Spec {
	return vmm.Spec{ID: id, Template: vmm.TemplateSpec{
		Name: "t", RootfsPath: filepath.Join(e.tmpl, "rootfs.ext4"),
		KernelPath: filepath.Join(e.tmpl, "vmlinux"), MemMiB: 512, VCPUs: 2,
	}}
}

func (e *env) jail(id string) jailDirs { return jailDirs{base: e.base, id: id} }
func (e *env) disk(id string) string   { return e.jail(id).hostPath(fcDiskInChroot) }

func (e *env) create(id string) *machine {
	e.t.Helper()
	m, err := e.d.Create(context.Background(), e.spec(id))
	if err != nil {
		e.t.Fatalf("create: %v", err)
	}
	return m.(*machine)
}

func (e *env) pause(m *machine) string {
	e.t.Helper()
	ref, err := m.Pause(context.Background(), "")
	if err != nil {
		e.t.Fatalf("pause: %v", err)
	}
	return ref
}

func (e *env) restore(id, ref string) (*machine, error) {
	mem, snap, _ := strings.Cut(ref, "|")
	m, err := e.d.Restore(context.Background(), e.spec(id), mem, snap)
	if err != nil {
		return nil, err
	}
	return m.(*machine), nil
}

func (e *env) mustRestore(id, ref string) *machine {
	e.t.Helper()
	m, err := e.restore(id, ref)
	if err != nil {
		e.t.Fatalf("restore: %v", err)
	}
	return m
}

// inject turns a fault on; the returned function turns it off again.
func (e *env) inject(name string) (stop func()) {
	e.t.Helper()
	p := filepath.Join(e.ctl, name)
	e.writeFile(p, "")
	return func() { os.Remove(p) }
}

func (e *env) writeFile(path, content string) {
	e.t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) readFile(path string) string {
	e.t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		e.t.Fatal(err)
	}
	return string(b)
}

func (e *env) calls() []apiCall {
	e.t.Helper()
	b, err := os.ReadFile(filepath.Join(e.ctl, "calls"))
	if err != nil && !os.IsNotExist(err) {
		e.t.Fatal(err)
	}
	var out []apiCall
	for line := range strings.Lines(string(b)) {
		var c apiCall
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func (e *env) callKeys() []string {
	var keys []string
	for _, c := range e.calls() {
		keys = append(keys, c.key())
	}
	return keys
}

// lastBody decodes the newest request to an endpoint.
func (e *env) lastBody(key string) map[string]any {
	e.t.Helper()
	var body map[string]any
	for _, c := range e.calls() {
		if c.key() == key {
			body = nil
			if err := json.Unmarshal([]byte(c.Body), &body); err != nil {
				e.t.Fatal(err)
			}
		}
	}
	if body == nil {
		e.t.Fatalf("no %s call was made", key)
	}
	return body
}

func (e *env) noRejections() {
	e.t.Helper()
	for _, c := range e.calls() {
		if c.Rejected != "" {
			e.t.Errorf("the vmm rejected %s: %s", c.key(), c.Rejected)
		}
	}
}

// jailerArgv returns the arguments of every successful jailer run.
func (e *env) jailerArgv() [][]string {
	e.t.Helper()
	var out [][]string
	for line := range strings.Lines(e.readFile(filepath.Join(e.ctl, "jailer-argv"))) {
		out = append(out, strings.Split(strings.TrimSuffix(line, "\n"), "\x1f"))
	}
	return out
}

func argValue(argv []string, name string) string {
	for i, a := range argv {
		if a == name && i+1 < len(argv) {
			return argv[i+1]
		}
	}
	return ""
}

func (e *env) vmState(m *machine) string {
	e.t.Helper()
	info, err := m.cli.GetInstanceInfo(context.Background())
	if err != nil {
		e.t.Fatalf("instance info: %v", err)
	}
	return info.State
}

func (e *env) vmmCount(id string) int {
	e.t.Helper()
	procs, err := findJailProcs(e.d.rootLink, e.jail(id).root())
	if err != nil {
		e.t.Fatal(err)
	}
	for _, p := range procs {
		p.release()
	}
	return len(procs)
}

func (e *env) eventually(what string, cond func() bool) {
	e.t.Helper()
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.t.Fatalf("timed out waiting for: %s", what)
}

func isDone(m vmm.Machine) bool {
	select {
	case <-m.Done():
		return true
	default:
		return false
	}
}

func run(t *testing.T, m vmm.Machine, script string) string {
	t.Helper()
	h, err := m.Exec(context.Background(), vmm.ExecSpec{Argv: []string{"/bin/sh", "-c", script}})
	if err != nil {
		t.Fatalf("exec: %v", err)
	}
	out, _ := io.ReadAll(h.Stdout)
	select {
	case ei := <-h.ExitCh:
		if ei.Code != 0 {
			t.Fatalf("exec exited %d: %s", ei.Code, out)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("exec never exited")
	}
	return string(bytes.TrimSpace(out))
}
