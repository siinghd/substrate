package firecracker

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/pathguard"
	"github.com/substrate-sh/substrate/internal/vmm"
)

func TestDriverCreateCallSequence(t *testing.T) {
	e := newEnv(t)
	m := e.create("sb_fctest1234567")

	want := []string{"PUT /boot-source", "PUT /machine-config", "PUT /drives/rootfs", "PUT /vsock", "PUT /actions"}
	if got := e.callKeys(); !slices.Equal(got, want) {
		t.Fatalf("calls = %v, want %v", got, want)
	}
	e.noRejections()
	if out := run(t, m, "echo hello-fc-driver"); out != "hello-fc-driver" {
		t.Fatalf("exec output = %q", out)
	}
}

// TestJailerArguments covers F78 and G34. The fake jailer already refuses what
// the real one would; this pins the values it cannot judge.
func TestJailerArguments(t *testing.T) {
	e := newEnv(t)
	e.writeFile(filepath.Join(e.base, "ns"), "")
	spec := e.spec("sb_jailerargs001")
	spec.Net = &vmm.NetInfo{NSPath: filepath.Join(e.base, "ns"), TapName: "tap0"}
	if _, err := e.d.Create(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	argv := e.jailerArgv()[0]
	for name, want := range map[string]string{
		"--id":              "sb-jailerargs001", // the jailer rejects '_'
		"--chroot-base-dir": e.jail(spec.ID).tree(),
		"--cgroup-version":  "2",
		"--parent-cgroup":   "substrate",
		"--resource-limit":  "fsize=" + strconv.Itoa(512<<20), // RAM is larger than the disk here
		"--netns":           spec.Net.NSPath,
	} {
		if got := argValue(argv, name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	for _, want := range []string{"memory.max=" + strconv.Itoa(640<<20), "cpu.max=200000 100000", "pids.max=34"} {
		if !slices.Contains(argv, want) {
			t.Errorf("missing --cgroup %s in %q", want, argv)
		}
	}
	if slices.Contains(argv, "--node") || slices.Contains(argv, "--pid-file") {
		t.Errorf("argv holds arguments that do not exist: %q", argv)
	}
}

func TestFileSizeLimitCoversTheDisk(t *testing.T) {
	const disk = 3 << 30
	argv := jailerArgs(jailDirs{base: "/srv/jail", id: "sb_fsizelimit001"}, "/firecracker", "", 1, 1, 512, 1, disk)
	if got := argValue(argv, "--resource-limit"); got != "fsize="+strconv.Itoa(disk) {
		t.Fatalf("limit = %s; a guest could not write the end of its own disk", got)
	}
}

// TestFakeJailerRejectsBadArguments keeps the double honest: these are the
// mistakes the driver used to make while its tests passed.
func TestFakeJailerRejectsBadArguments(t *testing.T) {
	e := newEnv(t)
	good := jailerArgs(e.jail("sb_fakejailer001"), e.cfg.FirecrackerBin, "", 100000, 100000, 64, 1, 1)
	if err := os.MkdirAll(e.jail("sb_fakejailer001").chrootBase(), 0o700); err != nil {
		t.Fatal(err)
	}
	replace := func(old, new string) []string {
		out := slices.Clone(good)
		out[slices.Index(out, old)] = new
		return out
	}
	for name, tc := range map[string]struct {
		argv []string
		want string
	}{
		"underscore in id": {replace("sb-fakejailer001", "sb_fakejailer001"), "invalid char (_) at position 2"},
		"--node":           {append([]string{"--node", "0"}, good...), "'--node' which wasn't expected"},
		"duplicate":        {append([]string{"--uid", "1"}, good...), "more than once"},
		"cgroup format":    {replace("cpu.max=100000 100000", "cpu.max"), "invalid format"},
		"base dir missing": {replace(e.jail("sb_fakejailer001").chrootBase(), "/nonexistent"), "no such file"},
	} {
		out, err := exec.Command(e.cfg.JailerBin, tc.argv...).CombinedOutput()
		if err == nil || !strings.Contains(string(out), tc.want) {
			t.Errorf("%s: err=%v output=%q, want %q", name, err, out, tc.want)
		}
	}
	// And --pid-file, which Firecracker does not know.
	_, err := parseArgs([]string{"--api-sock", "/api.sock", "--pid-file", "/x"}, firecrackerArgKinds)
	if err == nil {
		t.Error("the fake firecracker accepts --pid-file")
	}
}

// TestJailLayoutIsSelfConsistent pins the one rule the layout has: the VMM sees
// a path P inside its chroot, and the host sees that same file at root()+P.
func TestJailLayoutIsSelfConsistent(t *testing.T) {
	j := jailDirs{base: "/srv/jail", id: "sb_layout0000001"}
	if want := filepath.Join(j.chrootBase(), "firecracker", "sb-layout0000001", "root"); j.root() != want {
		t.Fatalf("root() = %q, but the jailer given --chroot-base-dir %q would create %q", j.root(), j.chrootBase(), want)
	}
	for _, p := range []string{fcDiskInChroot, fcKernelInChroot, fcSnapshotsInChroot, fcAPISockInChroot, fcVsockUDSInChroot, fcPidFileInChroot} {
		host := j.hostPath(p)
		if host != j.root()+p || !strings.HasPrefix(host, j.tree()+"/") {
			t.Errorf("chroot path %q maps to %q", p, host)
		}
	}
	// What the VMM must not be able to change stays outside its chroot.
	for _, p := range []string{j.uidFile(), j.diskMarker()} {
		if strings.HasPrefix(p, j.root()) {
			t.Errorf("%s is inside the chroot", p)
		}
	}
}

// TestBootArgs covers the driver side of F92.
func TestBootArgs(t *testing.T) {
	e := newEnv(t)
	e.create("sb_bootargsno001")
	if args := e.lastBody("PUT /boot-source")["boot_args"].(string); strings.Contains(args, "ip=") || strings.Contains(args, "vmgenid") {
		t.Errorf("boot args without a network = %q", args)
	}
	spec := e.spec("sb_bootargsnet01")
	e.writeFile(filepath.Join(e.base, "ns"), "")
	spec.Net = &vmm.NetInfo{NSPath: filepath.Join(e.base, "ns"), TapName: "tap0"}
	if _, err := e.d.Create(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	args := strings.Fields(e.lastBody("PUT /boot-source")["boot_args"].(string))
	if !slices.Contains(args, "ip=169.254.0.2::169.254.0.1:255.255.255.252::eth0:off") {
		t.Errorf("boot args = %q; the guest would have no address", args)
	}
	if tap := e.lastBody("PUT /network-interfaces/eth0")["host_dev_name"]; tap != "tap0" {
		t.Errorf("tap = %v", tap)
	}
}

// TestVsockCIDIsRealAndUnique: CIDs 0 to 2 are reserved, and uniqueness is a
// property of one node's allocator.
func TestVsockCIDIsRealAndUnique(t *testing.T) {
	e := newEnv(t)
	seen := map[float64]bool{}
	for _, id := range []string{"sb_cid0000000001", "sb_cid0000000002", "sb_cid0000000003"} {
		e.create(id)
		v := e.lastBody("PUT /vsock")
		cid := v["guest_cid"].(float64)
		if cid < 3 || seen[cid] {
			t.Fatalf("guest CID %v is reserved or was reused (seen %v)", cid, seen)
		}
		seen[cid] = true
		if v["uds_path"] != fcVsockUDSInChroot {
			t.Fatalf("uds_path = %v", v["uds_path"])
		}
	}
}

// TestTemplatePathsAreConfined covers the driver side of F1.
func TestTemplatePathsAreConfined(t *testing.T) {
	e := newEnv(t)
	secret := filepath.Join(filepath.Dir(e.tmpl), "secret")
	e.writeFile(secret, "node secret")
	link := filepath.Join(e.tmpl, "link.ext4")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	const id = "sb_confined00001"
	for name, change := range map[string]func(*vmm.TemplateSpec){
		"rootfs outside":        func(s *vmm.TemplateSpec) { s.RootfsPath = secret },
		"rootfs symlinked away": func(s *vmm.TemplateSpec) { s.RootfsPath = link },
		"kernel outside":        func(s *vmm.TemplateSpec) { s.KernelPath = secret },
	} {
		spec := e.spec(id)
		change(&spec.Template)
		if _, err := e.d.Create(context.Background(), spec); !errors.Is(err, pathguard.ErrOutsideRoots) {
			t.Errorf("%s: err = %v, want ErrOutsideRoots", name, err)
		}
		if err := e.d.Cleanup(context.Background(), id); err != nil {
			t.Fatal(err)
		}
	}
	// A directory or device inside the roots is no disk image either.
	spec := e.spec(id)
	spec.Template.RootfsPath = filepath.Join(e.tmpl, "dir")
	if err := os.Mkdir(spec.Template.RootfsPath, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.Create(context.Background(), spec); err == nil {
		t.Error("a directory was accepted as a rootfs")
	}
	// No roots configured means no template path at all.
	e.cfg.TemplateRoots = nil
	e.restartNoded()
	if _, err := e.d.Create(context.Background(), e.spec(id)); !errors.Is(err, pathguard.ErrOutsideRoots) {
		t.Errorf("without roots: err = %v, want ErrOutsideRoots", err)
	}
}

func TestDefaultKernel(t *testing.T) {
	e := newEnv(t)
	spec := e.spec("sb_nokernel00001")
	spec.Template.KernelPath = ""
	if _, err := e.d.Create(context.Background(), spec); err == nil {
		t.Fatal("booted without any kernel")
	}
	// The operator's own default does not have to be in a template root.
	e.cfg.KernelImage = filepath.Join(filepath.Dir(e.tmpl), "vmlinux-default")
	e.writeFile(e.cfg.KernelImage, "default kernel")
	e.restartNoded()
	if _, err := e.d.Create(context.Background(), spec); err != nil {
		t.Fatal(err)
	}
	if got := e.readFile(e.jail(spec.ID).hostPath(fcKernelInChroot)); got != "default kernel" {
		t.Fatalf("kernel = %q", got)
	}
}

// TestJailFilesBelongToTheVMM covers F81: ownership, and that the kernel is a
// private copy which is never given away.
func TestJailFilesBelongToTheVMM(t *testing.T) {
	e := newEnv(t)
	const id = "sb_owner00000001"
	m := e.create(id)
	uid, _, err := readUIDFile(e.jail(id).uidFile())
	if err != nil || uid < firstUID {
		t.Fatalf("uid = %d, %v", uid, err)
	}
	if got := argValue(e.jailerArgv()[0], "--uid"); got != strconv.Itoa(int(uid)) {
		t.Errorf("the vmm runs as %s, but its files belong to %d", got, uid)
	}
	for _, p := range []string{fcFsInChroot, fcSnapshotsInChroot, fcDiskInChroot} {
		if e.owners[p] != int(uid) {
			t.Errorf("%s was given to uid %d, want %d", p, e.owners[p], uid)
		}
	}
	if _, ok := e.owners[fcKernelInChroot]; ok {
		t.Error("the kernel was handed to the vmm")
	}
	src, _ := os.Stat(filepath.Join(e.tmpl, "vmlinux"))
	dst, err := os.Stat(e.jail(id).hostPath(fcKernelInChroot))
	if err != nil || os.SameFile(src, dst) {
		t.Errorf("the kernel in the jail is a hard link to the shared image (%v)", err)
	}

	// The same uid after a pause, a noded restart and a resume.
	ref := e.pause(m)
	e.restartNoded()
	e.mustRestore(id, ref)
	if got, _, _ := readUIDFile(e.jail(id).uidFile()); got != uid || argValue(e.jailerArgv()[1], "--uid") != strconv.Itoa(int(uid)) {
		t.Errorf("uid changed from %d to %d across a resume", uid, got)
	}
}

func TestUIDsAreNotShared(t *testing.T) {
	e := newEnv(t)
	uidOf := func(id string) uint32 {
		t.Helper()
		j := e.jail(id)
		if err := os.MkdirAll(j.tree(), 0o700); err != nil {
			t.Fatal(err)
		}
		uid, _, err := e.d.uidFor(j)
		if err != nil {
			t.Fatal(err)
		}
		return uid
	}
	a := uidOf("sb_uid0000000001")
	e.restartNoded() // the counter starts over
	b := uidOf("sb_uid0000000002")
	if a == b {
		t.Fatalf("two sandboxes share uid %d after a restart", a)
	}
	if again := uidOf("sb_uid0000000001"); again != a {
		t.Fatalf("uid of an existing sandbox changed from %d to %d", a, again)
	}
	// A damaged record must not lead to a guess.
	e.writeFile(e.jail("sb_uid0000000002").uidFile(), "garbage")
	e.restartNoded()
	if _, _, err := e.d.uidFor(e.jail("sb_uid0000000003")); err == nil {
		t.Fatal("allocated a uid although an existing one is unreadable")
	}
}

// The jailer daemonizes, so a start that fails late must stop the VMM itself.
func TestCreateErrorDoesNotOrphanTheVMM(t *testing.T) {
	for _, fault := range []string{"guest-down", "guest-mute", "die-at-start"} {
		t.Run(fault, func(t *testing.T) {
			e := newEnv(t)
			e.d.guestWait = 300 * time.Millisecond
			e.inject(fault)
			const id = "sb_orphan0000001"
			if _, err := e.d.Create(context.Background(), e.spec(id)); err == nil {
				t.Fatal("create succeeded")
			} else if fault == "die-at-start" && !strings.Contains(err.Error(), "injected startup failure") {
				t.Errorf("the error hides firecracker's own log: %v", err)
			}
			if n := e.vmmCount(id); n != 0 {
				t.Fatalf("%d vmm processes left after a failed create", n)
			}
		})
	}
}

// TestAbandonClosesTheSession covers F98: the session must go even when the VMM
// cannot be stopped, or its goroutines and socket leak once per retry.
func TestAbandonClosesTheSession(t *testing.T) {
	host, guest := net.Pipe()
	defer guest.Close()
	sess := vmm.NewGuestSession(host)
	l := &launched{proc: unkillable(), cli: NewClient(nil)}
	cause := errors.New("handshake failed")
	err := l.abandon(sess, cause)
	if !errors.Is(err, cause) || !errors.Is(err, syscall.EBADF) {
		t.Errorf("err = %v, want both the cause and the kill failure", err)
	}
	select {
	case <-sess.Done():
	default:
		t.Fatal("session still open")
	}
}

// unkillable is a handle whose signals fail, like a VMM stuck in the kernel.
func unkillable() *vmmProc { return &vmmProc{pid: 1 << 30, fd: -1} }

// TestInJailSocketsAreNotFollowedOut: the VMM owns the directories its sockets
// are in. A symlink there must not make noded talk to another sandbox's guest.
func TestInJailSocketsAreNotFollowedOut(t *testing.T) {
	e := newEnv(t)
	j := e.jail("sb_symlink000001")
	if err := os.MkdirAll(j.hostPath("/run"), 0o700); err != nil {
		t.Fatal(err)
	}
	dial := dialInJail(j, fcVsockUDSInChroot)
	other := filepath.Join(e.ctl, "guest.sock")
	if err := os.Symlink(other, j.hostPath(fcVsockUDSInChroot)); err != nil {
		t.Fatal(err)
	}
	if c, err := dial(context.Background()); err == nil {
		c.Close()
		t.Error("followed a symlinked socket")
	}
	// The same through a symlinked directory.
	if err := os.RemoveAll(j.hostPath("/run")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(e.ctl, j.hostPath("/run")); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(e.ctl, "vsock.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if c, err := dial(context.Background()); err == nil {
		c.Close()
		t.Error("followed a symlinked directory")
	}
}

func TestRefusesHostileID(t *testing.T) {
	e := newEnv(t)
	victim := filepath.Join(filepath.Dir(e.base), "important")
	if err := os.MkdirAll(victim, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"../important", "..", "/", "sb_../../etc", ""} {
		if err := e.d.Cleanup(context.Background(), id); err == nil {
			t.Errorf("cleanup accepted hostile id %q", id)
		}
		if _, err := e.d.Create(context.Background(), e.spec(id)); err == nil {
			t.Errorf("create accepted hostile id %q", id)
		}
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("a hostile id removed an unrelated directory: %v", err)
	}
	// With a relative base, a valid id would resolve against the working dir.
	if err := NewDriver(Config{}).Cleanup(context.Background(), "sb_0123456789012"); err == nil {
		t.Error("cleanup ran without a jail base dir")
	}
}

func TestReady(t *testing.T) {
	e := newEnv(t)
	if err := e.d.Ready(context.Background()); os.Geteuid() != 0 && (err == nil || !strings.Contains(err.Error(), "root")) {
		t.Errorf("unprivileged Ready = %v, want it to ask for root", err)
	}
	if _, _, err := e.d.runtimeBins(context.Background()); err != nil {
		t.Fatalf("supported pair refused: %v", err)
	}

	// An upgrade in place is noticed, and refused even by a direct Create.
	e.writeFile(filepath.Join(e.ctl, "fc-version"), "v1.10.1")
	touch(t, e.cfg.FirecrackerBin)
	if _, err := e.d.Create(context.Background(), e.spec("sb_version000001")); err == nil || !strings.Contains(err.Error(), "v1.10.1 is not supported") {
		t.Errorf("unsupported release: err = %v", err)
	}
	e.writeFile(filepath.Join(e.ctl, "fc-version"), "v1.18.1")
	if _, _, err := e.d.runtimeBins(context.Background()); err == nil || !strings.Contains(err.Error(), "same release") {
		t.Errorf("mismatched pair: err = %v", err)
	}

	// The jailer derives the chroot path from the resolved file name.
	versioned := filepath.Join(filepath.Dir(e.cfg.FirecrackerBin), "firecracker-v1.18.0")
	if err := os.Rename(e.cfg.FirecrackerBin, versioned); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(versioned, e.cfg.FirecrackerBin); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.d.runtimeBins(context.Background()); err == nil || !strings.Contains(err.Error(), "file name") {
		t.Errorf("versioned name: err = %v", err)
	}
	e.cfg.JailerBin = "/nonexistent/jailer"
	e.restartNoded()
	if _, _, err := e.d.runtimeBins(context.Background()); err == nil {
		t.Error("a missing binary was accepted")
	}
}

func touch(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestCheckHostPaths(t *testing.T) {
	dir := t.TempDir()
	h := hostPaths{kvm: filepath.Join(dir, "kvm"), tun: filepath.Join(dir, "tun"), cgroup: dir}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(want string) {
		t.Helper()
		if err := checkHostPaths(h, filepath.Join(dir, "jail")); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to mention %q", err, want)
		}
	}
	expect("kvm")
	write("kvm", "")
	expect("tun")
	write("tun", "")
	expect("cgroup v2")
	write("cgroup.controllers", "cpuset cpu memory\n")
	expect(`"pids"`)
	write("cgroup.controllers", "cpuset cpu memory pids\n")
	if err := checkHostPaths(h, filepath.Join(dir, "jail")); err != nil {
		t.Error(err)
	}
	if err := checkHostPaths(h, "/proc/nope"); err == nil {
		t.Error("an unusable jail base dir was accepted")
	}
}
