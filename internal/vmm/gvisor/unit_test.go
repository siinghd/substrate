package gvisor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/pathguard"
	"github.com/substrate-sh/substrate/internal/proto"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// These tests run the real driver against a stub runsc, a directory standing
// in for cgroupfs and no-op mounts, so they need neither root nor gVisor.

const testID = "sb_unit000000001"

// stubRunsc records every call. A "sandbox" is a sleep process plus a cgroup
// directory. Files in $DIR switch failures on.
const stubRunsc = `#!/bin/sh
DIR='%s'; SLICE='%s'
echo "$*" >> "$DIR/calls"; echo "$0 $*" >> "$DIR/bins"
shift 2
for cid; do :; done
leaf="$SLICE/$cid"
case " $* " in
*" --version "*) echo "runsc version stub" ;;
*" list "*) cat "$DIR/list" 2>/dev/null; exit 0 ;;
*" pause "*) [ -e "$DIR/fail-pause" ] && { echo "no" >&2; exit 1; } ; touch "$DIR/frozen" ;;
*" resume "*) [ -e "$DIR/fail-resume" ] && { echo "no" >&2; exit 1; } ; rm -f "$DIR/frozen"; cp "$leaf/cpu.max" "$DIR/resumed-with" ;;
*" checkpoint "*)
  [ -e "$DIR/frozen" ] || { echo "not frozen" >&2; exit 1; }
  while [ $# -gt 0 ]; do [ "$1" = --image-path ] && img="$2"; shift; done
  echo half > "$img/pages.img"
  echo "800000 100000" > "$leaf/cpu.max" # like runsc since 2026, until it is done
  [ -e "$DIR/fail-checkpoint" ] && { echo "no space left" >&2; exit 1; }
  echo pages > "$img/pages.img" ;;
*" restore "*)
  rm -f "$DIR/frozen"
  cp -r "$DIR/limits" "$leaf"
  while [ $# -gt 0 ]; do
    [ "$1" = --pid-file ] && pidfile="$2"; [ "$1" = --image-path ] && img="$2"; shift
  done
  [ "$(cat "$img/pages.img")" = pages ] || { echo "bad image" >&2; exit 1; }
  sleep 300 & echo $! > "$pidfile"; cp "$pidfile" "$DIR/pid" ;;
*" run "*)
  [ -e "$leaf" ] && touch "$DIR/leaf-existed"
  cp -r "$DIR/limits" "$leaf"
  while [ $# -gt 0 ]; do [ "$1" = --pid-file ] && pidfile="$2"; shift; done
  sleep 300 & echo $! > "$pidfile"; cp "$pidfile" "$DIR/pid" ;;
*" state "*)
  [ -e "$DIR/fail-state" ] && { echo "timed out" >&2; exit 1; }
  pid=$(cat "$DIR/pid")
  kill -0 "$pid" 2>/dev/null || { echo "file does not exist" >&2; exit 1; }
  echo "a warning" >&2
  status=running; [ -e "$DIR/frozen" ] && status=paused
  echo "{\"status\":\"$status\",\"pid\":$pid}" ;;
*" delete "*)
  if [ -e "$DIR/fail-delete" ] && [ "$(cat "$leaf/cgroup.kill" 2>/dev/null)" != 1 ]; then
    echo "control server unreachable" >&2; exit 1
  fi
  # Like runsc, only remove the cgroup of a container it knows.
  [ -e "$DIR/pid" ] && { kill "$(cat "$DIR/pid")" 2>/dev/null; rm -rf "$leaf"; } ;;
esac
exit 0
`

type fixture struct {
	*Driver
	t       *testing.T
	dir     string // the stub's directory
	rootfs  string
	mounted map[string]bool
	disk    *fakeDisks
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	base := t.TempDir()
	mk := func(parts ...string) string {
		p := filepath.Join(append([]string{base}, parts...)...)
		must(t, os.MkdirAll(p, 0o755))
		return p
	}
	stub, cg := mk("stub"), mk("cg")
	slice := mk("cg", "test.slice")
	write(t, filepath.Join(cg, "cgroup.controllers"), "cpuset cpu io memory pids\n")
	write(t, filepath.Join(cg, "cgroup.subtree_control"), "cpu memory pids\n")
	for _, f := range []string{"cgroup.subtree_control", "memory.max", "memory.swap.max", "cpu.max", "cpu.weight", "pids.max"} {
		write(t, filepath.Join(slice, f), "max\n")
	}
	limits := mk("stub", "limits")
	write(t, filepath.Join(limits, "memory.max"), "268435456\n")
	write(t, filepath.Join(limits, "memory.swap.max"), "0\n")
	write(t, filepath.Join(limits, "cpu.max"), "200000 100000\n")
	write(t, filepath.Join(limits, "pids.max"), "512\n")
	write(t, filepath.Join(limits, "cgroup.kill"), "")
	runsc := filepath.Join(stub, "runsc")
	must(t, os.WriteFile(runsc, fmt.Appendf(nil, stubRunsc, stub, slice), 0o755))
	shim := filepath.Join(stub, "shim")
	must(t, os.WriteFile(shim, []byte("#!/bin/sh\n"), 0o755))

	sock, err := os.MkdirTemp("/tmp", "gvu") // unix socket paths must be short
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(sock) })

	f := &fixture{t: t, dir: stub, rootfs: mk("roots", "alpine"), mounted: map[string]bool{}}
	f.Driver = NewDriver(Config{
		RunscBin: runsc, ShimBin: shim,
		StateDir: mk("state"), BundleDir: mk("bundles"), TemplateDir: mk("templates"), SockDir: sock,
		DiskDir: mk("disks"), OverlaySizeMiB: 100,
		TemplateRoots: []string{mk("roots")}, CgroupParent: "test.slice",
		DNS: []string{"1.1.1.1"},
		Log: func(msg string, kv ...any) { t.Logf("%s %v", msg, kv) },
	})
	f.cg.root = cg
	var mu sync.Mutex // Recover stops several sandboxes at once
	f.mountSock = func(dir string) error { mu.Lock(); defer mu.Unlock(); f.mounted[dir] = true; return nil }
	f.unmountSock = func(dir string) error { mu.Lock(); defer mu.Unlock(); delete(f.mounted, dir); return nil }
	f.openSock = func(id string, _ uint64) (*os.File, error) { return os.Open(f.sockPath(id)) }
	f.disk = newFakeDisks(t)
	f.disks.ops, f.disks.lockWait = f.disk, 100*time.Millisecond
	f.disks.freeBytes = func(string) (int64, error) { return 1 << 40, nil }
	f.reacceptWindow, f.reacceptPoll = 600*time.Millisecond, 50*time.Millisecond
	t.Cleanup(f.killSentry)
	return f
}

func (f *fixture) killSentry() {
	if b, err := os.ReadFile(filepath.Join(f.dir, "pid")); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 1 {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	}
}

func (f *fixture) flag(name string)   { write(f.t, filepath.Join(f.dir, name), "x") }
func (f *fixture) unflag(name string) { must(f.t, os.Remove(filepath.Join(f.dir, name))) }

func (f *fixture) calls(verb string) (n int) {
	b, _ := os.ReadFile(filepath.Join(f.dir, "calls"))
	for line := range strings.Lines(string(b)) {
		if slices.Contains(strings.Fields(line), verb) {
			n++
		}
	}
	return n
}

func (f *fixture) spec() vmm.Spec {
	return vmm.Spec{ID: testID, Template: vmm.TemplateSpec{RootfsPath: f.rootfs, MemMiB: 256, VCPUs: 2}}
}

// create starts a sandbox with an in-process agent answering for the guest.
func (f *fixture) create() *machine {
	f.t.Helper()
	dir := f.sockPath(testID)
	go func() {
		token := waitForToken(filepath.Join(dir, agentToken))
		if conn := dialSoon(filepath.Join(dir, agentSock)); conn != nil {
			serveAgent(conn, token)
		}
	}()
	m, err := f.Create(context.Background(), f.spec())
	if err != nil {
		f.t.Fatalf("Create: %v", err)
	}
	f.t.Cleanup(func() { _ = m.Kill() })
	return m.(*machine)
}

func waitForToken(path string) string {
	for range 1000 {
		if b, err := os.ReadFile(path); err == nil && len(b) == 64 {
			_ = os.Remove(path)
			return string(b)
		}
		time.Sleep(5 * time.Millisecond)
	}
	return ""
}

func dialSoon(path string) net.Conn {
	for range 1000 {
		if c, err := net.Dial("unix", path); err == nil {
			return c
		}
		time.Sleep(5 * time.Millisecond)
	}
	return nil
}

// serveAgent says hello and ends each exec 300ms after it starts.
func serveAgent(conn net.Conn, token string) {
	mux := proto.NewMux(conn, false)
	if _, err := mux.Open(proto.OpHello, proto.Encode(proto.Hello{Proto: 1, Agent: "test", Token: token})); err != nil {
		return
	}
	for {
		st, err := mux.Accept()
		if err != nil {
			return
		}
		go func() {
			if fr, err := st.Recv(); err != nil || fr.Op != proto.OpExecReq {
				return
			}
			time.Sleep(300 * time.Millisecond)
			_ = st.Send(proto.OpExecExit, proto.Encode(proto.ExecExit{Code: 0}))
		}()
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, content string) {
	t.Helper()
	must(t, os.WriteFile(path, []byte(content), 0o644))
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	must(t, err)
	return strings.TrimSpace(string(b))
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// F56: the guest can write to its socket directory, so a link it planted at
// the token's name must not redirect the next root-owned write.
func TestCreateDoesNotFollowGuestPlantedSymlink(t *testing.T) {
	f := newFixture(t)
	victim := filepath.Join(t.TempDir(), "passwd")
	write(t, victim, "root:x:0:0")
	must(t, os.Mkdir(f.sockPath(testID), 0o700))
	must(t, os.Symlink(victim, filepath.Join(f.sockPath(testID), agentToken)))

	f.create()
	if got := read(t, victim); got != "root:x:0:0" {
		t.Fatalf("host file overwritten through a guest symlink: %q", got)
	}
}

// F56: even if staging were raced, the write itself refuses existing names.
func TestWriteTokenRefusesExistingPath(t *testing.T) {
	dir := t.TempDir()
	victim, link := filepath.Join(dir, "victim"), filepath.Join(dir, "token")
	write(t, victim, "keep")
	must(t, os.Symlink(victim, link))
	if err := writeToken(link, "secret"); err == nil {
		t.Error("wrote through a symlink")
	}
	if got := read(t, victim); got != "keep" {
		t.Errorf("victim = %q", got)
	}
}

// F56: a container that may still be running can still write to the socket
// directory, so nothing may be staged until it is known to be gone.
func TestCreateFailsWhenPreviousContainerSurvives(t *testing.T) {
	f := newFixture(t)
	f.flag("fail-delete")
	keep := filepath.Join(f.sockPath(testID), "old")
	must(t, os.Mkdir(f.sockPath(testID), 0o700))
	write(t, keep, "x")
	if _, err := f.Create(context.Background(), f.spec()); err == nil {
		t.Fatal("Create went ahead although the old container could not be removed")
	}
	if !exists(keep) || f.calls("run") != 0 {
		t.Error("Create touched the sandbox before the old container was gone")
	}
}

// F59: the socket directory must be its own small mount, released with the sandbox.
func TestSocketDirIsMountedAndReleased(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	dir := f.sockPath(testID)
	if !f.mounted[dir] {
		t.Fatal("the guest-writable socket directory is not a size-capped mount")
	}
	must(t, m.Kill())
	if f.mounted[dir] || exists(dir) {
		t.Error("socket mount leaked after Kill")
	}

	f.mountSock = func(string) error { return errors.New("no tmpfs") }
	if _, err := f.Create(context.Background(), f.spec()); err == nil {
		t.Error("Create ran a sandbox without the cap")
	}
	if exists(dir) || exists(f.bundlePath(testID)) {
		t.Error("failed Create left files behind")
	}
}

// F57: paths are checked when used, not just when registered.
func TestTemplateOutsideRootsIsRefused(t *testing.T) {
	f := newFixture(t)
	outside := t.TempDir()
	link := filepath.Join(filepath.Dir(f.rootfs), "link")
	must(t, os.Symlink(outside, link))
	for _, p := range []string{outside, "/", "/etc", link, filepath.Dir(f.rootfs)} {
		if _, err := f.prepareTemplate(p); !errors.Is(err, pathguard.ErrOutsideRoots) {
			t.Errorf("prepareTemplate(%q) = %v, want ErrOutsideRoots", p, err)
		}
	}
	if _, err := f.prepareTemplate(""); err == nil {
		t.Error("an empty rootfs path was accepted")
	}
	f.cfg.TemplateRoots = nil
	if _, err := f.prepareTemplate(f.rootfs); !errors.Is(err, pathguard.ErrOutsideRoots) {
		t.Errorf("without roots: %v, want ErrOutsideRoots", err)
	}
}

// F75 and G25: /tmp must not be empty, and mount points must be real files
// even when the image links them somewhere else -- including onto the host.
func TestPreparedTemplateLayout(t *testing.T) {
	f := newFixture(t)
	victim := filepath.Join(t.TempDir(), "host-file")
	write(t, victim, "host")
	must(t, os.Mkdir(filepath.Join(f.rootfs, "etc"), 0o755))
	must(t, os.Symlink(victim, filepath.Join(f.rootfs, "etc/resolv.conf")))
	must(t, os.Symlink(victim, filepath.Join(f.rootfs, shimInGuest)))
	must(t, os.Symlink(filepath.Dir(victim), filepath.Join(f.rootfs, "tmp")))
	write(t, filepath.Join(f.rootfs, "etc/hosts"), "from image")

	dst, err := f.prepareTemplate(f.rootfs)
	must(t, err)
	tmp, err := os.Lstat(filepath.Join(dst, "tmp"))
	must(t, err)
	if want := os.ModeDir | os.ModeSticky | 0o777; tmp.Mode() != want {
		t.Errorf("/tmp mode = %v, want %v", tmp.Mode(), want)
	}
	for _, name := range []string{"etc/resolv.conf", "etc/hosts", shimInGuest, tmpPlaceholder} {
		if fi, err := os.Lstat(filepath.Join(dst, name)); err != nil || !fi.Mode().IsRegular() {
			t.Errorf("%s is not a regular file (err=%v)", name, err)
		}
	}
	if got := read(t, filepath.Join(dst, "etc/hosts")); got != "from image" {
		t.Errorf("image's own hosts file was lost: %q", got)
	}
	if got := read(t, victim); got != "host" {
		t.Errorf("preparation wrote outside the template: %q", got)
	}
}

// An image whose /etc leads out of the tree must fail, not write to the host.
func TestTemplateWithEscapingEtcIsRefused(t *testing.T) {
	f := newFixture(t)
	host := t.TempDir()
	must(t, os.Symlink(host, filepath.Join(f.rootfs, "etc")))
	if _, err := f.prepareTemplate(f.rootfs); err == nil {
		t.Error("accepted a template whose /etc points outside it")
	}
	if entries, _ := os.ReadDir(host); len(entries) != 0 {
		t.Errorf("wrote %d files outside the template", len(entries))
	}
}

type ociConfig struct {
	Mounts []struct {
		Destination, Source string
		Options             []string
	}
	Linux struct {
		CgroupsPath string
		Resources   struct {
			Memory struct{ Limit, Swap int64 }
			CPU    struct{ Shares, Quota, Period int64 }
			Pids   struct{ Limit int64 }
		}
	}
}

func (f *fixture) config() (c ociConfig) {
	f.t.Helper()
	f.decodeConfig(&c)
	return c
}

func (f *fixture) decodeConfig(into any) {
	f.t.Helper()
	must(f.t, json.Unmarshal([]byte(read(f.t, filepath.Join(f.bundlePath(testID), "config.json"))), into))
}

// F64: every sandbox gets hard limits inside the capped slice.
func TestCreateAppliesLimits(t *testing.T) {
	f := newFixture(t)
	f.cg.memoryMiB, f.cg.cpuMillis = 1024, 3500
	// A leaked cgroup makes runsc skip every limit, so it must go first.
	must(t, os.Mkdir(f.cg.leaf(testID), 0o755))
	m := f.create()

	c := f.config()
	if want := "/test.slice/substrate-" + testID; c.Linux.CgroupsPath != want {
		t.Errorf("cgroupsPath = %q, want %q", c.Linux.CgroupsPath, want)
	}
	r := c.Linux.Resources
	if r.Memory.Limit != 256<<20 || r.Memory.Swap != r.Memory.Limit {
		t.Errorf("memory = %+v, want a 256 MiB limit and no swap", r.Memory)
	}
	if r.CPU.Quota != 200000 || r.CPU.Period != 100000 || r.Pids.Limit != maxProcs {
		t.Errorf("cpu = %+v pids = %+v", r.CPU, r.Pids)
	}
	for file, want := range map[string]string{
		"memory.max": "1073741824", "memory.swap.max": "0", "cpu.max": "350000 100000", "cpu.weight": "50",
	} {
		if got := read(t, filepath.Join(f.cg.path(), file)); got != want {
			t.Errorf("slice %s = %q, want %q", file, got, want)
		}
	}
	if n, err := readInt(filepath.Join(f.cg.path(), "pids.max")); err != nil || n <= 0 {
		t.Errorf("slice pids.max = %d, %v", n, err)
	}
	if exists(filepath.Join(f.dir, "leaf-existed")) {
		t.Error("runsc ran with a leftover cgroup and would have applied no limits")
	}

	if p, ok := m.CgroupPath(); !ok || p != f.cg.leaf(testID) {
		t.Errorf("CgroupPath = %q, %v", p, ok)
	}
	must(t, m.Kill())
	if _, ok := m.CgroupPath(); ok {
		t.Error("CgroupPath still ok after Kill")
	}
}

// F64: runsc succeeding is not proof. Without the limits, no sandbox.
func TestCreateRefusesUnboundedSandbox(t *testing.T) {
	for file, val := range map[string]string{"memory.max": "max", "cpu.max": "max 100000", "memory.swap.max": "max"} {
		t.Run(file, func(t *testing.T) {
			f := newFixture(t)
			write(t, filepath.Join(f.dir, "limits", file), val)
			_, err := f.Create(context.Background(), f.spec())
			if err == nil || !strings.Contains(err.Error(), file) {
				t.Fatalf("err = %v, want a complaint about %s", err, file)
			}
			if exists(f.cg.leaf(testID)) || exists(f.bundlePath(testID)) {
				t.Error("the refused sandbox was not removed")
			}
		})
	}
}

func TestSliceMemoryLeavesAReserve(t *testing.T) {
	const gib = 1 << 30
	for _, tc := range []struct{ total, want int64 }{
		{64 * gib, (64*gib - 64*gib/10) >> 20 << 20},
		{2 * gib, 2*gib - 512<<20},
		{gib / 2, gib / 4},
	} {
		if got := sliceMemory(tc.total); got != tc.want {
			t.Errorf("sliceMemory(%d) = %d, want %d", tc.total, got, tc.want)
		}
	}
}

func TestCgroupCheckFailsClosed(t *testing.T) {
	for _, parent := range []string{"", "..", "a/b", "/abs", "-x"} {
		f := newFixture(t)
		f.cg.parent = parent
		if err := f.cg.check(); err == nil {
			t.Errorf("accepted cgroup parent %q", parent)
		}
	}
	f := newFixture(t)
	write(t, filepath.Join(f.cg.root, "cgroup.controllers"), "cpu pids")
	if _, err := f.Create(context.Background(), f.spec()); err == nil || !strings.Contains(err.Error(), "memory") {
		t.Errorf("err = %v, want the missing memory controller named", err)
	}
	f.cg.root = t.TempDir() // cgroup v1, or no cgroupfs at all
	if err := f.cg.check(); err == nil {
		t.Error("accepted a host without cgroup v2")
	}
}

// F65: "I could not ask" is not "it is dead".
func TestLivenessIsThreeValued(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	f.flag("fail-state")
	if got := m.liveness(); got != running {
		t.Errorf("live sentry, broken runsc: %v, want running", got)
	}
	if got := m.runscLiveness(); got != unknown {
		t.Errorf("failed runsc state: %v, want unknown", got)
	}
	f.unflag("fail-state")
	if got := m.runscLiveness(); got != running {
		t.Errorf("runsc says running: got %v", got)
	}
	// Same pid, different process.
	if got := (sentry{pid: m.sentry.pid, startTime: m.sentry.startTime + 1}).liveness(); got != gone {
		t.Errorf("reused pid: %v, want gone", got)
	}
	f.killSentry()
	if !vmm.WaitFor(5*time.Second, 10*time.Millisecond, func() bool { return m.liveness() == gone }) {
		t.Error("dead sentry never reported gone")
	}
}

// F65: the original bug. The session drops while the node is too loaded for
// runsc to answer; the sandbox must survive past the window and reconnect.
func TestOverloadedRunscDoesNotDestroySandbox(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	before, deletes := m.session(), f.calls("delete")
	f.flag("fail-state")
	before.Close()

	time.Sleep(2 * f.reacceptWindow)
	select {
	case <-m.Done():
		t.Fatal("a sandbox with a live sentry was destroyed because runsc did not answer")
	default:
	}
	if f.calls("delete") != deletes {
		t.Fatal("runsc delete ran on a live sandbox")
	}
	conn := dialSoon(filepath.Join(f.sockPath(testID), agentSock))
	go serveAgent(conn, m.token)
	if !vmm.WaitFor(5*time.Second, 10*time.Millisecond, func() bool { return m.session() != before }) {
		t.Fatal("agent could not reconnect")
	}
}

// F65: a prompt reconnect must not depend on runsc at all.
func TestReconnectDoesNotForkRunsc(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	before := m.session()
	before.Close()
	go serveAgent(dialSoon(filepath.Join(f.sockPath(testID), agentSock)), m.token)
	if !vmm.WaitFor(5*time.Second, 5*time.Millisecond, func() bool { return m.session() != before }) {
		t.Fatal("agent could not reconnect")
	}
	if n := f.calls("state"); n != 0 {
		t.Errorf("forked runsc state %d times for a healthy reconnect", n)
	}
}

// A sandbox that really died is torn down completely before Done closes, and
// can be started again at once.
func TestSelfExitCleansUpBeforeDone(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	f.killSentry()
	m.session().Close()
	select {
	case <-m.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("Done never closed")
	}
	if exists(f.sockPath(testID)) || exists(f.cg.leaf(testID)) {
		t.Error("Done closed before the socket directory and cgroup were gone")
	}
	f.create()
}

// An agent that stays away while runsc says the sandbox runs is stuck.
func TestUnresponsiveAgentIsTornDown(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	m.session().Close()
	select {
	case <-m.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("a sandbox with no agent stayed live forever")
	}
}

// F73: a failed delete must be reported, and keep what a retry needs.
func TestCleanupReportsFailure(t *testing.T) {
	f := newFixture(t)
	bundle := f.bundlePath(testID)
	must(t, os.Mkdir(bundle, 0o700))
	f.flag("fail-delete")
	if err := f.Cleanup(context.Background(), testID); err == nil {
		t.Fatal("Cleanup reported success although runsc could not delete the container")
	}
	if !exists(bundle) {
		t.Error("bundle deleted although the container may still exist")
	}
	f.unflag("fail-delete")
	must(t, f.Cleanup(context.Background(), testID))
	if exists(bundle) {
		t.Error("retry left the bundle behind")
	}
	must(t, f.Cleanup(context.Background(), testID)) // idempotent
	if err := f.Cleanup(context.Background(), "../etc"); err == nil {
		t.Error("accepted a hostile id")
	}
}

// F73: when runsc cannot stop the sandbox, the kernel still can.
func TestCleanupFallsBackToCgroupKill(t *testing.T) {
	f := newFixture(t)
	f.flag("fail-delete")
	must(t, os.Mkdir(f.cg.leaf(testID), 0o755))
	write(t, filepath.Join(f.cg.leaf(testID), "cgroup.kill"), "")
	write(t, filepath.Join(f.dir, "pid"), "999999999") // a container runsc knows
	// An already expired caller deadline must not defeat the fallback.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	must(t, f.Cleanup(ctx, testID))
	if exists(f.cg.leaf(testID)) {
		t.Error("sandbox cgroup survived")
	}
}

// F73: a failed Kill must not claim the sandbox is dead.
func TestFailedKillKeepsMachineTracked(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	f.flag("fail-delete")
	must(t, os.Remove(filepath.Join(f.cg.leaf(testID), "cgroup.kill")))
	if err := m.Kill(); err == nil {
		t.Fatal("Kill reported success")
	}
	select {
	case <-m.Done():
		t.Fatal("Done closed although the sandbox may be running")
	default:
	}
	f.unflag("fail-delete")
	must(t, f.Cleanup(context.Background(), testID)) // what a retried destroy calls
	select {
	case <-m.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done never closed after the retry")
	}
}

// F71: the reconciler needs to tell a busy sandbox from an idle one.
func TestLastActivity(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	start := m.LastActivity()
	if time.Since(start) > time.Minute {
		t.Fatalf("new sandbox looks idle since %v", start)
	}
	h, err := m.Exec(context.Background(), vmm.ExecSpec{Argv: []string{"true"}})
	must(t, err)
	time.Sleep(50 * time.Millisecond)
	if d := time.Since(m.LastActivity()); d > 20*time.Millisecond {
		t.Errorf("a running exec looks idle for %v", d)
	}
	if ei := <-h.ExitCh; ei.Code != 0 || ei.Killed {
		t.Errorf("exit = %+v", ei)
	}
	ended := m.LastActivity()
	if !ended.After(start) {
		t.Error("exec did not count as activity")
	}
	time.Sleep(20 * time.Millisecond)
	if !m.LastActivity().Equal(ended) {
		t.Error("an idle sandbox keeps looking active")
	}
	m.Fs()
	if !m.LastActivity().After(ended) {
		t.Error("file access did not count as activity")
	}
}

// G20: only what is provably ours goes; everything else stays.
func TestSweep(t *testing.T) {
	f := newFixture(t)
	const orphan, kept, sockOnly, leafOnly = "sb_orphan0000001", "sb_kept000000001", "sb_sock000000001", "sb_leaf000000001"
	live := f.create()
	write(t, filepath.Join(f.dir, "list"), strings.Join([]string{
		"substrate-" + orphan, "substrate-" + kept, "substrate-" + testID,
		"substrate-sb_short", "other-" + orphan, orphan,
	}, "\n"))
	foreign := filepath.Join(f.cfg.BundleDir, "not-a-sandbox")
	prep := filepath.Join(f.cfg.TemplateDir, stagingPrefix+"123")
	template := filepath.Join(f.cfg.TemplateDir, "abcdef")
	busy := filepath.Join(f.cg.path(), "substrate-sb_busy000000001")
	for _, dir := range []string{
		f.bundlePath(orphan), f.bundlePath(kept), foreign, f.sockPath(sockOnly),
		f.cg.leaf(leafOnly), filepath.Join(busy, "x"), filepath.Join(f.cg.path(), "other.scope"), prep, template,
	} {
		must(t, os.MkdirAll(dir, 0o755))
	}
	// Our stub kills the pid it last started on any delete; keep it off ours.
	must(t, os.Rename(filepath.Join(f.dir, "pid"), filepath.Join(f.dir, "live-pid")))
	defer func() { _ = os.Rename(filepath.Join(f.dir, "live-pid"), filepath.Join(f.dir, "pid")) }()

	must(t, f.Sweep(context.Background(), map[string]bool{kept: true}))

	for _, p := range []string{f.bundlePath(orphan), f.sockPath(sockOnly), f.cg.leaf(leafOnly), prep} {
		if exists(p) {
			t.Errorf("not swept: %s", p)
		}
	}
	for _, p := range []string{f.bundlePath(kept), f.bundlePath(testID), f.sockPath(testID), foreign, busy, filepath.Join(f.cg.path(), "other.scope"), template} {
		if !exists(p) {
			t.Errorf("swept something it must not touch: %s", p)
		}
	}
	b, _ := os.ReadFile(filepath.Join(f.dir, "calls"))
	for line := range strings.Lines(string(b)) {
		if !strings.Contains(line, " delete ") {
			continue
		}
		fields := strings.Fields(line)
		switch cid := fields[len(fields)-1]; cid {
		case "substrate-" + orphan, "substrate-" + sockOnly, "substrate-" + testID: // testID: from its own Create
		default:
			t.Errorf("deleted container %q", cid)
		}
	}
	if live.liveness() != running {
		t.Error("sweep killed a live, tracked sandbox")
	}
}

func TestSweepReportsFailure(t *testing.T) {
	f := newFixture(t)
	f.flag("fail-delete")
	must(t, os.Mkdir(f.bundlePath(testID), 0o700))
	if err := f.Sweep(context.Background(), nil); err == nil || !strings.Contains(err.Error(), testID) {
		t.Errorf("err = %v, want the sandbox that could not be swept", err)
	}
}

// G25: resolver and hosts come from the node, read-only.
func TestGeneratedNetworkFiles(t *testing.T) {
	bundle := t.TempDir()
	mounts, err := writeNetFiles(bundle, []string{"1.1.1.1", "2606:4700:4700::1111"}, &vmm.NetInfo{GuestIP: "100.64.0.2"})
	must(t, err)
	if len(mounts) != 2 {
		t.Fatalf("%d mounts, want hosts and resolv.conf", len(mounts))
	}
	for _, m := range mounts {
		if opts := m.(map[string]any)["options"].([]string); !slices.Contains(opts, "ro") {
			t.Errorf("writable mount: %v", m)
		}
	}
	if got := read(t, filepath.Join(bundle, "resolv.conf")); got != "nameserver 1.1.1.1\nnameserver 2606:4700:4700::1111" {
		t.Errorf("resolv.conf = %q", got)
	}
	if got := read(t, filepath.Join(bundle, "hosts")); !strings.Contains(got, "127.0.0.1 localhost") || !strings.Contains(got, "100.64.0.2 sandbox") {
		t.Errorf("hosts = %q", got)
	}
	if _, err := writeNetFiles(bundle, []string{"1.1.1.1\noptions evil"}, nil); err == nil {
		t.Error("accepted a DNS server that is not an address")
	}
	// No resolvers configured: the template keeps its own file.
	if mounts, err := writeNetFiles(bundle, nil, nil); err != nil || len(mounts) != 1 {
		t.Errorf("mounts = %v, err = %v", mounts, err)
	}
}

func TestReady(t *testing.T) {
	f := newFixture(t)
	real := filepath.Join(f.dir, "static")
	build := exec.Command("go", "build", "-o", real, "./internal/vmm/gvisor/testdata/minisite")
	build.Dir = repoRoot(t)
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	f.cfg.ShimBin = real
	if err := f.Ready(context.Background()); err != nil {
		t.Fatalf("Ready on a good node: %v", err)
	}
	f.cfg.RunscBin = filepath.Join(f.dir, "missing-runsc")
	f.cfg.ShimBin = filepath.Join(f.dir, "missing-shim")
	f.cfg.DNS = []string{"nope"}
	f.cg.root = t.TempDir()
	f.disk.missing = errors.New("no loop devices")
	f.cfg.DiskDir = "/data,upperdir=/etc"
	err := f.Ready(context.Background())
	if err == nil {
		t.Fatal("Ready passed with nothing installed")
	}
	for _, want := range []string{"missing-runsc", "missing-shim", "nope", "cgroup v2", "no loop devices", "/data,upperdir=/etc"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %s: %v", want, err)
		}
	}
}
