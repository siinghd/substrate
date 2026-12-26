package firecracker

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The doubles in this file and in fakevmm_test.go stand in for the real jailer
// and firecracker binaries, v1.18.0. The test binary re-executes itself in their
// place, so the driver goes through its real path: it spawns a program, waits
// for a daemon, finds and verifies a process and talks to real sockets.
//
// They reject whatever the real programs reject. Rules were taken from:
//
//	src/jailer/src/main.rs, env.rs, cgroup.rs, resource_limits.rs
//	src/utils/src/arg_parser.rs, validators.rs
//	src/firecracker/src/main.rs, api_server/, swagger/firecracker.yaml
//
// What they cannot do without root is chroot and change uid. The fake VMM uses
// its working directory as its root instead, and the driver under test
// identifies it by that (Driver.rootLink).

const fakeVersion = "v1.18.0"

func TestMain(m *testing.M) {
	switch os.Getenv("FC_FAKE_ROLE") {
	case "":
		code := m.Run()
		if shimDir != "" {
			os.RemoveAll(shimDir)
		}
		os.Exit(code)
	case "jailer":
		runFake(fakeJailer)
	case "firecracker":
		runFake(fakeFirecracker)
	case "headless":
		headless()
	default:
		fmt.Fprintln(os.Stderr, "unknown fake role")
		os.Exit(2)
	}
}

func init() {
	if os.Getenv("FC_FAKE_ROLE") == "headless" {
		runtime.LockOSThread() // keeps main on the process's main thread
	}
}

// headless ends its main thread while another one keeps the process alive.
func headless() {
	go func() {
		time.Sleep(time.Minute)
		os.Exit(0)
	}()
	_, _, _ = syscall.Syscall(syscall.SYS_EXIT, 0, 0, 0)
}

func runFake(f func(args []string) error) {
	if err := f(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// writeFakeBin installs a launcher for a role. Under -race every process would
// otherwise sleep for a second before it exits. ctl is where the fakes read
// injected faults and record what was asked of them.
func writeFakeBin(t *testing.T, dir, role, ctl string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, role)
	script := fmt.Sprintf("#!/bin/sh\nGORACE=atexit_sleep_ms=0 FC_FAKE_ROLE=%s FC_FAKE_CTL='%s' exec '%s' \"$@\"\n", role, ctl, self)
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// ---- argument parsing, after utils/src/arg_parser.rs ----

type argKind int

const (
	flagArg argKind = iota
	valueArg
	multiArg
)

type parsedArgs struct {
	values map[string][]string
	extra  []string
}

func (p parsedArgs) one(name, def string) string {
	if v := p.values[name]; len(v) > 0 {
		return v[0]
	}
	return def
}

func (p parsedArgs) has(name string) bool { _, ok := p.values[name]; return ok }

func parseArgs(args []string, known map[string]argKind, required ...string) (parsedArgs, error) {
	p := parsedArgs{values: map[string][]string{}}
	if i := slices.Index(args, "--"); i >= 0 {
		args, p.extra = args[:i], args[i+1:]
	}
	for i := 0; i < len(args); i++ {
		name, ok := strings.CutPrefix(args[i], "--")
		kind, isKnown := known[name]
		if !ok || !isKnown {
			return p, fmt.Errorf("found argument '%s' which wasn't expected, or isn't valid in this context", args[i])
		}
		if p.has(name) && kind != multiArg {
			return p, fmt.Errorf("the argument '%s' was provided more than once", name)
		}
		if kind == flagArg {
			p.values[name] = nil
			continue
		}
		if i++; i >= len(args) || strings.HasPrefix(args[i], "--") {
			return p, fmt.Errorf("the argument '%s' requires a value, but none was supplied", name)
		}
		p.values[name] = append(p.values[name], args[i])
	}
	if p.has("version") {
		return p, nil
	}
	for _, r := range required {
		if !p.has(r) {
			return p, fmt.Errorf("argument '%s' required, but not found", r)
		}
	}
	return p, nil
}

// checkInstanceID is validators.rs validate_instance_id.
func checkInstanceID(id string) error {
	if len(id) < 1 || len(id) > 64 {
		return fmt.Errorf("invalid len (%d); the length must be between 1 and 64", len(id))
	}
	for i, c := range id {
		if !(c == '-' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return fmt.Errorf("invalid char (%c) at position %d", c, i)
		}
	}
	return nil
}

// ---- the jailer ----

var jailerArgKinds = map[string]argKind{
	"id": valueArg, "exec-file": valueArg, "uid": valueArg, "gid": valueArg,
	"chroot-base-dir": valueArg, "netns": valueArg, "daemonize": flagArg,
	"new-pid-ns": flagArg, "cgroup": multiArg, "resource-limit": multiArg,
	"cgroup-version": valueArg, "parent-cgroup": valueArg, "version": flagArg,
}

func fakeJailer(args []string) error {
	a, err := parseArgs(args, jailerArgKinds, "id", "exec-file", "uid", "gid")
	if err != nil {
		return err
	}
	if a.has("version") {
		fmt.Printf("Jailer %s\n", fakeVersion)
		return nil
	}
	ctl := os.Getenv("FC_FAKE_CTL")
	id := a.one("id", "")
	if err := checkInstanceID(id); err != nil {
		return err
	}
	execFile, err := canonicalize(a.one("exec-file", ""))
	if err != nil {
		return err
	}
	if fi, err := os.Stat(execFile); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a file", execFile)
	}
	base, err := canonicalize(a.one("chroot-base-dir", "/srv/jailer"))
	if err != nil {
		return err
	}
	if fi, err := os.Stat(base); err != nil || !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", base)
	}
	uid, err := strconv.ParseUint(a.one("uid", ""), 10, 32)
	if err != nil {
		return fmt.Errorf("invalid uid: %w", err)
	}
	if _, err := strconv.ParseUint(a.one("gid", ""), 10, 32); err != nil {
		return fmt.Errorf("invalid gid: %w", err)
	}
	if err := checkCgroups(a, filepath.Base(execFile)); err != nil {
		return err
	}
	for _, l := range a.values["resource-limit"] {
		name, val, ok := strings.Cut(l, "=")
		if _, err := strconv.ParseUint(val, 10, 64); !ok || err != nil || (name != "fsize" && name != "no-file") {
			return fmt.Errorf("invalid resource limit %q", l)
		}
	}

	root := filepath.Join(base, filepath.Base(execFile), id, "root")
	if err := os.MkdirAll(root, 0o755); err != nil {
		return err
	}
	// copy_exec_to_chroot
	exe := filepath.Join(root, filepath.Base(execFile))
	f, err := os.OpenFile(exe, os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW, 0o755)
	if err != nil {
		return err
	}
	f.Close()
	if ns := a.one("netns", ""); ns != "" {
		if _, err := os.Stat(ns); err != nil {
			return fmt.Errorf("netns: %w", err)
		}
	}
	// copy_cache_info and copy_midr_el1_info create their copies with
	// create_new. That is arm64 only; the fake always does it, so the driver is
	// held to the stricter platform everywhere.
	sys := filepath.Join(root, "sys/devices/system/cpu/cpu0/regs/identification")
	if err := os.MkdirAll(sys, 0o755); err != nil {
		return err
	}
	if err := createNew(filepath.Join(sys, "midr_el1"), "0"); err != nil {
		return err
	}
	for _, dir := range []string{"", "dev", "dev/net", "run"} { // setup_jailed_folder
		if err := os.MkdirAll(filepath.Join(root, dir), 0o700); err != nil {
			return err
		}
		if err := os.Chmod(filepath.Join(root, dir), 0o700); err != nil {
			return err
		}
	}
	for _, dev := range []string{"dev/net/tun", "dev/kvm"} { // mknod fails if it exists
		if err := createNew(filepath.Join(root, dev), ""); err != nil {
			return fmt.Errorf("failed to create /%s via mknod inside the jail: %w", dev, err)
		}
	}
	if !a.has("daemonize") {
		return errors.New("fake jailer: only --daemonize is supported")
	}

	// Not a jailer rule: this is the access Firecracker will need once it runs
	// as the unprivileged uid, checked here because only a root run would notice.
	if err := checkVMMAccess(root, uint32(uid)); err != nil {
		return err
	}
	if err := appendLine(filepath.Join(ctl, "jailer-argv"), strings.Join(args, "\x1f")); err != nil {
		return err
	}
	// exec_command: the jailer passes --id and three timing arguments itself.
	self, err := os.Executable()
	if err != nil {
		return err
	}
	vmmArgs := append([]string{"--id", id, "--start-time-us", "1", "--start-time-cpu-us", "1", "--parent-cpu-time-us", "1"}, a.extra...)
	cmd := exec.Command(self, vmmArgs...)
	cmd.Dir = root
	cmd.Env = []string{"FC_FAKE_ROLE=firecracker", "FC_FAKE_CTL=" + ctl, "FC_FAKE_JAILED=1", "GORACE=atexit_sleep_ms=0"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	return cmd.Start() // stdio is /dev/null, like --daemonize
}

// checkCgroups is the cgroup half of Env::new, for cgroup v2.
func checkCgroups(a parsedArgs, execName string) error {
	parent := a.one("parent-cgroup", execName)
	if strings.HasPrefix(parent, "/") || slices.Contains(strings.Split(parent, "/"), "..") || slices.Contains(strings.Split(parent, "/"), ".") {
		return fmt.Errorf("invalid parent cgroup %q", parent)
	}
	if v := a.one("cgroup-version", "1"); v != "1" && v != "2" {
		return fmt.Errorf("invalid cgroup version %q", v)
	}
	for _, c := range a.values["cgroup"] {
		parts := strings.Split(c, "=")
		if len(parts) != 2 || parts[1] == "" {
			return fmt.Errorf("invalid format for cgroups: %s", c)
		}
		controller, _, ok := strings.Cut(parts[0], ".")
		if !ok || strings.Contains(parts[0], "/") {
			return fmt.Errorf("cgroup invalid file: %s", parts[0])
		}
		if !slices.Contains([]string{"cpuset", "cpu", "io", "memory", "pids"}, controller) {
			return fmt.Errorf("controller %s is unavailable", controller)
		}
	}
	return nil
}

func checkVMMAccess(root string, uid uint32) error {
	for path, want := range map[string]os.FileMode{
		"fs": 0o700, "snapshots": 0o700, "fs/rootfs.ext4": 0o600,
	} {
		fi, err := os.Lstat(filepath.Join(root, path))
		if err != nil {
			return fmt.Errorf("vmm access: %w", err)
		}
		if fi.Mode().Perm() != want {
			return fmt.Errorf("vmm access: /%s has mode %o, want %o", path, fi.Mode().Perm(), want)
		}
		if owner := fi.Sys().(*syscall.Stat_t).Uid; os.Geteuid() == 0 && owner != uid {
			return fmt.Errorf("vmm access: /%s belongs to uid %d, but the vmm runs as %d", path, owner, uid)
		}
	}
	return nil
}

func canonicalize(p string) (string, error) {
	p, err := filepath.EvalSymlinks(p)
	if err != nil {
		return "", err
	}
	return filepath.Abs(p)
}

func createNew(path, content string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func appendLine(path, line string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(line + "\n")
	return errors.Join(err, f.Close())
}

// exitWhenGone ends a fake whose test directory has been removed, so that a test
// binary killed half way cannot leave processes on the machine.
func exitWhenGone(dir string) {
	for {
		if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
			os.Exit(3)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func waitWhile(cond func() bool) {
	for cond() {
		time.Sleep(5 * time.Millisecond)
	}
}
