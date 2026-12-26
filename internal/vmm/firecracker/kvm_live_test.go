//go:build kvm

package firecracker

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// This file drives the real jailer and Firecracker. As root on a KVM host:
//
//	SUBSTRATE_KVM_FC_TARBALL=/path/firecracker-v1.18.0-x86_64.tgz \
//	SUBSTRATE_KVM_KERNEL=/path/vmlinux \
//	SUBSTRATE_KVM_ROOTFS=/path/rootfs.ext4 \
//	go test -tags kvm -run TestKVM -v ./internal/vmm/firecracker
//
// The rootfs must start guestd and have a shell. SUBSTRATE_KVM_REQUIRED=1 turns
// a missing prerequisite into a failure, so a CI job cannot pass by skipping.

// fcRelease is the release the tests run against, with the published SHA-256 of
// each tarball.
const fcRelease = "v1.18.0"

var fcTarballs = map[string]struct{ arch, sha256 string }{
	"amd64": {"x86_64", "1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd"},
	"arm64": {"aarch64", "2a6130ff0338901ff9d7fbd73ce046c6b1c6123889dc84a34d678aa53bd0c0c2"},
}

func kvmDriver(t *testing.T) (*Driver, func(id string) vmm.Spec) {
	t.Helper()
	missing := func(format string, args ...any) {
		t.Helper()
		if os.Getenv("SUBSTRATE_KVM_REQUIRED") != "" {
			t.Fatalf(format, args...)
		}
		t.Skipf(format, args...)
	}
	if os.Geteuid() != 0 {
		missing("needs root")
	}
	f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		missing("needs KVM: %v", err)
	}
	f.Close()
	paths := map[string]string{}
	for _, name := range []string{"SUBSTRATE_KVM_FC_TARBALL", "SUBSTRATE_KVM_KERNEL", "SUBSTRATE_KVM_ROOTFS"} {
		if paths[name] = os.Getenv(name); paths[name] == "" {
			missing("%s is not set", name)
		}
	}
	// Not /tmp, which is often mounted nodev or noexec.
	dir, err := os.MkdirTemp("/var/tmp", "substrate-kvm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	unpackRelease(t, paths["SUBSTRATE_KVM_FC_TARBALL"], dir)

	kernel, rootfs := paths["SUBSTRATE_KVM_KERNEL"], paths["SUBSTRATE_KVM_ROOTFS"]
	d := NewDriver(Config{
		FirecrackerBin: filepath.Join(dir, "firecracker"),
		JailerBin:      filepath.Join(dir, "jailer"),
		JailBaseDir:    filepath.Join(dir, "jail"),
		TemplateRoots:  []string{filepath.Dir(kernel), filepath.Dir(rootfs)},
		PollInterval:   200 * time.Millisecond,
		Log:            logging.New("info"),
	})
	if err := d.Ready(context.Background()); err != nil {
		t.Fatalf("host is not ready: %v", err)
	}
	// Registered after the RemoveAll above, so it runs first.
	t.Cleanup(func() {
		if err := d.Sweep(context.Background(), map[string]bool{}); err != nil {
			t.Errorf("cleanup: %v", err)
		}
	})
	return d, func(id string) vmm.Spec {
		return vmm.Spec{ID: id, Template: vmm.TemplateSpec{
			Name: "kvm", KernelPath: kernel, RootfsPath: rootfs, MemMiB: 256, VCPUs: 1,
		}}
	}
}

func unpackRelease(t *testing.T, tarball, dir string) {
	t.Helper()
	want, ok := fcTarballs[runtime.GOARCH]
	if !ok {
		t.Fatalf("no firecracker release for %s", runtime.GOARCH)
	}
	f, err := os.Open(tarball)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want.sha256 {
		t.Fatalf("%s has sha256 %s, want %s", tarball, got, want.sha256)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	targets := map[string]string{}
	for _, name := range []string{"firecracker", "jailer"} {
		targets[fmt.Sprintf("%s-%s-%s", name, fcRelease, want.arch)] = filepath.Join(dir, name)
	}
	for tr := tar.NewReader(gz); ; {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		dst, ok := targets[filepath.Base(hdr.Name)]
		if !ok || hdr.Typeflag != tar.TypeReg {
			continue
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(dst, b, 0o755); err != nil {
			t.Fatal(err)
		}
		delete(targets, filepath.Base(hdr.Name))
	}
	if len(targets) != 0 {
		t.Fatalf("not in the tarball: %v", targets)
	}
}

func jailProcs(t *testing.T, d *Driver, id string) int {
	t.Helper()
	procs, err := findJailProcs(d.rootLink, jailDirs{base: d.cfg.JailBaseDir, id: id}.root())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range procs {
		p.release()
	}
	return len(procs)
}

func waitDone(t *testing.T, m vmm.Machine) {
	t.Helper()
	select {
	case <-m.Done():
	case <-time.After(20 * time.Second):
		t.Fatal("Done never fired")
	}
}

func TestKVMLifecycle(t *testing.T) {
	d, spec := kvmDriver(t)
	ctx := context.Background()
	const id = "sb_kvmlifecycle1"
	j := jailDirs{base: d.cfg.JailBaseDir, id: id}

	m, err := d.Create(ctx, spec(id))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	// The limits the jailer was asked for are really in force.
	limit, err := os.ReadFile(filepath.Join(d.host.cgroup, parentCgroup, j.jailID(), "memory.max"))
	if want := strconv.Itoa((256 + vmmOverheadMiB) << 20); err != nil || strings.TrimSpace(string(limit)) != want {
		t.Errorf("memory.max = %q, %v; want %s", limit, err, want)
	}
	run(t, m, "echo on-disk > /root/disk && sync && echo in-memory > /dev/shm/mem")

	// Twice, because the second resume is the first to reuse a used jail.
	for i := range 2 {
		ref, err := m.Pause(ctx, "")
		if err != nil {
			t.Fatalf("pause %d: %v", i, err)
		}
		if n := jailProcs(t, d, id); n != 0 {
			t.Fatalf("%d processes left after pause %d", n, i)
		}
		if i == 0 {
			dest := filepath.Join(filepath.Dir(d.cfg.JailBaseDir), "export")
			if err := d.ExportSnapshot(ctx, id, ref, dest); err != nil {
				t.Errorf("export: %v", err)
			}
		}
		mem, state, _ := strings.Cut(ref, "|")
		if m, err = d.Restore(ctx, spec(id), mem, state); err != nil {
			t.Fatalf("restore %d: %v", i, err)
		}
		if got := run(t, m, "cat /root/disk /dev/shm/mem"); got != "on-disk\nin-memory" {
			t.Fatalf("after restore %d the guest has %q", i, got)
		}
	}

	// A crashed VMM is noticed, and its replacement has the same disk.
	pid, ok := m.(*machine).VMMpid()
	if !ok {
		t.Fatal("no vmm pid")
	}
	sigkill(t, pid)
	waitDone(t, m)
	if m, err = d.Create(ctx, spec(id)); err != nil {
		t.Fatalf("create after a crash: %v", err)
	}
	if got := run(t, m, "cat /root/disk"); got != "on-disk" {
		t.Errorf("the disk was lost: %q", got)
	}

	if err := d.Cleanup(ctx, id); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	waitDone(t, m)
	for _, p := range []string{j.tree(), filepath.Join(d.host.cgroup, parentCgroup, j.jailID())} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s still exists (%v)", p, err)
		}
	}
	if n := jailProcs(t, d, id); n != 0 {
		t.Errorf("%d processes left", n)
	}
}

// TestKVMRecover replaces the driver, as after a crash of noded.
func TestKVMRecover(t *testing.T) {
	d, spec := kvmDriver(t)
	ctx := context.Background()
	const id = "sb_kvmrecover001"
	m, err := d.Create(ctx, spec(id))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	run(t, m, "echo in-memory > /dev/shm/mem")
	old := m.(*machine)
	pid, _ := old.VMMpid()
	// A dead noded holds no connection and makes no new one. guestd serves one at
	// a time, so the old machine must not compete: holding opMu stops reconnect.
	old.opMu.Lock()
	old.finish()

	next := NewDriver(d.cfg)
	ms, err := next.Recover(ctx, map[string]bool{id: true})
	if err != nil || len(ms) != 1 {
		t.Fatalf("Recover = %d machines, %v", len(ms), err)
	}
	if got, _ := ms[0].(*machine).VMMpid(); got != pid {
		t.Errorf("pid = %d, want the same vmm, %d", got, pid)
	}
	if got := run(t, ms[0], "cat /dev/shm/mem"); got != "in-memory" {
		t.Errorf("guest memory = %q", got)
	}
}
