package firecracker

import (
	"os"
	"os/exec"
	"syscall"
	"testing"
)

// TestRootIdentifiesAChrootedVMM checks the production way of recognising a VMM,
// by its root directory. The other tests cannot chroot and use the working
// directory instead. It needs root and skips without.
func TestRootIdentifiesAChrootedVMM(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	base := t.TempDir()
	d := NewDriver(Config{JailBaseDir: base})
	j, other := jailDirs{base: base, id: "sb_chrooted00001"}, jailDirs{base: base, id: "sb_chrooted00002"}
	shim, err := os.ReadFile(shimPath(t))
	if err != nil {
		t.Fatal(err)
	}
	pids := map[string]int{}
	for _, jail := range []jailDirs{j, other} {
		if err := os.MkdirAll(jail.root(), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(jail.hostPath("/shim"), shim, 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("/shim", "--unix", "/guest.sock", "--root", "/")
		cmd.Dir = "/"
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Chroot:     jail.root(),
			Cloneflags: syscall.CLONE_NEWNS, // as the jailer does
			Credential: &syscall.Credential{Uid: firstUID, Gid: firstUID},
		}
		// The uid has to be able to create its socket.
		if err := os.Chown(jail.root(), firstUID, firstUID); err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		pids[jail.id] = cmd.Process.Pid
	}
	procs, err := findJailProcs(d.rootLink, j.root())
	if err != nil || len(procs) != 1 || procs[0].pid != pids[j.id] {
		t.Fatalf("found %v, %v; want only pid %d", procs, err, pids[j.id])
	}
	procs[0].release()
	if err := d.killJail(j); err != nil {
		t.Fatal(err)
	}
	if !alive(pids[other.id]) {
		t.Error("the other sandbox's process was killed")
	}
}
