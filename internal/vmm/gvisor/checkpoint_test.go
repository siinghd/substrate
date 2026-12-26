package gvisor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/vmm"
)

func (f *fixture) pauseDir() string { return filepath.Join(f.dir, "work", "pause") }

// restore continues from image; the agent dials in with token.
func (f *fixture) restore(image, token string) (vmm.Machine, error) {
	go func() {
		if conn := dialSoon(filepath.Join(f.sockPath(testID), agentSock)); conn != nil {
			serveAgent(conn, token)
		}
	}()
	m, err := f.Restore(context.Background(), f.spec(), image, "")
	if err == nil {
		f.t.Cleanup(func() { _ = m.Kill() })
	}
	return m, err
}

func TestPauseAndRestore(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	write(t, f.guestFile("kept"), "x")
	image, err := m.Pause(context.Background(), f.pauseDir())
	must(t, err)
	select {
	case <-m.Done():
	default:
		t.Error("a paused machine is not done")
	}
	f.noMounts()
	if f.calls("resume") != 0 {
		t.Error("the guest ran on after it was saved: its disk no longer fits the image")
	}
	for _, p := range []string{f.pauseDir(), image} {
		fi, err := os.Stat(p)
		must(t, err)
		if fi.Mode().Perm() != 0o700 {
			t.Errorf("%s has mode %v; it holds a tenant's memory", p, fi.Mode())
		}
	}

	r, err := f.restore(image, m.token)
	must(t, err)
	if r.(*machine).token != m.token {
		t.Error("the restored agent would not be recognised when it reconnects")
	}
	if exists(filepath.Join(f.sockPath(testID), agentToken)) {
		t.Error("the token lies where guest code can read it")
	}
	if left, _ := os.ReadDir(f.pauseDir()); len(left) != 0 {
		t.Errorf("a used image is still there: %v", left)
	}
	if f.calls("run") != 1 || f.calls("restore") != 1 {
		t.Errorf("run %d, restore %d", f.calls("run"), f.calls("restore"))
	}
	// And again: the second pause starts from a restored machine.
	if _, err := r.Pause(context.Background(), f.pauseDir()); err != nil {
		t.Errorf("second pause: %v", err)
	}
}

func TestFailedPauseLeavesTheSandboxRunning(t *testing.T) {
	for _, step := range []string{"fail-pause", "fail-checkpoint", "no-space"} {
		t.Run(step, func(t *testing.T) {
			f := newFixture(t)
			m := f.create()
			if step == "no-space" {
				f.disks.freeBytes = func(string) (int64, error) { return 1 << 20, nil }
			} else {
				f.flag(step)
			}
			_, err := m.Pause(context.Background(), f.pauseDir())
			if err == nil {
				t.Fatal("pause succeeded")
			}
			if step == "no-space" && !errors.Is(err, vmm.ErrNoCapacity) {
				t.Errorf("err = %v", err)
			}
			if exists(filepath.Join(f.dir, "frozen")) || f.calls("delete") > 1 {
				t.Error("the sandbox does not run any more")
			}
			if step != "no-space" {
				f.resumedWithinLimit()
			}
			if exists(f.pauseDir()) {
				t.Error("half an image was left behind")
			}
			select {
			case <-m.Done():
				t.Error("the machine is gone")
			default:
			}
		})
	}
}

// resumedWithinLimit checks the CPU limit at the moment the guest ran on.
func (f *fixture) resumedWithinLimit() {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, "resumed-with"))
	must(f.t, err)
	if got := strings.TrimSpace(string(b)); got != "200000 100000" {
		f.t.Errorf("the guest ran on with cpu.max %q", got)
	}
}

func TestSandboxThatCannotBeThawedIsStopped(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	f.flag("fail-checkpoint")
	f.flag("fail-resume")
	if _, err := m.Pause(context.Background(), f.pauseDir()); err == nil {
		t.Fatal("pause succeeded")
	}
	select {
	case <-m.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("a frozen sandbox counts as running for ever")
	}
}

func TestImageIsUsedOnce(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	image, err := m.Pause(context.Background(), f.pauseDir())
	must(t, err)
	write(t, filepath.Join(image, "pages.img"), "damaged")
	if _, err := f.restore(image, m.token); !errors.Is(err, vmm.ErrImageLost) {
		t.Fatalf("err = %v, want ErrImageLost", err)
	}
	if left, _ := os.ReadDir(f.pauseDir()); len(left) != 0 {
		t.Errorf("the image could be loaded again: %v", left)
	}
	f.noMounts()
	f.create() // from the disk
}

func TestRefusedStartKeepsTheImage(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	image, err := m.Pause(context.Background(), f.pauseDir())
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.Restore(ctx, f.spec(), image, ""); err == nil || errors.Is(err, vmm.ErrImageLost) {
		t.Fatalf("err = %v, want one that leaves the image usable", err)
	}
	if _, err := f.restore(image, m.token); err != nil {
		t.Errorf("the image was lost: %v", err)
	}
}

func TestUnusableImages(t *testing.T) {
	for name, damage := range map[string]func(f *fixture, image string) error{
		"no record": func(_ *fixture, i string) error { return os.Remove(filepath.Join(i, agentState)) },
		"empty token": func(_ *fixture, i string) error {
			return os.WriteFile(filepath.Join(i, agentState), []byte("{}"), 0o600)
		},
		"agent gone": func(f *fixture, _ string) error { return os.RemoveAll(f.agentsDir()) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			image, err := f.create().Pause(context.Background(), f.pauseDir())
			must(t, err)
			must(t, damage(f, image))
			if _, err := f.Restore(context.Background(), f.spec(), image, ""); !errors.Is(err, vmm.ErrImageLost) {
				t.Fatalf("err = %v, want ErrImageLost", err)
			}
			if f.calls("restore") != 0 || exists(image) {
				t.Error("the image was used, or kept")
			}
		})
	}
}

// Guest processes run beside the agent after a restore and can reach its socket.
func TestImpostorDoesNotEndARestore(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	image, err := m.Pause(context.Background(), f.pauseDir())
	must(t, err)
	sock := filepath.Join(f.sockPath(testID), agentSock)
	go func() {
		if conn := dialSoon(sock); conn != nil {
			go serveAgent(conn, strings.Repeat("0", 64))
			if conn := dialSoon(sock); conn != nil {
				serveAgent(conn, m.token)
			}
		}
	}()
	r, err := f.Restore(context.Background(), f.spec(), image, "")
	must(t, err)
	must(t, r.Kill())
}

func TestImageLeavesRoomForThePromisedDisks(t *testing.T) {
	f := newFixture(t)
	f.create() // one disk of 100 MiB, nearly all of it still unwritten
	dir := t.TempDir()
	free := int64(300 << 20)
	f.disks.freeBytes = func(string) (int64, error) { return free, nil }
	release, err := f.disks.hold(dir, 150<<20)
	must(t, err)
	if _, err := f.disks.hold(dir, 100<<20); !errors.Is(err, vmm.ErrNoCapacity) {
		t.Errorf("two pauses were promised the same space: %v", err)
	}
	release()
	release, err = f.disks.hold(dir, 100<<20)
	must(t, err)
	release()
	if _, err := f.disks.hold(dir, 250<<20); !errors.Is(err, vmm.ErrNoCapacity) {
		t.Errorf("an image took space promised to a disk: %v", err)
	}
}

func TestUpgradeKeepsTheAgentOfPausedSandboxes(t *testing.T) {
	f := newFixture(t)
	old, err := f.stageAgent()
	must(t, err)
	before, err := os.ReadFile(f.agentPath(old))
	must(t, err)
	write(t, f.cfg.ShimBin, "#!/bin/sh\n# new\n")
	now, err := f.stageAgent()
	must(t, err)
	after, err := os.ReadFile(f.agentPath(old))
	must(t, err)
	if now == old || !bytes.Equal(before, after) {
		t.Error("the upgrade changed the agent of existing sandboxes")
	}
}
