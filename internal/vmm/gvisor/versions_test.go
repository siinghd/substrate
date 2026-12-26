package gvisor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/vmm"
)

// upgrade replaces the configured runsc and returns the names before and after.
func (f *fixture) upgrade() (old, now string) {
	f.t.Helper()
	old = f.current()
	script, err := os.ReadFile(f.cfg.RunscBin)
	must(f.t, err)
	tmp := f.cfg.RunscBin + ".new"
	must(f.t, os.WriteFile(tmp, append(script, "# newer\n"...), 0o755))
	must(f.t, os.Rename(tmp, f.cfg.RunscBin))
	now = f.current()
	if old == "" || now == "" || now == old {
		f.t.Fatalf("upgrade from %q to %q", old, now)
	}
	return old, now
}

// current is the name of the configured runsc.
func (f *fixture) current() string {
	f.t.Helper()
	name, err := f.currentRunsc()
	must(f.t, err)
	return name
}

// ranOn checks which copy ran each command about the sandbox since the last call.
func (f *fixture) ranOn(name string, verbs ...string) {
	f.t.Helper()
	log := filepath.Join(f.dir, "bins")
	b, _ := os.ReadFile(log)
	_ = os.Remove(log)
	for line := range strings.Lines(string(b)) {
		if strings.Contains(line, containerID(testID)) && !strings.HasPrefix(line, f.runscPath(name)+" ") {
			f.t.Errorf("wrong version ran: %s", line)
		}
	}
	for _, v := range verbs {
		if !strings.Contains(string(b), " "+v+" ") {
			f.t.Errorf("%q did not run", v)
		}
	}
}

func TestSandboxStaysOnItsRunsc(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	old, now := f.upgrade()
	_ = os.Remove(filepath.Join(f.dir, "bins"))

	image, err := m.Pause(context.Background(), f.pauseDir())
	must(t, err)
	f.ranOn(old, "pause", "checkpoint", "delete")
	r, err := f.restore(image, m.token)
	must(t, err)
	f.ranOn(old, "restore")
	f.crash(r.(*machine))
	m = f.takeOver(m.token)
	f.ranOn(old, "state")
	must(t, m.Shutdown(context.Background()))
	f.ranOn(old, "kill", "delete")

	// Without memory there is no reason to stay.
	m = f.create()
	if m.versions.Runsc != now {
		t.Error("a sandbox that boots uses the old runsc")
	}
	f.collect()
	if exists(f.runscPath(old)) || !exists(f.runscPath(now)) {
		t.Error("the old version was kept, or the current one was not")
	}
}

func TestOldRunscCanBeRefused(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	image, err := m.Pause(context.Background(), f.pauseDir())
	must(t, err)
	f.cfg.RefuseOldRunsc = true
	r, err := f.restore(image, m.token)
	if err != nil {
		t.Fatalf("the same version was refused: %v", err)
	}
	image, err = r.Pause(context.Background(), f.pauseDir())
	must(t, err)
	f.upgrade()
	if _, err := f.Restore(context.Background(), f.spec(), image, ""); !errors.Is(err, vmm.ErrImageLost) {
		t.Fatalf("err = %v, want ErrImageLost", err)
	}
	if f.calls("restore") != 1 {
		t.Error("the old runsc ran")
	}

	m = f.create()
	f.upgrade()
	f.crash(m)
	f.redial(m.token)
	if ms, err := f.Recover(context.Background(), knownTest); err != nil || len(ms) != 0 {
		t.Fatalf("Recover = %v, %v", ms, err)
	}
	if m.sentry.liveness() == running {
		t.Error("it runs on under the old runsc")
	}
}

// For a moment runsc cannot be read, while it is being installed again for example.
// That says nothing about its version, and must not cost anyone the memory.
func TestUnreadableRunscIsNotAnotherVersion(t *testing.T) {
	f := newFixture(t)
	f.cfg.RefuseOldRunsc = true
	m := f.create()
	image, err := m.Pause(context.Background(), f.pauseDir())
	must(t, err)
	away := f.cfg.RunscBin + ".away"
	must(t, os.Rename(f.cfg.RunscBin, away))
	if _, err := f.Restore(context.Background(), f.spec(), image, ""); err == nil || errors.Is(err, vmm.ErrImageLost) {
		t.Fatalf("Restore = %v, want an error that keeps the image", err)
	}
	must(t, os.Rename(away, f.cfg.RunscBin))
	r, err := f.restore(image, m.token)
	must(t, err)

	f.crash(r.(*machine))
	must(t, os.Rename(f.cfg.RunscBin, away))
	f.redial(m.token)
	ms, _ := f.Recover(context.Background(), knownTest) // it also cannot list the containers
	must(t, os.Rename(away, f.cfg.RunscBin))
	if len(ms) != 1 {
		t.Fatal("a running sandbox was stopped")
	}
	must(t, ms[0].Kill())
}

// The node dies while it deletes a copy, and the operator goes back to that version.
func TestHalfDeletedRunscIsNotUsed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can delete everything")
	}
	f := newFixture(t)
	sidecars := filepath.Join(filepath.Dir(f.cfg.RunscBin), sidecarDir)
	must(t, os.Mkdir(sidecars, 0o755))
	write(t, filepath.Join(sidecars, "gvisor_sentry"), "one")
	script, err := os.ReadFile(f.cfg.RunscBin)
	must(t, err)
	old, _ := f.upgrade()
	stuck := filepath.Join(f.runscDir(), old, sidecarDir)
	must(t, os.Chmod(stuck, 0o555)) // what is in there stays
	f.collect()
	if exists(f.runscPath(old)) {
		t.Fatal("nothing was deleted; this does not test what it says")
	}
	for _, dir := range []string{stuck, filepath.Join(f.runscDir(), newPrefix+old, sidecarDir)} {
		if exists(dir) {
			must(t, os.Chmod(dir, 0o755))
		}
	}

	write(t, f.cfg.RunscBin, string(script))
	f.Driver = NewDriver(f.cfg)
	if got := f.current(); got != old {
		t.Fatalf("runsc is now %s, was %s", got, old)
	}
	if !exists(f.runscPath(old)) || read(t, filepath.Join(f.runscDir(), old, sidecarDir, "gvisor_sentry")) != "one" {
		t.Error("the copy is not complete")
	}
}

func TestCollectKeepsWhatMayBeUsed(t *testing.T) {
	f := newFixture(t)
	m := f.create()
	image, err := m.Pause(context.Background(), f.pauseDir())
	must(t, err)
	old, now := f.upgrade()
	write(t, f.cfg.ShimBin, "#!/bin/sh\n# newer\n")
	oldAgent := m.versions.Agent
	keep := map[string]bool{testID: true}

	must(t, f.Sweep(context.Background(), keep))
	if !exists(f.runscPath(old)) || !exists(f.agentPath(oldAgent)) {
		t.Fatal("deleted what a paused sandbox needs")
	}
	r, err := f.restore(image, m.token)
	must(t, err)
	must(t, f.Sweep(context.Background(), keep))
	if !exists(f.runscPath(old)) || !exists(f.agentPath(oldAgent)) {
		t.Fatal("deleted what a running sandbox uses")
	}
	must(t, r.Kill())

	// A disk of an earlier noded, whose image could be of any version.
	const unknown = "sb_older00000001"
	must(t, os.Mkdir(f.disks.path(unknown), 0o700))
	keep[unknown] = true
	must(t, f.Cleanup(context.Background(), testID))
	if !exists(f.runscPath(old)) || !exists(f.agentPath(oldAgent)) {
		t.Error("deleted a version although a sandbox may need it")
	}
	unfinished := filepath.Join(f.runscDir(), newPrefix+"x")
	must(t, os.Mkdir(unfinished, 0o700))
	must(t, f.Cleanup(context.Background(), unknown))
	if exists(f.runscPath(old)) || exists(f.agentPath(oldAgent)) || exists(unfinished) || exists(filepath.Join(f.usesDir(), testID)) {
		t.Error("kept what nothing uses")
	}
	if !exists(f.runscPath(now)) {
		t.Error("deleted the current runsc")
	}
}

func TestOldVersionsAreReported(t *testing.T) {
	f := newFixture(t)
	var warned string
	f.cfg.Warn = func(msg string, _ ...any) { warned = msg }
	f.create()
	must(t, f.Sweep(context.Background(), knownTest))
	if warned != "" {
		t.Errorf("warned without a reason: %s", warned)
	}
	f.upgrade()
	must(t, f.Sweep(context.Background(), knownTest))
	if !strings.Contains(warned, "older runsc") {
		t.Errorf("no warning: %q", warned)
	}
}

// Hashing 119 MB is too much for every start.
func TestRunscIsReadOnlyWhenItChanged(t *testing.T) {
	f := newFixture(t)
	name := f.current()
	must(t, os.Chmod(f.cfg.RunscBin, 0o111)) // changes the ctime
	if os.Geteuid() != 0 {
		if _, err := f.stageRunsc(); err == nil {
			t.Error("did not look again after a change")
		}
	}
	must(t, os.Chmod(f.cfg.RunscBin, 0o755))
	if got := f.current(); got != name {
		t.Errorf("the same content is now called %q", got)
	}
	f.runscName = strings.Repeat("a", 64) // what the cache says, if it is asked
	must(t, os.MkdirAll(filepath.Dir(f.runscPath(f.runscName)), 0o700))
	write(t, f.runscPath(f.runscName), "")
	if got := f.current(); got != f.runscName {
		t.Error("runsc was read again although nothing changed")
	}
}

func TestRunscNeedsAVolumeItCanRunFrom(t *testing.T) {
	if err := checkExec(filepath.Join(t.TempDir(), "not/made/yet")); err != nil {
		t.Error(err)
	}
	if err := checkExec("/proc/none"); err == nil { // always noexec
		t.Error("accepted a noexec volume")
	}
}

// Newer releases come as several files, and runsc finds the others next to itself.
func TestRunscIsCopiedWithItsSidecars(t *testing.T) {
	f := newFixture(t)
	alone := f.current()
	dir := filepath.Join(filepath.Dir(f.cfg.RunscBin), sidecarDir)
	must(t, os.Mkdir(dir, 0o755))
	write(t, filepath.Join(dir, "gvisor_sentry"), "one")
	link := filepath.Join(t.TempDir(), "runsc") // must not hide them
	must(t, os.Symlink(f.cfg.RunscBin, link))
	f.cfg.RunscBin = link
	one := f.current()
	if got := read(t, filepath.Join(f.runscDir(), one, sidecarDir, "gvisor_sentry")); got != "one" {
		t.Errorf("sidecar = %q", got)
	}
	time.Sleep(10 * time.Millisecond)
	write(t, filepath.Join(dir, "gvisor_sentry"), "two")
	if two := f.current(); alone == one || one == two || two == "" {
		t.Error("versions that differ in a sidecar have one name")
	}
}
