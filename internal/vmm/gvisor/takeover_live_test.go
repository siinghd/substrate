//go:build linux

package gvisor

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/substrate-sh/substrate/internal/vmm"
)

// In these tests a noded is really killed: it is a process of its own, running
// TestCrashHelper, and often has mounts of its own like one under systemd.

// crashJob is what the helper is to do before it is killed.
type crashJob struct {
	RunscBin, ShimBin, TemplateDir, DiskDir, StateDir, BundleDir, SockDir, CgroupParent string
	TemplateRoots, DNS                                                                  []string

	Rootfs string
	IDs    []string
	// Do is create, recover (what the noded before it left) or pause (create, and
	// report before the pause begins).
	Do       string
	Script   string // runs in every sandbox; its output is reported
	PauseDir string
}

const (
	crashJobEnv = "SUBSTRATE_TEST_CRASH_JOB"
	readyPrefix = "HELPER-READY "
)

func TestCrashHelper(t *testing.T) {
	blob := os.Getenv(crashJobEnv)
	if blob == "" {
		t.Skip("only runs as a helper of the live tests")
	}
	var job crashJob
	must(t, json.Unmarshal([]byte(blob), &job))
	d := NewDriver(Config{
		RunscBin: job.RunscBin, ShimBin: job.ShimBin, TemplateDir: job.TemplateDir, DiskDir: job.DiskDir,
		StateDir: job.StateDir, BundleDir: job.BundleDir, SockDir: job.SockDir,
		CgroupParent: job.CgroupParent, TemplateRoots: job.TemplateRoots, DNS: job.DNS, OverlaySizeMiB: 512,
		Log: func(msg string, kv ...any) { t.Logf("%s %v", msg, kv) },
	})
	ctx := context.Background()
	machines := map[string]vmm.Machine{}
	if job.Do == "recover" {
		ms, err := d.Recover(ctx, asSet(job.IDs))
		must(t, err)
		for _, m := range ms {
			machines[m.ID()] = m
		}
	} else {
		for _, id := range job.IDs {
			machines[id] = liveCreate(t, d, liveSpec(id, job.Rootfs))
		}
	}
	out := map[string]string{}
	for id, m := range machines {
		out[id] = guestShell(t, ctx, m)(job.Script)
	}
	report, err := json.Marshal(out)
	must(t, err)
	fmt.Printf("\n%s%s\n", readyPrefix, report)
	if job.Do == "pause" {
		image, err := machines[job.IDs[0]].Pause(ctx, job.PauseDir)
		fmt.Println("pause returned", image, err)
	}
	select {} // until it is killed
}

func asSet(ids []string) map[string]bool {
	set := map[string]bool{}
	for _, id := range ids {
		set[id] = true
	}
	return set
}

// doomedNoded starts a helper with d's directories and waits for its report. kill
// ends it like kill -9 or the OOM killer.
func doomedNoded(t *testing.T, d *Driver, ownMounts bool, job crashJob) (out map[string]string, kill func()) {
	t.Helper()
	c := d.cfg
	job.RunscBin, job.ShimBin, job.TemplateDir, job.DiskDir = c.RunscBin, c.ShimBin, c.TemplateDir, c.DiskDir
	job.StateDir, job.BundleDir, job.SockDir = c.StateDir, c.BundleDir, c.SockDir
	job.CgroupParent, job.TemplateRoots, job.DNS = c.CgroupParent, c.TemplateRoots, c.DNS
	blob, err := json.Marshal(job)
	must(t, err)
	self, err := os.Executable()
	must(t, err)
	args := []string{self, "-test.run", "^TestCrashHelper$", "-test.v", "-test.timeout", "5m"}
	if ownMounts {
		// It execs, so the process we kill is the helper.
		args = append([]string{"unshare", "--mount", "--propagation", "slave"}, args...)
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(os.Environ(), crashJobEnv+"="+string(blob))
	cmd.Stderr = os.Stderr
	pipe, err := cmd.StdoutPipe()
	must(t, err)
	must(t, cmd.Start())
	killed := false
	kill = func() {
		if !killed {
			killed = true
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}
	t.Cleanup(kill)
	var log strings.Builder
	for sc := bufio.NewScanner(pipe); sc.Scan(); {
		if report, ok := strings.CutPrefix(sc.Text(), readyPrefix); ok {
			must(t, json.Unmarshal([]byte(report), &out))
			go func() {
				for sc.Scan() {
				}
			}()
			return out, kill
		}
		log.WriteString(sc.Text() + "\n")
	}
	t.Fatalf("the helper did not get ready:\n%s", log.String())
	return nil, nil
}

func takeOver(t *testing.T, d *Driver, ids ...string) map[string]*machine {
	t.Helper()
	start := time.Now()
	ms, err := d.Recover(context.Background(), asSet(ids))
	must(t, err)
	t.Logf("recovered %d of %d in %v", len(ms), len(ids), time.Since(start).Round(time.Millisecond))
	out := map[string]*machine{}
	for _, m := range ms {
		out[m.ID()] = m.(*machine)
	}
	return out
}

func TestLiveGvisorTakeOverAfterKill(t *testing.T) {
	requireGvisor(t)
	rootfs := testRootfs(t)
	for name, ownMounts := range map[string]bool{"same mounts": false, "own mounts": true} {
		t.Run(name, func(t *testing.T) {
			d, ctx := gvDriver(t), context.Background()
			d.cfg.TemplateRoots = []string{filepath.Dir(rootfs)}
			known := []string{"sb_gvtake0000001", "sb_gvtake0000002", "sb_gvtake0000003"}
			const stranger = "sb_gvtake0000009"
			first, kill := doomedNoded(t, d, ownMounts, crashJob{
				Rootfs: rootfs, IDs: append(slices.Clone(known), stranger), Do: "create",
				Script: "echo kept > /root/file; " + counting,
			})
			pids := map[string]int{}
			for id, out := range first {
				pids[id], _ = counter(t, out)
			}
			kill()
			if visible := exists(filepath.Join(d.sockPath(known[0]), agentSock)); visible == ownMounts {
				t.Fatalf("old socket visible: %v; this does not test what it says", visible)
			}
			time.Sleep(time.Second)

			// The next noded takes over and crashes as well.
			second, kill := doomedNoded(t, d, ownMounts, crashJob{IDs: known, Do: "recover", Script: "cat /dev/shm/n"})
			if len(second) != len(known) {
				t.Fatalf("took over %v, want %v", second, known)
			}
			kill()

			next := NewDriver(d.cfg)
			ms := takeOver(t, next, known...)
			must(t, next.Sweep(ctx, asSet(known)))
			if exists(d.cg.leaf(stranger)) || exists(d.disks.path(stranger)) {
				t.Error("a sandbox nobody knows was left")
			}
			for _, id := range known {
				m := ms[id]
				if m == nil {
					t.Fatalf("%s was not taken over", id)
				}
				sh := guestShell(t, ctx, m)
				pid, n := counter(t, sh("cat /dev/shm/n"))
				if _, n2 := counter(t, sh("sleep 0.3; cat /dev/shm/n")); pid != pids[id] || n2 <= n {
					t.Errorf("%s: process %d became %d, and counts from %d to %d", id, pids[id], pid, n, n2)
				}
				if got := sh("cat /root/file; ls /sock"); got != "kept\nagent.sock" {
					t.Errorf("%s: files = %q", id, got)
				}
				if p, ok := m.VMMpid(); !ok || !exists(fmt.Sprintf("/proc/%d", p)) {
					t.Errorf("%s: VMMpid = %d, %v", id, p, ok)
				}
				if p, ok := m.CgroupPath(); !ok || cpuUsageUS(t, p) == 0 {
					t.Errorf("%s: no CPU time in %q", id, p)
				}
			}
			if found := mountsBelow(t, next.cfg.DiskDir); len(found) != 0 {
				t.Errorf("noded still has disks mounted: %v", found)
			}

			// Everything a machine can do still works.
			m := ms[known[0]]
			before := m.session()
			before.Close()
			if !vmm.WaitFor(20*time.Second, 20*time.Millisecond, func() bool { return m.session() != before }) {
				t.Error("the agent could not reconnect")
			}
			image := livePause(t, m, filepath.Join(t.TempDir(), "pause"))
			r := liveRestore(t, next, liveSpec(known[0], rootfs), image)
			if pid, _ := counter(t, guestShell(t, ctx, r)("cat /dev/shm/n")); pid != pids[known[0]] {
				t.Errorf("process %d became %d after a pause", pids[known[0]], pid)
			}
			must(t, r.Kill())
			must(t, ms[known[1]].Kill())
			waitDone(t, ms[known[1]])
			if _, err := next.runsc(ctx, "kill", "-all", containerID(known[2]), "KILL"); err != nil {
				t.Fatal(err)
			}
			waitDone(t, ms[known[2]]) // it notices a death that is not its doing
			mounts := read(t, "/proc/self/mountinfo")
			for _, id := range known {
				if exists(next.sockPath(id)) || strings.Contains(mounts, next.sockPath(id)) || exists(next.livePath(id)) || exists(next.cg.leaf(id)) {
					t.Errorf("%s left something behind", id)
				}
			}
			wantLoops(t, next, 0)
		})
	}
}

// The guest keeps putting links to a host file where the new socket has to go.
func TestLiveGvisorTakeOverFromAHostileGuest(t *testing.T) {
	requireGvisor(t)
	d, ctx, rootfs := gvDriver(t), context.Background(), testRootfs(t)
	d.cfg.TemplateRoots = []string{filepath.Dir(rootfs)}
	victim := filepath.Join(t.TempDir(), "victim")
	write(t, victim, "keep")
	const once, racing = "sb_gvplant000001", "sb_gvplant000002"
	_, kill := doomedNoded(t, d, true, crashJob{Rootfs: rootfs, IDs: []string{once, racing}, Do: "create",
		Script: `cd /sock; ls -a; rm agent.sock; mkdir -p agent.sock/a; ln -s ` + victim + ` agent.sock/a/b; echo ` + victim + ` > /root/v`})
	kill()
	ms := takeOver(t, d, once, racing)
	if len(ms) != 2 {
		t.Fatalf("took over %d, want 2", len(ms))
	}
	// Now one of them does not stop doing it.
	guestShell(t, ctx, ms[racing])(`setsid sh -c 'while :; do ln -sfn ` + victim + ` /sock/x; mv -f /sock/x /sock/agent.sock; done' >/dev/null 2>&1 </dev/null & sleep 0.3`)
	leaveBehind(ms[once])
	leaveBehind(ms[racing])
	next := NewDriver(d.cfg)
	next.adoptWait = 5 * time.Second
	left := takeOver(t, next, once, racing)
	t.Logf("the racing guest was taken over: %v", left[racing] != nil)
	if left[once] == nil {
		t.Error("a guest cost another sandbox its memory")
	}
	if left[racing] == nil && exists(next.cg.leaf(racing)) {
		t.Error("the racing guest was neither taken over nor stopped")
	}
	fi, err := os.Stat(victim)
	must(t, err)
	if read(t, victim) != "keep" || fi.Mode().Perm() != 0o644 {
		t.Error("a guest reached a file of the host")
	}
}

// leaveBehind makes this process forget a machine without stopping it.
func leaveBehind(m *machine) {
	m.markKilled()
	m.teardownMu.Lock()
	m.tornDown = true
	m.teardownMu.Unlock()
	m.ln.Close()
	m.session().Close()
	m.markDone()
}

// Whatever a crash interrupts, no sandbox may stay frozen.
func TestLiveGvisorCrashDuringPause(t *testing.T) {
	requireGvisor(t)
	d, ctx, rootfs := gvDriver(t), context.Background(), testRootfs(t)
	d.cfg.TemplateRoots = []string{filepath.Dir(rootfs)}
	for i, delay := range []time.Duration{0, 30 * time.Millisecond, 60 * time.Millisecond, 100 * time.Millisecond, 2 * time.Second} {
		id := fmt.Sprintf("sb_gvfrozen0000%d", i)
		pauseDir := filepath.Join(t.TempDir(), "pause")
		out, kill := doomedNoded(t, d, true, crashJob{Rootfs: rootfs, IDs: []string{id}, Do: "pause",
			PauseDir: pauseDir,
			Script:   "dd if=/dev/urandom of=/dev/shm/blob bs=1M count=50 2>/dev/null; echo kept > /root/file;" + counting})
		pid, _ := counter(t, out[id])
		time.Sleep(delay)
		kill()
		st, _ := d.state(ctx, containerID(id))
		begin := time.Now()
		m := takeOver(t, d, id)[id]
		if took := time.Since(begin); m != nil && took > 5*time.Second {
			t.Errorf("the agent needed %v to come back", took)
		}
		t.Logf("killed after %v: runsc said %q, taken over: %v", delay, st.Status, m != nil)
		if m == nil {
			if exists(d.cg.leaf(id)) {
				t.Error("neither taken over nor stopped")
			}
			// Once the image is complete the sandbox is being deleted, and runsc goes on
			// with that without noded. docs/LIMITATIONS.md names this loss.
			saved := exists(filepath.Join(pauseDir, savingName, agentState)) || exists(filepath.Join(pauseDir, imageName))
			if !saved && (st.Status == "running" || st.Status == "paused") {
				t.Error("its memory was lost although it could be saved")
			}
			m = liveCreate(t, d, liveSpec(id, rootfs))
		} else {
			// runsc may have died while it had the CPU limit raised.
			must(t, d.cg.verify(id, m.limits, true))
			sh := guestShell(t, ctx, m)
			_, n := counter(t, sh("cat /dev/shm/n"))
			if now, n2 := counter(t, sh("sleep 0.3; cat /dev/shm/n")); now != pid || n2 <= n {
				t.Errorf("process %d became %d and counts from %d to %d", pid, now, n, n2)
			}
		}
		if got := guestShell(t, ctx, m)("cat /root/file"); got != "kept" {
			t.Errorf("file = %q", got)
		}
		must(t, m.Kill())
	}
}

// otherRunsc is a real second release of runsc, which the test needs because only
// real ones refuse each other's images. SUBSTRATE_TEST_OTHER_RUNSC names it.
func otherRunsc(t *testing.T) (this, other string) {
	t.Helper()
	requireGvisor(t)
	other = os.Getenv("SUBSTRATE_TEST_OTHER_RUNSC")
	if other == "" {
		t.Skip("SUBSTRATE_TEST_OTHER_RUNSC does not name a second release of runsc")
	}
	this, err := exec.LookPath("runsc")
	must(t, err)
	return this, other
}

func TestLiveGvisorSandboxesSurviveAnUpgradeOfRunsc(t *testing.T) {
	this, other := otherRunsc(t)
	rootfs := testRootfs(t)
	for name, step := range map[string][2]string{"upgrade": {this, other}, "downgrade": {other, this}} {
		t.Run(name, func(t *testing.T) {
			d, ctx := gvDriver(t), context.Background()
			d.cfg.TemplateRoots = []string{filepath.Dir(rootfs)}
			d.cfg.RunscBin = filepath.Join(t.TempDir(), "runsc")
			install := func(path string) {
				tmp := d.cfg.RunscBin + ".new"
				must(t, errors.Join(os.Symlink(path, tmp), os.Rename(tmp, d.cfg.RunscBin)))
			}
			install(step[0])
			const paused, survivor = "sb_gvpin00000001", "sb_gvpin00000002"
			spec := liveSpec(paused, rootfs)
			m := liveCreate(t, d, spec)
			old := m.versions.Runsc
			pid, _ := counter(t, guestShell(t, ctx, m)(counting))
			image := livePause(t, m, filepath.Join(t.TempDir(), "pause"))
			out, kill := doomedNoded(t, d, true, crashJob{Rootfs: rootfs, IDs: []string{survivor}, Do: "create", Script: counting})
			survivorPID, _ := counter(t, out[survivor])
			kill()
			install(step[1])

			next := NewDriver(d.cfg)
			var warnings []string
			next.cfg.Warn = func(msg string, kv ...any) { warnings = append(warnings, fmt.Sprint(msg, kv)) }
			ms := takeOver(t, next, survivor)
			must(t, next.Sweep(ctx, asSet([]string{paused, survivor})))
			t.Logf("warnings: %q", warnings)
			if len(warnings) != 1 || !strings.Contains(warnings[0], "running 1 paused_or_stopped 1") {
				t.Error("want one warning that counts both sandboxes")
			}
			now, err := next.currentRunsc()
			must(t, err)

			// Without the old version the image is worthless.
			wrong := filepath.Join(t.TempDir(), imageName)
			must(t, os.CopyFS(wrong, os.DirFS(image)))
			var rec agentRecord
			must(t, readRecord(filepath.Join(wrong, agentState), &rec))
			rec.Runsc = now
			must(t, writeRecord(filepath.Join(wrong, agentState), rec))
			_, err = next.Restore(ctx, spec, wrong, "")
			t.Logf("restore by the other release: %v", err)
			if !errors.Is(err, vmm.ErrImageLost) || !strings.Contains(err.Error(), "version") {
				t.Errorf("err = %v; the releases do not refuse each other's images, so this proves nothing", err)
			}
			must(t, writeRecord(filepath.Join(next.usesDir(), paused), m.versions)) // as before that

			r := liveRestore(t, next, spec, image)
			if got, _ := counter(t, guestShell(t, ctx, r)("cat /dev/shm/n")); got != pid || r.versions.Runsc != old {
				t.Errorf("process %d became %d, on runsc %s", pid, got, r.versions.Runsc)
			}
			s := ms[survivor]
			if s == nil {
				t.Fatal("the running sandbox was not taken over")
			}
			image = livePause(t, s, filepath.Join(t.TempDir(), "pause"))
			s = liveRestore(t, next, liveSpec(survivor, rootfs), image)
			if got, _ := counter(t, guestShell(t, ctx, s)("cat /dev/shm/n")); got != survivorPID {
				t.Errorf("process %d became %d", survivorPID, got)
			}

			must(t, r.Kill())
			if fresh := liveCreate(t, next, spec); fresh.versions.Runsc != now {
				t.Error("a sandbox that boots did not change to the new runsc")
			}
			if !exists(next.runscPath(old)) {
				t.Error("the old runsc is gone while a sandbox runs on it")
			}
			must(t, next.Cleanup(ctx, survivor))
			if exists(next.runscPath(old)) {
				t.Error("the old runsc was not deleted after its last sandbox")
			}
		})
	}
}

func TestLiveGvisorOldRunscCanBeRefused(t *testing.T) {
	this, other := otherRunsc(t)
	rootfs := testRootfs(t)
	d, ctx := gvDriver(t), context.Background()
	d.cfg.TemplateRoots = []string{filepath.Dir(rootfs)}
	d.cfg.RunscBin = this
	const paused, survivor = "sb_gvrefuse00001", "sb_gvrefuse00002"
	m := liveCreate(t, d, liveSpec(paused, rootfs))
	guestShell(t, ctx, m)("echo kept > /root/file")
	image := livePause(t, m, filepath.Join(t.TempDir(), "pause"))
	_, kill := doomedNoded(t, d, true, crashJob{Rootfs: rootfs, IDs: []string{survivor}, Do: "create", Script: "echo kept > /root/file"})
	kill()

	d.cfg.RunscBin, d.cfg.RefuseOldRunsc = other, true
	next := NewDriver(d.cfg)
	if ms := takeOver(t, next, survivor); len(ms) != 0 || exists(next.cg.leaf(survivor)) {
		t.Error("a sandbox runs on under the old runsc")
	}
	if _, err := next.Restore(ctx, liveSpec(paused, rootfs), image, ""); !errors.Is(err, vmm.ErrImageLost) {
		t.Fatalf("err = %v, want ErrImageLost", err)
	}
	for _, id := range []string{paused, survivor} {
		if got := guestShell(t, ctx, liveCreate(t, next, liveSpec(id, rootfs)))("cat /root/file"); got != "kept" {
			t.Errorf("%s: file = %q", id, got)
		}
	}
}
