package gvisor

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/substrate-sh/substrate/internal/ids"
)

// The driver keeps copies of the guest agent and of runsc, each named by the hash
// of its content:
//
//	agents/HASH      the agent
//	runsc/HASH/      runsc, and the programs it needs beside it
//	uses/ID          which of them a sandbox was last started with
//
// Sandboxes run on the copies, because an upgrade replaces the originals. The
// memory of a sandbox fits only the programs it was saved with: runsc refuses the
// images of its other versions, and to map an agent whose file has changed.
//
// A sandbox has its file in uses from its first start until it is destroyed, so it
// covers a running sandbox and a pause image alike.

// versions are the programs a sandbox runs on, by the names of their copies.
type versions struct {
	Agent string `json:"agent"`
	Runsc string `json:"runsc"`
}

const (
	runscFile = "runsc"
	// sidecarDir holds further programs that runsc starts. Releases since the
	// summer of 2026 have it next to runsc and do not run without it.
	sidecarDir = "gvisor-bin"
	// newPrefix marks copies that are not finished, or are being deleted.
	newPrefix = ".new-"
)

func (d *Driver) agentsDir() string            { return filepath.Join(d.cfg.BundleDir, "agents") }
func (d *Driver) agentPath(name string) string { return filepath.Join(d.agentsDir(), name) }
func (d *Driver) runscDir() string             { return filepath.Join(d.cfg.BundleDir, "runsc") }
func (d *Driver) runscPath(name string) string { return filepath.Join(d.runscDir(), name, runscFile) }
func (d *Driver) usesDir() string              { return filepath.Join(d.cfg.BundleDir, "uses") }

func validHash(name string) bool {
	raw, err := hex.DecodeString(name)
	return err == nil && len(raw) == sha256.Size
}

// pin decides what a sandbox is about to run on and records it: the versions its
// image was saved with, or the current ones. The previous container must be gone,
// since from now on commands for the sandbox use the new choice.
func (d *Driver) pin(id string, img *pauseImage) (v versions, err error) {
	// One step, so that collect does not delete a copy between choice and record.
	d.versionsMu.Lock()
	defer d.versionsMu.Unlock()
	if img != nil {
		v = versions{Agent: img.agent.Binary, Runsc: img.agent.Runsc}
	} else if v.Agent, err = d.stageAgent(); err != nil {
		return v, fmt.Errorf("prepare guest agent: %w", err)
	}
	if v.Runsc == "" {
		if v.Runsc, err = d.stageRunsc(); err != nil {
			return v, fmt.Errorf("prepare runsc: %w", err)
		}
	}
	if had, err := d.uses(id); err == nil && had == v {
		return v, nil
	}
	return v, writeRecord(filepath.Join(d.usesDir(), id), v)
}

func (d *Driver) uses(id string) (v versions, err error) {
	path := filepath.Join(d.usesDir(), id)
	if err := readRecord(path, &v); err != nil {
		return versions{}, err
	}
	if !validHash(v.Agent) || !validHash(v.Runsc) {
		return versions{}, fmt.Errorf("%s does not name an agent and a runsc", path)
	}
	return v, nil
}

// runscOf returns the runsc for commands about a sandbox: the one it runs on, or
// the configured one if that is not known.
func (d *Driver) runscOf(id string) string {
	if v, err := d.uses(id); err == nil {
		if path := d.runscPath(v.Runsc); isThere(path) {
			return path
		}
	}
	return d.cfg.RunscBin
}

func isThere(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// currentRunsc returns the name of the configured runsc. An error says nothing
// about which version that is.
func (d *Driver) currentRunsc() (string, error) {
	d.versionsMu.Lock()
	defer d.versionsMu.Unlock()
	name, err := d.stageRunsc()
	if err != nil {
		return "", fmt.Errorf("copy runsc: %w", err)
	}
	return name, nil
}

// stageAgent copies the configured agent, unless that was done before, and
// returns the name of the copy. The caller holds versionsMu.
func (d *Driver) stageAgent() (string, error) {
	name, err := hashFile(d.cfg.ShimBin)
	if err != nil || isThere(d.agentPath(name)) {
		return name, err
	}
	if err := os.MkdirAll(d.agentsDir(), 0o700); err != nil {
		return "", err
	}
	tmp := filepath.Join(d.agentsDir(), newPrefix+name)
	defer os.Remove(tmp) // a no-op once renamed
	if err := copyHashed(d.cfg.ShimBin, tmp, name); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, d.agentPath(name)); err != nil {
		return "", err
	}
	return name, syncDir(d.agentsDir())
}

// stageRunsc does the same for runsc. That is more than 100 MB, so it is only read
// again when the files look different. The caller holds versionsMu.
func (d *Driver) stageRunsc() (string, error) {
	files, err := runscFiles(d.cfg.RunscBin)
	if err != nil {
		return "", err
	}
	stamp, err := stampOf(files)
	if err != nil {
		return "", err
	}
	if stamp == d.runscStamp && isThere(d.runscPath(d.runscName)) {
		return d.runscName, nil
	}
	sums, h := map[string]string{}, sha256.New()
	for _, rel := range slices.Sorted(maps.Keys(files)) {
		if sums[rel], err = hashFile(files[rel]); err != nil {
			return "", err
		}
		fmt.Fprintf(h, "%s  %s\n", sums[rel], rel)
	}
	name := hex.EncodeToString(h.Sum(nil))
	if !isThere(d.runscPath(name)) {
		if err := d.copyRunsc(name, files, sums); err != nil {
			return "", err
		}
	}
	// If a file was replaced meanwhile, the stamp no longer fits and the next
	// call looks again.
	d.runscStamp, d.runscName = stamp, name
	return name, nil
}

func (d *Driver) copyRunsc(name string, files, sums map[string]string) error {
	tmp := filepath.Join(d.runscDir(), newPrefix+name)
	if err := os.RemoveAll(tmp); err != nil {
		return err
	}
	defer os.RemoveAll(tmp) // a no-op once renamed
	if err := os.MkdirAll(filepath.Join(tmp, sidecarDir), 0o755); err != nil {
		return err
	}
	for rel, src := range files {
		if err := copyHashed(src, filepath.Join(tmp, rel), sums[rel]); err != nil {
			return err
		}
	}
	if err := errors.Join(syncDir(filepath.Join(tmp, sidecarDir)), syncDir(tmp)); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(d.runscDir(), name)); err != nil {
		return err
	}
	return syncDir(d.runscDir())
}

// runscFiles lists what belongs to a runsc, by the path it has in a copy.
func runscFiles(bin string) (map[string]string, error) {
	path, err := exec.LookPath(bin)
	if err != nil {
		return nil, err
	}
	// runsc looks next to the real file, not next to a link to it.
	if path, err = filepath.EvalSymlinks(path); err != nil {
		return nil, err
	}
	files := map[string]string{runscFile: path}
	dir := filepath.Join(filepath.Dir(path), sidecarDir)
	entries, err := readDirIfExists(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		src := filepath.Join(dir, e.Name())
		if fi, err := os.Stat(src); err != nil {
			return nil, err
		} else if fi.Mode().IsRegular() {
			files[filepath.Join(sidecarDir, e.Name())] = src
		}
	}
	return files, nil
}

// stampOf changes when one of the files is replaced or written to.
func stampOf(files map[string]string) (string, error) {
	var b strings.Builder
	for _, rel := range slices.Sorted(maps.Keys(files)) {
		var st unix.Stat_t
		if err := unix.Stat(files[rel], &st); err != nil {
			return "", fmt.Errorf("%s: %w", files[rel], err)
		}
		fmt.Fprintln(&b, rel, st.Dev, st.Ino, st.Size, st.Mtim, st.Ctim)
	}
	return b.String(), nil
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// copyHashed copies a program and makes sure that the copy has the content that
// was hashed: the original may be replaced while we read it.
func copyHashed(src, dst, want string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY|unix.O_NOFOLLOW, 0o700)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h), in)
	// runsc gives up its privileges and starts itself again, so others need access.
	err = errors.Join(err, out.Chmod(0o555), out.Sync())
	// A file cannot be executed while it is open for writing, and a process that is
	// just being started elsewhere in noded has a copy of our descriptor. The lock
	// waits for those.
	syscall.ForkLock.RLock()
	err = errors.Join(err, out.Close())
	syscall.ForkLock.RUnlock()
	if err == nil && hex.EncodeToString(h.Sum(nil)) != want {
		err = fmt.Errorf("%s changed while it was being copied", src)
	}
	return err
}

// collect deletes the copies that nothing uses any more. When that is not certain
// it deletes nothing.
func (d *Driver) collect() {
	d.versionsMu.Lock()
	defer d.versionsMu.Unlock()
	if err := d.collectLocked(); err != nil {
		d.cfg.Warn("could not delete old copies of runsc and the agent", "err", err.Error())
	}
}

func (d *Driver) collectLocked() error {
	agents, aerr := readDirIfExists(d.agentsDir())
	runscs, rerr := readDirIfExists(d.runscDir())
	if err := errors.Join(aerr, rerr); err != nil {
		return err
	}
	if len(agents) <= 1 && len(runscs) <= 1 {
		return nil // usually
	}
	used, certain, err := d.usedVersions()
	if err != nil || !certain {
		return err
	}
	var errs []error
	for dir, entries := range map[string][]os.DirEntry{d.agentsDir(): agents, d.runscDir(): runscs} {
		for _, e := range entries {
			if used[e.Name()] {
				continue
			}
			errs = append(errs, removeCopy(dir, e.Name()))
			d.cfg.Log("deleted an unused copy", "path", filepath.Join(dir, e.Name()))
		}
	}
	return errors.Join(errs...)
}

// removeCopy deletes a copy under another name first: if noded dies halfway, what
// is left must not pass for the complete copy.
func removeCopy(dir, name string) error {
	path := filepath.Join(dir, name)
	if !strings.HasPrefix(name, newPrefix) {
		doomed := filepath.Join(dir, newPrefix+name)
		if err := os.RemoveAll(doomed); err != nil {
			return err
		}
		if err := os.Rename(path, doomed); err != nil {
			return err
		}
		if err := syncDir(dir); err != nil {
			return err
		}
		path = doomed
	}
	return os.RemoveAll(path)
}

// usedVersions returns the names of all copies in use. It is not certain while
// there is a sandbox that nothing is known about.
func (d *Driver) usedVersions() (used map[string]bool, certain bool, err error) {
	agent, aerr := d.stageAgent()
	runsc, rerr := d.stageRunsc()
	if err := errors.Join(aerr, rerr); err != nil {
		return nil, false, err
	}
	used = map[string]bool{agent: true, runsc: true}
	sandboxes := map[string]bool{}
	if errs := addSandboxDirs(sandboxes, d.usesDir(), d.cfg.DiskDir, d.cfg.SockDir); len(errs) > 0 {
		return nil, false, errors.Join(errs...)
	}
	for id := range sandboxes {
		v, err := d.uses(id)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil // last started by a noded that kept no record
		}
		if err != nil {
			return nil, false, err
		}
		used[v.Agent], used[v.Runsc] = true, true
	}
	return used, true, nil
}

// warnOldRunsc tells the operator that an upgrade of runsc has not reached every
// sandbox.
func (d *Driver) warnOldRunsc() {
	entries, err := readDirIfExists(d.usesDir())
	if err != nil {
		d.cfg.Warn("could not check which runsc the sandboxes use", "err", err.Error())
		return
	}
	current, err := d.currentRunsc()
	if err != nil {
		d.cfg.Warn("could not check which runsc the sandboxes use", "err", err.Error())
		return
	}
	runningOld, stoppedOld := 0, 0
	for _, e := range entries {
		if !ids.ValidSandboxID(e.Name()) {
			continue
		}
		switch v, err := d.uses(e.Name()); {
		case err != nil || v.Runsc == current:
		case d.tracked(e.Name()) != nil:
			runningOld++
		default:
			stoppedOld++
		}
	}
	if runningOld+stoppedOld == 0 {
		return
	}
	msg := "sandboxes are still on an older runsc, with the security bugs it has; each changes to the new one when it starts without saved memory"
	if d.cfg.RefuseOldRunsc {
		msg = "paused sandboxes were saved by an older runsc and will start without their memory"
	}
	d.cfg.Warn(msg, "running", runningOld, "paused_or_stopped", stoppedOld)
}

// writeRecord replaces a file, on stable storage, that only root can read.
func writeRecord(path string, v any) error {
	blob, err := json.Marshal(v)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, newPrefix+"*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // a no-op once renamed
	_, err = f.Write(blob)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func readRecord(path string, into any) error {
	blob, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(blob, into); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return nil
}
