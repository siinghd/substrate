package gvisor

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// A pause image is a directory with the files runsc writes and one of ours.
//
// It fits the disk only as the disk was when the sandbox stopped. Loading it
// after the sandbox ran again would put old memory, and with it an old idea of
// every open file, on top of newer data. So it is used once: it is renamed before
// runsc may start the guest, and nothing ever loads it under the second name.
//
// For the same reason it gets the name it is loaded by only once the guest is dead.
// If noded dies before that, the next one lets the guest run on.
const (
	savingName  = "image.saving"
	imageName   = "image"
	loadingName = "image.loading"
	agentState  = "agent.json"
)

// imageOverhead is what an image may need beyond the memory the cgroup counts.
const imageOverhead = 16 << 20

// agentRecord is what the host has to remember to recognise the agent in an image.
type agentRecord struct {
	// Token is still in the agent's memory; its file is long gone.
	Token string `json:"token"`
	// Binary is the name of the agent's file below agentsDir. The guest has it
	// mapped, and runsc refuses to restore it over a file that changed.
	Binary string `json:"binary"`
	// Runsc names the copy of runsc that wrote the image, the only version that
	// is sure to load it. Empty in images from before there were copies.
	Runsc string `json:"runsc,omitempty"`
}

type pauseImage struct {
	dir   string
	agent agentRecord
}

// transferTimeout bounds writing or reading size bytes of guest memory. It allows
// for a slow, busy disk.
func transferTimeout(size int64) time.Duration {
	return time.Minute + time.Duration(size/(16<<20))*time.Second
}

// Pause writes the sandbox's memory below destDir, stops it and returns the
// image's path. After an error the sandbox runs on; if that is impossible, Done
// closes.
//
// The guest is frozen before runsc saves it and stays frozen until it is dead or
// the attempt has failed. A plain checkpoint would end it even if the image could
// not be written, and without the freeze it would go on changing its disk.
func (m *machine) Pause(ctx context.Context, destDir string) (string, error) {
	if m.isKilled() {
		return "", vmm.ErrMachineGone
	}
	m.pausing.Store(true)
	defer m.pausing.Store(false)

	saved, err := m.saveFrozen(ctx, destDir)
	if err != nil {
		metrics.IncDriverError(tierName, "pause")
		return "", errors.Join(err, os.RemoveAll(destDir))
	}
	// From here on the guest never runs again.
	if m.markKilled() {
		metrics.IncSandboxStop(tierName, "paused")
	}
	err = m.teardown(context.WithoutCancel(ctx))
	if err == nil {
		// The row will offer this image after a power cut too, so the disk that
		// belongs to it has to be on stable storage as well.
		err = m.drv.disks.sync(m.id)
	}
	image := filepath.Join(destDir, imageName)
	if err == nil {
		err = errors.Join(os.Rename(saved, image), syncDir(destDir))
	}
	if err != nil {
		metrics.IncDriverError(tierName, "pause")
		err = errors.Join(fmt.Errorf("stop paused sandbox: %w", err), os.RemoveAll(destDir))
	}
	// Even if something is left of it: the next start removes that first, and
	// refuses to go on until it could.
	m.markDone()
	if err != nil {
		return "", err
	}
	return image, nil
}

// saveFrozen writes the image under savingName. It leaves the guest frozen if it
// succeeds and running if it fails.
func (m *machine) saveFrozen(ctx context.Context, destDir string) (_ string, err error) {
	d := m.drv
	if err := os.RemoveAll(destDir); err != nil { // of an earlier pause
		return "", err
	}
	image := filepath.Join(destDir, savingName)
	// 0700: this is all of a tenant's memory, and the agent's token.
	if err := os.MkdirAll(image, 0o700); err != nil {
		return "", err
	}
	size := d.cg.memoryUse(m.id, m.limits.memoryBytes) + imageOverhead
	release, err := d.disks.hold(image, size)
	if err != nil {
		return "", err
	}
	defer release()

	defer func() {
		if err != nil {
			m.thaw(ctx)
		}
	}()
	if _, err := d.runscOn(ctx, m.cid, "pause", m.cid); err != nil {
		return "", err
	}
	if _, err := d.runscFor(ctx, d.runscOf(m.id), transferTimeout(size), "checkpoint", "--leave-running",
		"--exclude-committed-zero-pages", "--image-path", image, m.cid); err != nil {
		return "", err
	}
	blob, err := json.Marshal(agentRecord{Token: m.token, Binary: m.versions.Agent, Runsc: m.versions.Runsc})
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(image, agentState), blob, 0o600); err != nil {
		return "", err
	}
	if err := syncTree(image); err != nil {
		return "", fmt.Errorf("write pause image: %w", err)
	}
	return image, errors.Join(syncDir(destDir), syncDir(filepath.Dir(destDir)))
}

// thaw lets the guest run on after a failed pause. The save has cut the agent's
// connection, and supervise takes its new one. A guest that stays frozen is of no
// use to anyone, so then it is killed and the reconciler starts it again.
func (m *machine) thaw(ctx context.Context) {
	if m.isKilled() {
		return
	}
	err := m.drv.cg.limitCPU(m.id, m.limits)
	if err == nil {
		if err = m.drv.resume(context.WithoutCancel(ctx), m.cid); err == nil {
			return
		}
		// `runsc pause` may have failed before it froze anything.
		stCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if st, serr := m.drv.state(stCtx, m.cid); serr == nil && st.Status == "running" {
			return
		}
	}
	m.drv.cfg.Warn("could not wake a sandbox after a failed pause; stopping it", "sandbox", m.id, "err", err.Error())
	_ = m.Kill() // logs its own failure
}

// resume lets a frozen guest run on. Saving it may have cut the agent's connection,
// which the agent does not notice by itself for up to 15 seconds. SIGWINCH makes it
// look; agents that do not know that ignore it, as Go programs do.
func (d *Driver) resume(ctx context.Context, cid string) error {
	if _, err := d.runscOn(ctx, cid, "resume", cid); err != nil {
		return err
	}
	if _, err := d.runscOn(ctx, cid, "kill", cid, "SIGWINCH"); err != nil {
		d.cfg.Warn("a sandbox may not answer for some seconds after a failed pause", "container", cid, "err", err.Error())
	}
	return nil
}

// Restore starts a paused sandbox from its image, which is gone afterwards. An
// image that is already gone means an earlier attempt used it up, and the sandbox
// boots from its disk. vmm.ErrImageLost says that this attempt did.
func (d *Driver) Restore(ctx context.Context, spec vmm.Spec, memFile, _ string) (vmm.Machine, error) {
	if !ids.ValidSandboxID(spec.ID) {
		return nil, fmt.Errorf("refusing hostile sandbox id %q", spec.ID)
	}
	if !filepath.IsAbs(memFile) || filepath.Base(memFile) != imageName {
		return nil, fmt.Errorf("not a pause image of this tier: %q", memFile)
	}
	if _, err := os.Stat(memFile); errors.Is(err, fs.ErrNotExist) {
		if err := os.RemoveAll(filepath.Join(filepath.Dir(memFile), loadingName)); err != nil {
			return nil, err
		}
		return d.Create(ctx, spec)
	} else if err != nil {
		return nil, err
	}
	current := ""
	if d.cfg.RefuseOldRunsc {
		// Not knowing the version is no reason to give up the memory.
		var err error
		if current, err = d.currentRunsc(); err != nil {
			return nil, err
		}
	}
	img, err := d.openImage(memFile, current)
	if err != nil {
		if rerr := os.RemoveAll(memFile); rerr != nil {
			return nil, errors.Join(err, rerr)
		}
		return nil, fmt.Errorf("%w: %w", vmm.ErrImageLost, err)
	}
	return d.start(ctx, spec, img)
}

// openImage reads what is known about an image and checks that it can be loaded. If
// current is not empty, only that version of runsc may have saved it.
func (d *Driver) openImage(dir, current string) (*pauseImage, error) {
	blob, err := os.ReadFile(filepath.Join(dir, agentState))
	if err != nil {
		return nil, err
	}
	img := &pauseImage{dir: dir}
	if err := json.Unmarshal(blob, &img.agent); err != nil {
		return nil, fmt.Errorf("read pause image: %w", err)
	}
	// An empty token would let any guest process pass for the agent.
	if raw, err := hex.DecodeString(img.agent.Token); err != nil || len(raw) != agentTokenBytes {
		return nil, errors.New("pause image has no valid agent token")
	}
	if !validHash(img.agent.Binary) {
		return nil, errors.New("pause image does not name its agent")
	}
	if _, err := os.Stat(d.agentPath(img.agent.Binary)); err != nil {
		return nil, fmt.Errorf("the agent of the pause image is gone: %w", err)
	}
	if name := img.agent.Runsc; name != "" {
		if !validHash(name) {
			return nil, errors.New("pause image does not name its runsc")
		}
		if current != "" && name != current {
			return nil, errors.New("the pause image was saved by another version of runsc")
		}
		if _, err := os.Stat(d.runscPath(name)); err != nil {
			return nil, fmt.Errorf("the runsc of the pause image is gone: %w", err)
		}
	}
	return img, nil
}

// claim makes sure that the image cannot be loaded again, even after a power cut,
// and returns where it is now.
func (p *pauseImage) claim() (string, error) {
	parent := filepath.Dir(p.dir)
	loading := filepath.Join(parent, loadingName)
	if err := os.RemoveAll(loading); err != nil {
		return "", err
	}
	if err := os.Rename(p.dir, loading); err != nil {
		return "", err
	}
	return loading, syncDir(parent)
}

// size is how much there is to read; an error only costs a longer timeout's worth
// of accuracy.
func (p *pauseImage) size() (total int64) {
	entries, _ := os.ReadDir(p.dir)
	for _, e := range entries {
		if fi, err := e.Info(); err == nil {
			total += fi.Size()
		}
	}
	return total
}

// memoryUse is what the sandbox occupies now, or max if that cannot be read.
func (c *cgroupSlice) memoryUse(id string, max int64) int64 {
	n, err := readInt(filepath.Join(c.leaf(id), "memory.current"))
	if err != nil {
		return max
	}
	return n
}

// hold sets space aside for a pause image in dir, until release. It refuses if
// the volume would then no longer have room for what was promised to the disks:
// sandboxes that cannot write are worse than one that cannot pause.
func (s *diskStore) hold(dir string, size int64) (release func(), err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	free, err := s.freeBytes(dir)
	if err != nil {
		return nil, fmt.Errorf("check free disk: %w", err)
	}
	owed := int64(s.cfg.DiskReserveMiB) << 20
	shared, err := sameVolume(dir, s.cfg.DiskDir)
	if err != nil {
		return nil, err
	}
	if shared {
		promised, used, err := s.usage()
		if err != nil {
			return nil, fmt.Errorf("measure sandbox disks: %w", err)
		}
		owed += max(0, int64(float64(promised)/s.cfg.DiskOvercommit)-used)
	}
	if free-s.held-size < owed {
		return nil, fmt.Errorf("%w: a pause image of up to %d MiB does not fit: %d MiB free, %d MiB of it promised",
			vmm.ErrNoCapacity, size>>20, (free-s.held)>>20, owed>>20)
	}
	s.held += size
	return func() {
		s.mu.Lock()
		s.held -= size
		s.mu.Unlock()
	}, nil
}

func sameVolume(a, b string) (bool, error) {
	var sa, sb unix.Stat_t
	if err := errors.Join(unix.Stat(a, &sa), unix.Stat(b, &sb)); err != nil {
		return false, err
	}
	return sa.Dev == sb.Dev, nil
}

// sync puts a stopped sandbox's disk on stable storage. Getting the lock means
// that the kernel has unmounted it.
func (s *diskStore) sync(id string) error {
	image, err := s.lock(id)
	if err != nil {
		return err
	}
	return errors.Join(image.Sync(), image.Close())
}

func syncTree(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := syncDir(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return syncDir(dir)
}
