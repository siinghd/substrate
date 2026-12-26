package gvisor

import (
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// Ready reports whether this node can run sandboxes, naming every missing
// prerequisite at once. It changes nothing.
func (d *Driver) Ready(ctx context.Context) error {
	var errs []error
	if _, err := exec.LookPath(d.cfg.RunscBin); err != nil {
		errs = append(errs, fmt.Errorf("runsc: %w", err))
	} else if _, err := d.runsc(ctx, "--version"); err != nil {
		errs = append(errs, err)
	}
	if err := checkShim(d.cfg.ShimBin); err != nil {
		errs = append(errs, err)
	}
	if err := d.cg.check(); err != nil {
		errs = append(errs, err)
	}
	if err := d.disks.ops.check(); err != nil {
		errs = append(errs, err)
	}
	for _, dir := range []string{d.cfg.TemplateDir, d.cfg.DiskDir} {
		if err := checkOverlayPath(dir); err != nil {
			errs = append(errs, err)
		}
	}
	if err := checkExec(d.cfg.BundleDir); err != nil {
		errs = append(errs, err)
	}
	if _, err := resolvConf(d.cfg.DNS); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// checkExec refuses a volume that programs cannot run from: runsc is started from
// a copy in dir, which may not exist yet.
func checkExec(dir string) error {
	var st unix.Statfs_t
	err := unix.Statfs(dir, &st)
	for errors.Is(err, unix.ENOENT) && dir != filepath.Dir(dir) {
		dir = filepath.Dir(dir)
		err = unix.Statfs(dir, &st)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	if st.Flags&unix.ST_NOEXEC != 0 {
		return fmt.Errorf("%s is mounted noexec, but runsc runs from a copy there", dir)
	}
	return nil
}

func checkShim(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("guest agent: %w", err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("guest agent %s is not an executable file", path)
	}
	// requireStatic lets non-ELF files through for Create; a node that is
	// about to serve tenants needs the real agent.
	f, err := elf.Open(path)
	if err != nil {
		return fmt.Errorf("guest agent %s is not a valid binary: %w", path, err)
	}
	f.Close()
	return requireStatic(path)
}

// Recover takes over the sandboxes that a noded which crashed left running, with
// everything in their memory. Those in known, which must be the ones the store
// calls running, are returned as live machines if their agent answers. All others
// are stopped and keep their disks, from which they start again. The caller owns
// the returned machines and must register them. Run it at boot, before Sweep and
// before anything can start a sandbox.
//
// How many guests answer late, or never, does not decide how long it takes: it
// waits for all agents at the same time, and stops what is left after recoverWait.
func (d *Driver) Recover(ctx context.Context, known map[string]bool) ([]vmm.Machine, error) {
	left := map[string]bool{}
	errs := d.addContainers(ctx, left)
	errs = append(errs, addSandboxDirs(left, d.cfg.SockDir, d.liveDir())...)
	if len(left) == 0 {
		return nil, errors.Join(errs...)
	}
	r := &recovery{end: time.Now().Add(d.recoverWait), slots: make(chan struct{}, recoverParallelism)}
	if d.cfg.RefuseOldRunsc {
		var err error
		if r.current, err = d.currentRunsc(); err != nil {
			d.cfg.Warn("cannot tell which sandboxes run on another version of runsc; taking them all over", "err", err.Error())
		}
	}
	var err error
	if r.swap, err = d.cg.ensure(); err != nil {
		// Without limits nothing may run on. Stopping still works.
		errs = append(errs, fmt.Errorf("prepare sandbox cgroup: %w", err))
		known = nil
	}
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		machines []vmm.Machine
	)
	for id := range left {
		if d.tracked(id) != nil {
			continue
		}
		wg.Go(func() {
			m, err := d.recoverOne(ctx, id, known[id], r)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
			} else if m != nil {
				machines = append(machines, m)
			}
		})
	}
	wg.Wait()
	return machines, errors.Join(errs...)
}

// recoverOne takes over one sandbox, or stops it and returns nil, nil.
func (d *Driver) recoverOne(ctx context.Context, id string, wanted bool, r *recovery) (vmm.Machine, error) {
	if wanted {
		m, err := d.adopt(ctx, id, r)
		if err == nil {
			d.cfg.Log("took over a running sandbox", "sandbox", id, "pid", m.sentry.pid)
			return m, nil
		}
		if ctx.Err() != nil {
			// We were told to stop, which says nothing about the sandbox. The next
			// noded can have it.
			return nil, fmt.Errorf("take over %s: %w", id, err)
		}
		metrics.IncDriverError(tierName, "adopt")
		d.cfg.Warn("could not take over a running sandbox; it restarts from its disk", "sandbox", id, "err", err.Error())
	}
	if err := r.work(func() error { return d.halt(ctx, id) }); err != nil {
		d.mu.Lock()
		d.unstopped[id] = true
		d.mu.Unlock()
		return nil, fmt.Errorf("stop %s: %w", id, err)
	}
	d.cfg.Log("stopped a sandbox of the previous process", "sandbox", id)
	return nil, nil
}

// Sweep removes what a previous noded left behind for sandboxes not in keep:
// containers, mounts, bundles, cgroups, half-built templates and DISKS. keep must
// therefore name every sandbox that is not destroyed, running or not. Those are
// left alone, except that a container Recover could not stop is tried once more.
//
// Only names built from a valid sandbox id are touched. Everything that can be
// removed is, and every failure is returned.
func (d *Driver) Sweep(ctx context.Context, keep map[string]bool) error {
	owned, errs := d.ownedSandboxes(ctx)
	for id := range owned {
		if d.tracked(id) != nil {
			continue
		}
		if keep[id] {
			if err := d.retryStop(ctx, id); err != nil {
				errs = append(errs, fmt.Errorf("stop %s: %w", id, err))
			}
			continue
		}
		if err := d.reap(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("sweep %s: %w", id, err))
			continue
		}
		d.cfg.Log("swept orphaned sandbox", "sandbox", id)
	}
	errs = append(errs, d.sweepEmptyCgroups(keep)...)
	errs = append(errs, d.sweepTemplateStaging()...)
	d.collect()
	d.warnOldRunsc()
	return errors.Join(errs...)
}

func (d *Driver) retryStop(ctx context.Context, id string) error {
	d.mu.Lock()
	unstopped := d.unstopped[id]
	d.mu.Unlock()
	if !unstopped {
		return nil
	}
	if err := d.halt(ctx, id); err != nil {
		return err
	}
	d.mu.Lock()
	delete(d.unstopped, id)
	d.mu.Unlock()
	return nil
}

// ownedSandboxes collects ids from this driver's own directories: runsc's
// state, the bundles, the socket directories, the disks and the records.
func (d *Driver) ownedSandboxes(ctx context.Context) (map[string]bool, []error) {
	owned := map[string]bool{}
	errs := d.addContainers(ctx, owned)
	return owned, append(errs, addSandboxDirs(owned, d.cfg.BundleDir, d.cfg.SockDir, d.cfg.DiskDir, d.usesDir(), d.liveDir())...)
}

// addContainers adds the sandboxes runsc has a container of.
func (d *Driver) addContainers(ctx context.Context, owned map[string]bool) []error {
	out, err := d.runsc(ctx, "list", "-quiet")
	for _, cid := range strings.Fields(string(out)) {
		if id, ok := sandboxOf(cid); ok {
			owned[id] = true
		}
	}
	if err != nil {
		return []error{err}
	}
	return nil
}

// addSandboxDirs adds the sandboxes that have a directory in one of dirs.
func addSandboxDirs(owned map[string]bool, dirs ...string) (errs []error) {
	for _, dir := range dirs {
		entries, err := readDirIfExists(dir)
		if err != nil {
			errs = append(errs, err)
		}
		for _, e := range entries {
			if ids.ValidSandboxID(e.Name()) {
				owned[e.Name()] = true
			}
		}
	}
	return errs
}

// sweepEmptyCgroups removes leaked cgroup directories that no bundle accounts
// for. The slice name is shared by every noded on the host, so a cgroup we
// know only by name may belong to another one: rmdir refuses if it has
// processes, and that refusal is respected rather than answered with a kill.
func (d *Driver) sweepEmptyCgroups(keep map[string]bool) []error {
	entries, err := readDirIfExists(d.cg.path())
	if err != nil {
		return []error{err}
	}
	var errs []error
	for _, e := range entries {
		id, ok := sandboxOf(e.Name())
		if !ok || !e.IsDir() || keep[id] || d.tracked(id) != nil {
			continue
		}
		switch err := unix.Rmdir(d.cg.leaf(id)); {
		case err == nil, errors.Is(err, unix.ENOENT):
		case errors.Is(err, unix.EBUSY), errors.Is(err, unix.ENOTEMPTY):
			d.cfg.Warn("leaving a populated sandbox cgroup this node does not own", "cgroup", d.cg.leaf(id))
		default:
			errs = append(errs, fmt.Errorf("remove sandbox cgroup: %w", err))
		}
	}
	return errs
}

// sweepTemplateStaging removes copies interrupted before they were published.
func (d *Driver) sweepTemplateStaging() []error {
	d.tmplMu.Lock()
	defer d.tmplMu.Unlock()
	entries, err := readDirIfExists(d.cfg.TemplateDir)
	if err != nil {
		return []error{err}
	}
	var errs []error
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), stagingPrefix) {
			if err := os.RemoveAll(filepath.Join(d.cfg.TemplateDir, e.Name())); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errs
}

// sandboxOf is the strict inverse of containerID.
func sandboxOf(cid string) (string, bool) {
	id, ok := strings.CutPrefix(cid, containerPrefix)
	return id, ok && ids.ValidSandboxID(id)
}

func readDirIfExists(dir string) ([]os.DirEntry, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return entries, err
}
