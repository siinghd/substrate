package firecracker

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"time"

	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// recoverParallelism bounds how many surviving VMMs are contacted at once.
const recoverParallelism = 16

// Recover takes over VMMs that outlived the previous noded.
//
// The jailer daemonizes them, so they survive a crash of noded and keep writing
// their disks. For every sandbox in known, which must be those the store calls
// running, a VMM whose guest agent answers is returned as a live machine; one
// that cannot be reached is stopped, so a replacement can start safely. The
// caller owns the returned machines and must register them.
//
// Call it before Sweep and before anything can start a sandbox. It is optional:
// Sweep alone stops every survivor, and they restart from their disks.
func (d *Driver) Recover(ctx context.Context, known map[string]bool) ([]vmm.Machine, error) {
	jails, err := d.listJails()
	if err != nil {
		return nil, err
	}
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		machines []vmm.Machine
		errs     []error
		slots    = make(chan struct{}, recoverParallelism)
	)
	for _, j := range jails {
		if !known[j.id] || d.isLive(j.id) {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			m, err := d.recoverOne(ctx, j)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
			} else if m != nil {
				machines = append(machines, m)
			}
		}()
	}
	wg.Wait()
	return machines, errors.Join(errs...)
}

// recoverOne returns nil, nil if no VMM is left for this jail.
func (d *Driver) recoverOne(ctx context.Context, j jailDirs) (*machine, error) {
	procs, err := findJailProcs(d.rootLink, j.root())
	if err != nil {
		return nil, fmt.Errorf("recover %s: %w", j.id, err)
	}
	if len(procs) == 0 {
		return nil, nil
	}
	if len(procs) == 1 {
		l := &launched{j: j, proc: procs[0], cli: NewClient(dialInJail(j, fcAPISockInChroot))}
		m, err := d.reattach(ctx, l)
		if err == nil {
			d.log.Info("took over a running vmm", "sandbox", j.id, "pid", l.proc.pid)
			return m, nil
		}
		l.cli.Close()
		if ctx.Err() != nil {
			// We were told to stop, which says nothing about the VMM.
			l.proc.release()
			return nil, fmt.Errorf("recover %s: %w", j.id, ctx.Err())
		}
		d.log.Warn("could not take over a running vmm; stopping it", "sandbox", j.id, "err", err.Error())
	}
	for _, p := range procs {
		p.release()
	}
	if err := d.killJail(j); err != nil {
		return nil, fmt.Errorf("recover %s: %w", j.id, err)
	}
	return nil, nil
}

// reattach connects to a running VMM. On error the VMM is left as it was.
func (d *Driver) reattach(ctx context.Context, l *launched) (*machine, error) {
	info, err := l.cli.GetInstanceInfo(ctx)
	if err != nil {
		return nil, err
	}
	switch info.State {
	case "Running":
	case "Paused": // the previous noded died in the middle of a pause
		if err := l.cli.PatchVM(ctx, VMState{State: "Resumed"}); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("microVM state is %q", info.State)
	}
	size, err := l.cli.GetMachineConfig(ctx)
	if err != nil {
		return nil, err
	}
	// Whatever images exist are older than the guest that is running now.
	if err := spendImages(l.j); err != nil {
		return nil, err
	}
	sess, err := connectGuest(ctx, dialInJail(l.j, fcVsockUDSInChroot), 5*time.Second)
	if err != nil {
		return nil, err
	}
	if _, err := sess.Hello(5 * time.Second); err != nil {
		sess.Close()
		return nil, err
	}
	return d.adopt(vmm.Spec{
		ID:       l.j.id,
		Template: vmm.TemplateSpec{MemMiB: size.MemSizeMib, VCPUs: size.VcpuCount},
	}, l, sess), nil
}

// Sweep clears up after an unclean exit, at boot, before anything can start a
// sandbox. keep holds every sandbox the store still knows, paused ones included.
//
// Sandboxes not in keep are destroyed with their disks. For those in keep, the
// disk stays and a VMM that nobody owns is stopped. Only directories named like
// a sandbox id are looked at.
func (d *Driver) Sweep(ctx context.Context, keep map[string]bool) error {
	jails, err := d.listJails()
	if err != nil {
		return err
	}
	if len(jails) > 0 && keep == nil {
		// Far more likely a store error that was not checked than a node whose
		// every sandbox should be deleted. An empty map says the latter.
		return fmt.Errorf("sweep: refusing a nil keep set while %d sandboxes exist on disk", len(jails))
	}
	var errs []error
	for _, j := range jails {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(errs, err)...)
		}
		switch {
		case !keep[j.id]:
			d.log.Warn("removing a sandbox the store does not know", "sandbox", j.id)
			if err := d.Cleanup(ctx, j.id); err != nil {
				errs = append(errs, err)
			}
		case !d.isLive(j.id):
			if err := d.killJail(j); err != nil {
				errs = append(errs, fmt.Errorf("sweep %s: %w", j.id, err))
			}
		}
	}
	return errors.Join(errs...)
}

func (d *Driver) listJails() ([]jailDirs, error) {
	entries, err := os.ReadDir(d.cfg.JailBaseDir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var jails []jailDirs
	for _, e := range entries {
		if !e.IsDir() || !ids.ValidSandboxID(e.Name()) {
			continue
		}
		j, err := d.jailFor(e.Name())
		if err != nil {
			return nil, err
		}
		jails = append(jails, j)
	}
	return jails, nil
}
