package main

import (
	"context"
	"fmt"
	"time"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/reconcile"
	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// minFreeDiskMiB is kept free on the data volume for the database.
const minFreeDiskMiB = 1024

// recoverer is a driver whose sandboxes survive the previous noded: their disks,
// and where it can take them over their machines too.
type recoverer interface {
	Recover(ctx context.Context, known map[string]bool) ([]vmm.Machine, error)
}

// survivors are the machines taken over from the previous process.
type survivors struct {
	machines []vmm.Machine
	// keep is what the driver may not sweep away: every sandbox with a disk.
	keep map[string]bool
}

func recoverMachines(ctx context.Context, st store.Store, drv vmm.Driver, log *logging.Logger) (survivors, error) {
	s := survivors{keep: map[string]bool{}}
	r, recovers := drv.(recoverer)
	if _, sweeps := drv.(vmm.Sweeper); !recovers && !sweeps {
		return s, nil // it keeps nothing that could be taken over or deleted
	}
	rows, err := knownSandboxes(ctx, st)
	if err != nil {
		// Sweeping without the list would delete every tenant's disk.
		return s, fmt.Errorf("list sandboxes: %w", err)
	}
	running := map[string]bool{}
	for _, sb := range rows {
		s.keep[sb.ID] = true
		if sb.State == store.StateRunning || sb.State == store.StateCreating {
			running[sb.ID] = true
		}
	}
	if !recovers {
		return s, nil
	}
	s.machines, err = r.Recover(ctx, running)
	if err != nil {
		// Those that were recovered are still good; Sweep deals with the others.
		log.Error("some machines of the previous process could not be taken over", "err", err.Error())
	}
	return s, nil
}

// knownSandboxes returns every sandbox that is not destroyed, paused ones
// included.
func knownSandboxes(ctx context.Context, st store.Store) ([]*store.Sandbox, error) {
	const page = 500
	var all []*store.Sandbox
	f := store.SandboxFilter{ExcludeDestroyed: true, Limit: page}
	for {
		rows, err := st.ListSandboxes(ctx, f)
		if err != nil {
			return nil, err
		}
		all = append(all, rows...)
		if len(rows) < page {
			return all, nil
		}
		last := rows[len(rows)-1]
		c := store.NewCursor(last.CreatedAt, last.ID)
		f.Cursor = &c
	}
}

func (s survivors) ids() map[string]bool {
	out := make(map[string]bool, len(s.machines))
	for _, m := range s.machines {
		out[m.ID()] = true
	}
	return out
}

// dropUnreachable stops survivors whose network could not be taken over. They
// restart from their disks with a new one; kept, they would run cut off for ever.
func (s *survivors) dropUnreachable(guestIP func(string) (string, bool), log *logging.Logger) {
	var kept []vmm.Machine
	for _, m := range s.machines {
		if _, ok := guestIP(m.ID()); ok {
			kept = append(kept, m)
			continue
		}
		log.Warn("a surviving machine lost its network; restarting it", "sandbox", m.ID())
		if err := m.Kill(); err != nil {
			// Sweep tries again, and stops the boot if it cannot either.
			log.Error("could not stop it", "sandbox", m.ID(), "err", err.Error())
		}
	}
	s.machines = kept
}

func sweepDriver(ctx context.Context, drv vmm.Driver, keep map[string]bool) error {
	sw, ok := drv.(vmm.Sweeper)
	if !ok {
		return nil
	}
	if err := sw.Sweep(ctx, keep); err != nil {
		return fmt.Errorf("clean up after the previous process: %w", err)
	}
	return nil
}

// setCapacity turns on admission control and writes what the node can really
// offer back into cfg, which the API and the cell reporter read. Otherwise the
// API would accept sandboxes that the supervisor then refuses to start.
func setCapacity(cfg *config.Config, sup *reconcile.Supervisor, log *logging.Logger) error {
	mem, err := reconcile.ReadMemory()
	if err != nil {
		if cfg.Node.MemTotalMiB <= 0 {
			return fmt.Errorf("read host memory (or set node.mem_total_mib): %w", err)
		}
		log.Warn("host memory unknown", "err", err.Error())
	}
	available := mem.TotalMiB - hostReserveMiB(mem.TotalMiB)
	if cfg.Node.MemTotalMiB <= 0 {
		cfg.Node.MemTotalMiB = available
	} else if err == nil && cfg.Node.MemTotalMiB > available {
		log.Warn("node.mem_total_mib leaves the host little memory of its own",
			"mem_total_mib", cfg.Node.MemTotalMiB, "suggested_max_mib", available)
	}
	if r := cfg.Limits.MemoryOvercommitRatio; r < 1 {
		// The supervisor only knows overcommit, so undercommit becomes a smaller node.
		cfg.Node.MemTotalMiB = int(float64(cfg.Node.MemTotalMiB) * r)
		cfg.Limits.MemoryOvercommitRatio = 1
	}
	if err := sup.SetSuspendGrace(time.Duration(cfg.Limits.SuspendGraceHours) * time.Hour); err != nil {
		return err
	}
	if err := sup.SetCapacity(reconcile.Capacity{
		TotalMiB:        cfg.Node.MemTotalMiB,
		OvercommitRatio: cfg.Limits.MemoryOvercommitRatio,
		MinFreeDiskMiB:  minFreeDiskMiB,
	}); err != nil {
		return err
	}
	effective := sup.Capacity().OvercommitRatio
	if effective != cfg.Limits.MemoryOvercommitRatio {
		log.Warn("limits.memory_overcommit_ratio is not used: this tier cannot pause sandboxes to get memory back",
			"configured", cfg.Limits.MemoryOvercommitRatio, "effective", effective)
	}
	cfg.Limits.MemoryOvercommitRatio = effective
	return nil
}

// hostReserveMiB is what the host and noded keep. It equals the reserve of the
// gVisor tier's cgroup slice, so admission never promises more than the slice
// allows.
func hostReserveMiB(total int) int { return min(max(total/10, 512), total/2) }
