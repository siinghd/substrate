package firecracker

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/vmm"
)

type machine struct {
	drv  *Driver
	spec vmm.Spec
	j    jailDirs
	cli  *Client
	proc *vmmProc
	log  *logging.Logger

	// sess is REPLACED on reconnect, so every use goes through session().
	sessMu sync.RWMutex
	sess   *vmm.GuestSession
	ended  bool

	// opMu is held while pausing. A paused guest answers no heartbeat, so its
	// session drops, and supervise must not mistake that for a dead agent.
	opMu sync.Mutex

	// stopReason says why we are stopping the VMM: stopKilled or stopPaused.
	// Unset, an exit is the VMM's own doing. It only affects logs and metrics.
	stopReason atomic.Value
	done       chan struct{}
	doneOnce   sync.Once
}

const (
	stopKilled = "killed"
	stopPaused = "paused"
	stopExited = "exited"
)

var _ vmm.Machine = (*machine)(nil)

func (m *machine) ID() string { return m.spec.ID }
func (m *machine) Caps() vmm.Caps {
	return vmm.Caps{Tier: tierName, Pause: true, Snapshot: true}
}
func (m *machine) Done() <-chan struct{} { return m.done }

// VMMpid reports the VMM's host pid, for the usage sampler.
func (m *machine) VMMpid() (int, bool) {
	if m.proc.exited() {
		return 0, false
	}
	return m.proc.pid, true
}

// session returns the current guest session. Nothing may keep the pointer.
func (m *machine) session() *vmm.GuestSession {
	m.sessMu.RLock()
	defer m.sessMu.RUnlock()
	return m.sess
}

// setSession installs a replacement, unless the machine ended in the meantime.
func (m *machine) setSession(s *vmm.GuestSession) bool {
	m.sessMu.Lock()
	defer m.sessMu.Unlock()
	if m.ended {
		return false
	}
	m.sess = s
	return true
}

// whyStopped names the reason for an exit that has happened.
func (m *machine) whyStopped() string {
	if reason, _ := m.stopReason.Load().(string); reason != "" {
		return reason
	}
	return stopExited
}

// finish releases everything once the VMM process is known to be gone.
func (m *machine) finish() {
	m.doneOnce.Do(func() {
		metrics.IncSandboxStop(tierName, m.whyStopped())
		m.sessMu.Lock()
		m.ended = true
		sess := m.sess
		m.sessMu.Unlock()
		sess.Close()
		m.cli.Close()
		close(m.done)
	})
}

// supervise keeps the machine honest about being alive.
//
// Done fires when the VMM exits for any reason; a crashed microVM would
// otherwise stay "live" for ever and never be restarted. A dropped guest session
// on a live VMM is repaired, because without one every exec and file call fails
// while the sandbox still reports running.
func (m *machine) supervise() {
	t := time.NewTicker(m.drv.cfg.PollInterval)
	defer t.Stop()
	for {
		dropped := false
		select {
		case <-m.done:
			return
		case <-t.C:
		case <-m.session().Done():
			dropped = true
		}
		if m.proc.exited() {
			if m.whyStopped() == stopExited {
				m.log.Warn("vmm exited unexpectedly", "sandbox", m.spec.ID, "pid", m.proc.pid)
			}
			m.finish()
			return
		}
		if dropped {
			m.reconnect()
		}
	}
}

// reconnect replaces a dropped guest session. If the agent does not come back
// within the driver's reconnectWindow it stops the VMM, and the reconciler then
// boots the sandbox from its disk.
func (m *machine) reconnect() {
	// guestd serves one connection at a time; it only accepts the next one once
	// it has seen the old one close.
	m.session().Close()
	deadline := time.Now().Add(m.drv.reconnectWindow)
	var lastErr error
	for {
		if m.proc.exited() {
			return // supervise handles it on the next pass
		}
		if !m.opMu.TryLock() {
			// A pause is running. It ends with the VMM stopped or the guest
			// resumed; only from then on is silence the agent's fault.
			deadline = time.Now().Add(m.drv.reconnectWindow)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		if time.Now().After(deadline) {
			defer m.opMu.Unlock()
			m.log.Error("guest agent did not come back; stopping the vmm",
				"sandbox", m.spec.ID, "err", fmt.Sprint(lastErr))
			if err := m.Kill(); err != nil {
				m.log.Error("could not stop the vmm", "sandbox", m.spec.ID, "err", err.Error())
			}
			return
		}
		m.opMu.Unlock()

		sess, err := connectGuest(context.Background(), dialInJail(m.j, fcVsockUDSInChroot), 2*time.Second)
		if err == nil {
			if _, err = sess.Hello(10 * time.Second); err == nil {
				if !m.setSession(sess) {
					sess.Close()
					return
				}
				metrics.IncAgentReconnect(tierName)
				m.log.Info("guest agent reconnected", "sandbox", m.spec.ID)
				return
			}
			sess.Close()
		}
		lastErr = err
		time.Sleep(100 * time.Millisecond)
	}
}

func (m *machine) Exec(ctx context.Context, spec vmm.ExecSpec) (*vmm.ExecHandle, error) {
	return m.session().Exec(ctx, spec)
}

func (m *machine) Fs() *vmm.FsClient     { return m.session().Fs() }
func (m *machine) Ports() []vmm.PortInfo { p, _ := m.session().WaitPorts(0); return p }

func (m *machine) Reseed(ctx context.Context, vmgenid string) (vmm.ReseedAck, error) {
	return m.session().Reseed(vmgenid, 10*time.Second)
}

func (m *machine) Metrics(ctx context.Context) (*vmm.GuestMetrics, error) {
	gm, ok := m.session().LatestMetrics()
	if !ok {
		return nil, fmt.Errorf("no guest metrics yet")
	}
	return gm, nil
}

// Pause writes a full snapshot into the jail and stops the VMM.
//
// The files stay in the jail because the VMM can reach nothing else, so destDir
// is not used; ExportSnapshot makes copies elsewhere. The ref holds their host
// paths and is good for one Restore. On error the guest is running again, or, if
// it could not be resumed, the VMM is stopped and Done fires.
func (m *machine) Pause(ctx context.Context, destDir string) (string, error) {
	_ = destDir
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if m.proc.exited() {
		return "", vmm.ErrMachineGone
	}
	uid, gid, err := m.drv.uidFor(m.j)
	if err != nil {
		return "", err
	}
	r, err := m.j.openRoot()
	if err != nil {
		return "", err
	}
	defer r.Close()
	gen := newGeneration()
	if err := m.drv.ensureVMMDir(r, gen.dir(), uid, gid); err != nil {
		return "", fmt.Errorf("prepare pause image: %w", err)
	}
	if err := m.snapshotAndStop(ctx, r, gen); err != nil {
		metrics.IncDriverError(tierName, "pause")
		m.unpause(ctx)
		if rerr := r.RemoveAll(inRoot(gen.dir())); rerr != nil {
			m.log.Warn("could not remove a failed pause image", "sandbox", m.spec.ID, "err", rerr.Error())
		}
		return "", err
	}
	m.finish()
	if err := pruneGenerations(r, gen); err != nil {
		m.log.Warn("could not remove old pause images", "sandbox", m.spec.ID, "err", err.Error())
	}
	return gen.ref(m.j), nil
}

func (m *machine) snapshotAndStop(ctx context.Context, r *os.Root, gen generation) error {
	// Firecracker refuses to snapshot a running microVM.
	if err := m.cli.PatchVM(ctx, VMState{State: "Paused"}); err != nil {
		return fmt.Errorf("pause vm: %w", err)
	}
	if err := m.cli.CreateSnapshot(ctx, SnapshotCreate{
		MemFilePath: gen.mem(), SnapshotPath: gen.state(), Type: "Full",
	}, snapshotTimeout(m.spec.Template.MemMiB)); err != nil {
		return fmt.Errorf("snapshot create: %w", err)
	}
	// Firecracker syncs the files' contents, but not the directories naming
	// them. Do it before the only other copy of this memory is destroyed.
	for _, p := range []string{gen.mem(), gen.state()} {
		f, err := openRegular(r, p)
		if err != nil {
			return fmt.Errorf("pause image is incomplete: %w", err)
		}
		f.Close()
	}
	for _, dir := range []string{gen.dir(), fcSnapshotsInChroot} {
		if err := syncInRoot(r, dir); err != nil {
			return fmt.Errorf("sync pause image: %w", err)
		}
	}
	m.stopReason.Store(stopPaused)
	return m.proc.kill()
}

// unpause gets the guest running again after a failed pause.
//
// It must not use the caller's context: a caller who hung up is the likeliest
// reason the pause failed, and the guest would stay frozen. Nor can it assume
// the pause never took effect, since the reply may be all that was lost. An
// interrupted snapshot is finished before Firecracker looks at the next request,
// so the wait allows for that too.
func (m *machine) unpause(ctx context.Context) {
	m.stopReason.Store("")
	if m.proc.exited() {
		return
	}
	err := m.cli.ResumeAfterSnapshot(context.WithoutCancel(ctx), snapshotTimeout(m.spec.Template.MemMiB))
	if err == nil {
		return
	}
	m.log.Error("could not resume the guest after a failed pause; stopping it",
		"sandbox", m.spec.ID, "err", err.Error())
	if err := m.Kill(); err != nil {
		m.log.Error("could not stop the frozen vmm", "sandbox", m.spec.ID, "err", err.Error())
	}
}

func (m *machine) Shutdown(ctx context.Context) error {
	h, err := m.Exec(ctx, vmm.ExecSpec{Argv: []string{"poweroff", "-f"}})
	if err == nil {
		select {
		case <-h.ExitCh:
		case <-time.After(5 * time.Second):
		}
	}
	return m.Kill()
}

// Kill stops the VMM and returns nil only once the process is gone.
//
// On error the machine stays live and Kill can be repeated. Callers must not
// free the sandbox's disk or network then: the VMM may still be using them.
func (m *machine) Kill() error {
	// An exit that supervise has not noticed yet was not caused by this call.
	if !m.proc.exited() {
		m.stopReason.Store(stopKilled)
	}
	if err := m.proc.kill(); err != nil {
		return failed("kill", errors.Join(fmt.Errorf("sandbox %s is still running", m.spec.ID), err))
	}
	m.finish()
	return nil
}
