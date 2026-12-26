package gvisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/substrate-sh/substrate/internal/metrics"
	"github.com/substrate-sh/substrate/internal/vmm"
)

// shimInGuest is where the agent binary lives inside the sandbox rootfs, and
// agentSock is its listening socket inside the bind-mounted directory.
const (
	shimInGuest  = "substrate-shim"
	sockDirGuest = "/sock"
	agentSock    = "agent.sock"
	agentToken   = "agent.token"
)

type machine struct {
	id     string
	cid    string
	drv    *Driver
	bundle string

	// ln stays open for the machine's whole life so the agent can reconnect
	// after a transport error; token authenticates it when it does.
	ln    net.Listener
	token string
	// versions names the agent and the runsc it runs on.
	versions versions
	limits   limits
	// pausing is set while a pause is under way. The guest is frozen then, and an
	// agent that does not answer says nothing about the sandbox.
	pausing atomic.Bool

	// sess is REPLACED on reconnect, so every use goes through session().
	sessMu sync.RWMutex
	sess   *vmm.GuestSession

	// sentry is read once from runsc's --pid-file at start. See VMMpid.
	sentry sentry

	// teardownMu makes Kill, Cleanup and self-exit take turns, so a late
	// teardown can never hit a sandbox already restarted under the same id.
	teardownMu sync.Mutex
	tornDown   bool

	// lastActive (unix nanoseconds) and execs feed LastActivity.
	lastActive atomic.Int64
	execs      atomic.Int64

	mu       sync.Mutex
	killed   bool
	done     chan struct{}
	doneOnce sync.Once
}

var _ vmm.Machine = (*machine)(nil)

func (m *machine) ID() string { return m.id }

// session returns the live guest session. It is swapped when the agent
// reconnects, so nothing may hold on to the pointer across a call.
func (m *machine) session() *vmm.GuestSession {
	m.sessMu.RLock()
	defer m.sessMu.RUnlock()
	return m.sess
}

func (m *machine) setSession(sess *vmm.GuestSession) {
	m.sessMu.Lock()
	m.sess = sess
	m.sessMu.Unlock()
}

func (m *machine) Caps() vmm.Caps {
	return vmm.Caps{Tier: "kernel", Pause: true, Snapshot: false}
}

func (m *machine) Exec(ctx context.Context, spec vmm.ExecSpec) (*vmm.ExecHandle, error) {
	h, err := m.session().Exec(ctx, spec)
	if err != nil {
		return nil, err
	}
	m.touch()
	m.execs.Add(1)
	// Relay the exit so a running command counts as activity until it ends.
	exit := h.ExitCh
	relay := make(chan vmm.ExitInfo, 1)
	h.ExitCh = relay
	go func() {
		ei := <-exit // the session always delivers exactly one
		m.touch()
		m.execs.Add(-1)
		relay <- ei
	}()
	return h, nil
}

func (m *machine) Fs() *vmm.FsClient {
	m.touch()
	return m.session().Fs()
}

func (m *machine) touch() { m.lastActive.Store(time.Now().UnixNano()) }

// LastActivity reports when the host last used this sandbox: now while any
// exec runs, otherwise the last exec start, exec end or file operation. Guest
// processes left running by a finished exec are not seen here; their CPU shows
// in the cgroup and their traffic in the network counters.
func (m *machine) LastActivity() time.Time {
	if m.execs.Load() > 0 {
		return time.Now()
	}
	return time.Unix(0, m.lastActive.Load())
}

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

// Shutdown asks the guest to stop, then kills. The sandbox is a real kernel
// boundary, so a graceful stop is worth attempting.
func (m *machine) Shutdown(ctx context.Context) error {
	killCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, _ = m.drv.runscOn(killCtx, m.cid, "kill", "-all", m.cid, "TERM")
	select {
	case <-m.done:
		return nil
	case <-time.After(3 * time.Second):
	}
	return m.Kill()
}

// Kill stops the sandbox, whose disk stays. On error it may still be running, so Done stays
// open and the machine stays tracked; calling Kill or Cleanup again retries.
func (m *machine) Kill() error {
	if m.markKilled() {
		metrics.IncSandboxStop(tierName, "killed")
	}
	if err := m.teardown(context.Background()); err != nil {
		metrics.IncDriverError(tierName, "kill")
		m.drv.cfg.Warn("gvisor kill failed", "sandbox", m.id, "err", err.Error())
		return err
	}
	m.markDone()
	return nil
}

// markKilled records that the host is stopping the sandbox, and reports whether
// that is news.
func (m *machine) markKilled() (first bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	first = !m.killed
	m.killed = true
	return first
}

func (m *machine) isKilled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.killed
}

// teardown removes the container, the mounts and the socket directory, and keeps
// the disk. It must finish
// before markDone: once Done closes the reconciler may start a new sandbox with
// this id, and closing a unix listener unlinks its path, so a late Close would
// delete the new sandbox's socket.
func (m *machine) teardown(ctx context.Context) error {
	m.teardownMu.Lock()
	defer m.teardownMu.Unlock()
	if m.tornDown {
		return nil
	}
	m.ln.Close() // stop accepting reconnects; this teardown is final
	m.session().Close()
	if err := m.drv.halt(ctx, m.id); err != nil {
		return err
	}
	m.tornDown = true
	return nil
}

// alreadyGone reports whether a runsc error just means the sandbox has already
// stopped or been removed.
func alreadyGone(err error) bool {
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not running") ||
		strings.Contains(msg, "does not exist") ||
		strings.Contains(msg, "no such container")
}

func (m *machine) markDone() { m.doneOnce.Do(func() { close(m.done) }) }

func (m *machine) Done() <-chan struct{} { return m.done }

func (m *machine) WorkDir() string { return m.bundle }

// supervise closes Done when the sandbox stops for any reason.
//
// Without it a sandbox that died on its own -- OOM inside the guest, the
// sentry crashing, an operator running `runsc delete` -- would stay "live" in
// the supervisor's map forever and the reconciler would never restart it. Same
// defect the Firecracker driver had before PASS-18.
func (m *machine) supervise() {
	// EVENT, NOT POLL.
	//
	// This used to fork+exec `runsc state` on a timer, per machine.
	// At the stated target of 2,000 resident sandboxes that is 1,000 fork+execs
	// of a ~119MB binary PER SECOND, forever, before any sandbox does work --
	// plus a timer and a goroutine each, and per-container state-dir locking
	// that contends with real Kill/Cleanup during churn.
	//
	// It is also unnecessary: waiting on the session costs one blocked
	// goroutine and zero syscalls.
	//
	// A DROPPED SESSION IS NO LONGER A DEAD SANDBOX. It used to be -- the agent
	// served exactly one connection and exited, taking the sandbox and
	// everything written into it with it, so a mux desync or an unclean noded
	// exit was unrecoverable data loss. The agent now reconnects, so a session
	// ending means "wait for it to come back", and only a sandbox that never
	// comes back is dead.
	for {
		select {
		case <-m.done:
			return // Kill() owns the teardown
		case <-m.session().Done():
		}

		if m.isKilled() {
			return
		}

		sess, err := m.reaccept()
		if err == nil {
			m.setSession(sess)
			m.drv.cfg.Log("guest agent reconnected", "sandbox", m.id)
			metrics.IncAgentReconnect(tierName)
			continue
		}
		if m.isKilled() {
			return // Kill closed the listener under us and owns the teardown
		}
		m.drv.cfg.Warn("guest agent did not come back", "sandbox", m.id, "err", err.Error())
		break
	}
	m.drv.cfg.Log("gvisor sandbox exited", "sandbox", m.id)
	metrics.IncSandboxStop(tierName, "exited")

	// Reclaim the container record. Leaving it behind made the sandbox
	// permanently unstartable: `runsc run` refuses an id that already exists.
	// On failure Done still closes -- the sandbox is no longer usable -- and the
	// next Create retries the removal and refuses to start until it succeeds.
	if err := m.teardown(context.Background()); err != nil {
		m.drv.cfg.Warn("could not reclaim stopped sandbox", "sandbox", m.id, "err", err.Error())
	}
	m.markDone()
}

// reaccept waits for the agent to dial back in after its session dropped, and
// proves it is still OUR agent before handing it the sandbox.
//
// The window is bounded: a live sandbox's agent reconnects immediately (its
// dial loop is already running), so an agent that stays away while runsc says
// the sandbox runs is stuck, and the machine is torn down. But a node too
// loaded to answer is not evidence of anything: teardown ends everything the
// tenant runs, so it needs a definite answer. While the sentry process is alive and
// runsc gives none, the wait goes on. That ends by itself, because an agent
// that cannot reach us exits after its own window, 10 minutes, and takes the sentry
// with it.
func (m *machine) reaccept() (*vmm.GuestSession, error) {
	deadline := time.Now().Add(m.drv.reacceptWindow)
	// Listen BEFORE asking about liveness: a healthy agent redials within
	// 20ms, and then nothing needs asking. The first slice is short so a dead
	// sandbox is still noticed quickly.
	wait := min(250*time.Millisecond, m.drv.reacceptPoll)
	for {
		sess, err := acceptSession(m.ln, wait)
		wait = m.drv.reacceptPoll
		switch {
		case err == nil:
			if _, aerr := authenticate(sess, m.token, 10*time.Second); aerr == nil {
				return sess, nil
			}
			// NOT fatal: the socket is inside the sandbox, so a rejected
			// connection is most likely guest code trying to impersonate the
			// agent. Drop it and keep waiting for the real one -- letting a
			// forged connection end the wait would turn impersonation into a
			// reliable way to kill the sandbox.
			sess.Close()
			metrics.IncDriverError(tierName, "agent_auth_failed")
			m.drv.cfg.Warn("rejected an unauthenticated agent connection", "sandbox", m.id)
		case !isTimeout(err):
			return nil, err
		}

		if m.liveness() == gone {
			return nil, errors.New("sandbox is gone")
		}
		if m.pausing.Load() {
			deadline = time.Now().Add(m.drv.reacceptWindow)
		}
		if time.Now().Before(deadline) {
			continue
		}
		switch m.runscLiveness() {
		case gone:
			return nil, errors.New("sandbox is gone")
		case unknown:
			if m.sentry.liveness() == running {
				m.drv.cfg.Warn("runsc cannot report on a sandbox whose agent is away; still waiting", "sandbox", m.id)
				deadline = time.Now().Add(m.drv.reacceptWindow)
				continue
			}
		}
		return nil, fmt.Errorf("agent did not reconnect within %s", m.drv.reacceptWindow)
	}
}

// liveness asks the kernel about the sentry first, which is free, and forks
// runsc only when that is inconclusive.
func (m *machine) liveness() liveness {
	if l := m.sentry.liveness(); l != unknown {
		return l
	}
	return m.runscLiveness()
}

// runscLiveness only says gone when runsc says so. A timeout or any other
// failure to run it says nothing about the sandbox.
func (m *machine) runscLiveness() liveness {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := m.drv.state(ctx, m.cid)
	switch {
	case err != nil && alreadyGone(err), strings.EqualFold(st.Status, "stopped"):
		return gone
	case err != nil, st.Pid <= 0:
		return unknown
	default:
		return running
	}
}

// isTimeout reports whether an accept failed because nothing arrived in time,
// as opposed to the listener being closed or broken.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// VMMpid reports the sentry pid for usage accounting, mirroring the process
// tier's hook so the metrics sampler works unchanged on this tier.
//
// FIELD READ, NOT A SUBPROCESS.
//
// This used to fork+exec `runsc state` -- a ~119MB binary -- on every call, and
// the caller is the usage sampler, which calls it once per live sandbox per
// tick WHILE HOLDING the mutex that also guards the billing flush. At the
// stated target of 2,000 resident sandboxes that is 2,000 serialized
// fork+execs per tick, each with a 3s timeout: a single unhealthy sandbox
// could stall the tick for 3s, and a broken runsc could stall it for 100
// minutes -- during which not one billing sample is written.
//
// A container's sentry pid is fixed for the container's whole life (a restart
// is a fresh Create with a fresh machine), so there was never anything to poll.
// runsc writes it to --pid-file at start and it is read once, there.
func (m *machine) VMMpid() (int, bool) {
	if m.sentry.pid <= 0 {
		return 0, false
	}
	// A dead sandbox's pid may already have been recycled by the host; a
	// sample attributed to whatever now owns that pid is worse than no sample.
	select {
	case <-m.done:
		return 0, false
	default:
	}
	return m.sentry.pid, true
}

// CgroupPath returns the host directory of the sandbox's cgroup, for metering.
// Prefer it to VMMpid: on the systrap platform guest code runs in processes
// other than the sentry, and only the cgroup (cpu.stat, memory.current) counts
// all of them. Not ok once the sandbox is dead.
func (m *machine) CgroupPath() (string, bool) {
	select {
	case <-m.done:
		return "", false
	default:
		return m.drv.cg.leaf(m.id), true
	}
}
