package main

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// reapedStatus holds exit statuses the orphan reaper collected, so an exec
// whose child the reaper happened to reach first can still report the right
// code instead of -1.
var reapedStatus struct {
	mu sync.Mutex
	m  map[int]syscall.WaitStatus
}

const maxReapedStatuses = 1024

func rememberReaped(pid int, ws syscall.WaitStatus) {
	reapedStatus.mu.Lock()
	defer reapedStatus.mu.Unlock()
	if reapedStatus.m == nil {
		reapedStatus.m = map[int]syscall.WaitStatus{}
	}
	if len(reapedStatus.m) >= maxReapedStatuses {
		// Bounded: entries are only ever read by an exec that lost the race,
		// so dropping the excess costs an exit code, never memory.
		for k := range reapedStatus.m {
			delete(reapedStatus.m, k)
			break
		}
	}
	reapedStatus.m[pid] = ws
}

// takeReaped waits briefly for the reaper to publish pid's status.
func takeReaped(pid int, within time.Duration) (syscall.WaitStatus, bool) {
	deadline := time.Now().Add(within)
	for {
		reapedStatus.mu.Lock()
		ws, ok := reapedStatus.m[pid]
		if ok {
			delete(reapedStatus.m, pid)
		}
		reapedStatus.mu.Unlock()
		if ok {
			return ws, true
		}
		if time.Now().After(deadline) {
			return 0, false
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func forgetReaped(pid int) {
	reapedStatus.mu.Lock()
	delete(reapedStatus.m, pid)
	reapedStatus.mu.Unlock()
}

// reapOrphans waits for children the agent did not spawn.
//
// On the gVisor tier the agent is PID 1, so every process an exec backgrounds
// and abandons reparents here. Nothing waited for them, so each became a
// permanent zombie -- and they count against the sandbox's own process ceiling,
// so ordinary shell code (`sh -c 'work & exit'`, a test suite that spawns
// helpers) could fill it with unreapable entries and brick the sandbox: every
// later fork EAGAIN, every exec exit 126. Measured: 100 zombies from 60
// orphaned children, zero after this.
//
// It cannot tell an orphan from an exec's own child, so it RECORDS every status
// it takes. A plain wait4(-1) with no record races os/exec and destroys an
// exec's exit status -- observed directly as execs reporting -1 instead of
// their real code, which is how this was caught. The exec path consults the
// record when cmd.Wait() comes back empty-handed.
func reapOrphans() {
	ch := make(chan os.Signal, 8)
	signal.Notify(ch, syscall.SIGCHLD)
	for range ch {
		for {
			var ws syscall.WaitStatus
			pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
			if pid <= 0 || err != nil {
				break
			}
			rememberReaped(pid, ws)
		}
	}
}
