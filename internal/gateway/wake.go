package gateway

import (
	"context"
	"errors"
	"sync"
	"time"
)

const (
	// maxConcurrentWakes bounds how many sandboxes visitors can start at once: a
	// crawler walking many paused previews must not overload the node.
	maxConcurrentWakes = 8
	wakeWait           = 15 * time.Second // how long one visitor waits
	wakeLimit          = 2 * time.Minute  // how long one resume may take
	wakeRetryDelay     = 5 * time.Second  // pause after a failed resume
)

var (
	errWakeBusy    = errors.New("too many sandboxes are being resumed")
	errWakeTimeout = errors.New("resume is taking too long")
)

type wakeGroup struct {
	mu    sync.Mutex
	calls map[string]*wakeCall
	slots chan struct{}
}

type wakeCall struct {
	done chan struct{}
	err  error // valid once done is closed
}

// wake resumes a sandbox and waits for it. Concurrent visitors share one
// attempt, and share its failure for a moment so they do not hammer a node that
// cannot start the sandbox.
func (g *Server) wake(ctx context.Context, sandboxID string) error {
	g.wakes.mu.Lock()
	call := g.wakes.calls[sandboxID]
	if call == nil {
		select {
		case g.wakes.slots <- struct{}{}:
		default:
			g.wakes.mu.Unlock()
			return errWakeBusy
		}
		call = &wakeCall{done: make(chan struct{})}
		g.wakes.calls[sandboxID] = call
		go g.runWake(call, sandboxID)
	}
	g.wakes.mu.Unlock()

	timer := time.NewTimer(wakeWait)
	defer timer.Stop()
	select {
	case <-call.done:
		return call.err
	case <-timer.C:
		return errWakeTimeout
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (g *Server) runWake(call *wakeCall, sandboxID string) {
	// Detached from the request: a visitor who gives up must not abort the
	// resume that others are waiting for.
	ctx, cancel := context.WithTimeout(context.Background(), wakeLimit)
	defer cancel()
	call.err = g.resume(ctx, sandboxID)
	<-g.wakes.slots

	forget := func() {
		g.wakes.mu.Lock()
		delete(g.wakes.calls, sandboxID)
		g.wakes.mu.Unlock()
	}
	if call.err != nil {
		g.warn("preview could not resume its sandbox", "sandbox", sandboxID, "err", call.err.Error())
		time.AfterFunc(wakeRetryDelay, forget)
	} else {
		forget()
	}
	close(call.done)
}
