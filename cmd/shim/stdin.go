package main

import (
	"bytes"
	"os"
	"sync"
	"time"

	"github.com/substrate-sh/substrate/internal/proto"
)

// stdinQueue sits between the exec's control loop and the process's stdin. The
// control loop must never block on a process that does not read: it is also what
// delivers KILL, and while it is stuck so is every other stream.
type stdinQueue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	chunks [][]byte
	size   int  // bytes accepted and not yet written
	eof    bool // no more input will come; finish writing what is queued
	stop   bool // drop everything
}

func newStdinQueue() *stdinQueue {
	q := &stdinQueue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// push reports false if b does not fit. The host tracks the same window and
// never sends more than fits, so that means a host that ignores it.
func (q *stdinQueue) push(b []byte) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.eof || q.stop {
		return true // discarded; the host was told, or closed stdin itself
	}
	if q.size+len(b) > proto.StdinWindow {
		return false
	}
	q.chunks = append(q.chunks, b)
	q.size += len(b)
	q.cond.Signal()
	return true
}

func (q *stdinQueue) closeInput() {
	q.mu.Lock()
	q.eof = true
	q.mu.Unlock()
	q.cond.Signal()
}

func (q *stdinQueue) abandon() {
	q.mu.Lock()
	q.stop, q.chunks = true, nil
	q.mu.Unlock()
	q.cond.Signal()
}

func (q *stdinQueue) next() ([]byte, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.chunks) == 0 && !q.eof && !q.stop {
		q.cond.Wait()
	}
	if q.stop || len(q.chunks) == 0 {
		return nil, false
	}
	b := q.chunks[0]
	q.chunks = q.chunks[1:]
	return b, true
}

func (q *stdinQueue) written(n int) {
	q.mu.Lock()
	q.size -= n
	q.mu.Unlock()
}

// pump writes queued input to the process, reporting progress to the host, until
// stdin is closed or the queue abandoned. For a terminal, closing means typing
// ^D: closing the pty would hang up the whole session.
func (q *stdinQueue) pump(w *os.File, tty bool, report func(proto.ExecDataMeta)) {
	if !tty {
		defer w.Close()
	}
	var total int64
	atLineStart := true
	for {
		b, ok := q.next()
		if !ok {
			break
		}
		for len(b) > 0 {
			n, err := w.Write(b[:min(len(b), 64<<10)])
			q.written(n)
			total += int64(n)
			if err != nil {
				q.abandon()
				report(proto.ExecDataMeta{FD: "in", Bytes: total, Error: errText(err)})
				return
			}
			atLineStart = b[n-1] == '\n'
			report(proto.ExecDataMeta{FD: "in", Bytes: total})
			b = b[n:]
		}
	}
	q.mu.Lock()
	stopped := q.stop
	q.mu.Unlock()
	if tty && !stopped {
		// A first ^D in the middle of a line only submits that line.
		eot := []byte{4}
		if !atLineStart {
			eot = bytes.Repeat(eot, 2)
		}
		w.Write(eot)
	}
}

// interrupt makes a write that is blocked on a full pipe return.
func interrupt(w *os.File) { _ = w.SetWriteDeadline(time.Unix(1, 0)) }
