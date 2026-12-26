package vmm

import (
	"errors"
	"fmt"
	"sync"

	"github.com/substrate-sh/substrate/internal/proto"
)

var (
	// ErrStdinFull means the process has not read enough of what it was already
	// sent. Nothing of the refused write was sent, so the caller can retry it.
	ErrStdinFull = errors.New("vmm: exec stdin is full: the process is not reading its input")
	// ErrStdinClosed means the exec takes no more input, because the caller
	// closed stdin or the process did.
	ErrStdinClosed = errors.New("vmm: exec stdin is closed")
	// ErrStdinTooLarge means a single write exceeds proto.StdinWindow and could
	// never be accepted.
	ErrStdinTooLarge = fmt.Errorf("vmm: one stdin write is limited to %d bytes", proto.StdinWindow)
)

// stdinWriter is the host end of an exec's stdin. It counts what the agent has
// acknowledged as consumed, so input for a process that does not read is
// refused here instead of piling up in the guest.
type stdinWriter struct {
	st *proto.Stream
	// canClose and flow are the agent's stdin_close and stdin_flow features.
	canClose bool
	flow     bool

	// sendMu keeps concurrent writes from interleaving. It is separate from mu
	// because a send can block, and acknowledgements must still get through.
	sendMu sync.Mutex

	mu       sync.Mutex
	sent     int64
	consumed int64
	err      error // sticky: set once stdin accepts nothing more
}

// write sends b as a whole or not at all; nil closes stdin.
func (w *stdinWriter) write(b []byte) error {
	w.sendMu.Lock()
	defer w.sendMu.Unlock()
	if b == nil {
		return w.close()
	}
	if err := w.reserve(len(b)); err != nil {
		return err
	}
	const maxChunk = proto.MaxFrameSize - 1 // one byte is the stream tag
	for len(b) > 0 {
		n := min(len(b), maxChunk)
		frame := make([]byte, 0, n+1)
		frame = append(frame, proto.TagStdin)
		frame = append(frame, b[:n]...)
		if err := w.st.SendBinary(proto.OpExecData, frame); err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

func (w *stdinWriter) reserve(n int) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.err != nil {
		return w.err
	}
	if w.flow {
		if n > proto.StdinWindow {
			return ErrStdinTooLarge
		}
		if w.sent-w.consumed+int64(n) > proto.StdinWindow {
			return ErrStdinFull
		}
	}
	w.sent += int64(n)
	return nil
}

func (w *stdinWriter) close() error {
	if !w.canClose {
		// An older guestd treats the FIN as "the host is gone" and kills the
		// process, which is worse than refusing.
		return fmt.Errorf("%w: this guest agent cannot close stdin", ErrUnsupported)
	}
	w.mu.Lock()
	if w.err == nil {
		w.err = ErrStdinClosed
	}
	w.mu.Unlock()
	return w.st.CloseWrite()
}

// onReport applies the agent's stdin report. The numbers come from the guest, so
// they may only move the count forward and never past what was sent.
func (w *stdinWriter) onReport(m proto.ExecDataMeta) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if m.Bytes > w.consumed {
		w.consumed = min(m.Bytes, w.sent)
	}
	if m.Error != "" && w.err == nil {
		w.err = fmt.Errorf("%w: %s", ErrStdinClosed, m.Error)
	}
}
