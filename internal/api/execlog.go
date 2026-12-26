package api

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/store"
)

// Exec output is stored in execs/{sandbox}/{exec}.log under the data directory.
// Tenants decide how much of it there is, so it is bounded per exec, per
// sandbox, and by what the disk has left.

const (
	maxSandboxLogBytes = 256 << 20
	// minFreeDiskBytes is kept for the database and for sandboxes' own disks.
	minFreeDiskBytes = 1 << 30
	// logCheckEvery is how much one exec writes between two looks at the disk.
	logCheckEvery = 1 << 20
	// destroyedLogGrace leaves time to read the output of a sandbox that was
	// destroyed right after its last command.
	destroyedLogGrace = time.Hour

	truncationMarker = "\n[substrate: output truncated]\n"
)

var (
	errDiskLow = errors.New("the node is low on disk space")
	errLogFull = errors.New("the sandbox has used its space for exec output")
)

type execLogs struct {
	dir     func() string
	minFree uint64
}

// create opens the log of a new exec, making room for it by removing the oldest
// logs of finished execs of the same sandbox.
func (l execLogs) create(sandboxID, execID string, running func(execID string) bool) (*os.File, error) {
	dir := filepath.Join(l.dir(), sandboxID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := l.makeRoom(sandboxID, running); err != nil {
		return nil, err
	}
	return os.OpenFile(filepath.Join(dir, execID+".log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
}

func (l execLogs) makeRoom(sandboxID string, running func(execID string) bool) error {
	dir := filepath.Join(l.dir(), sandboxID)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	var logs []fs.FileInfo
	var total int64
	for _, e := range entries {
		if fi, err := e.Info(); err == nil { // else it has just been removed
			logs = append(logs, fi)
			total += fi.Size()
		}
	}
	slices.SortFunc(logs, func(a, b fs.FileInfo) int { return a.ModTime().Compare(b.ModTime()) })
	for _, fi := range logs {
		if total < maxSandboxLogBytes {
			break
		}
		if running(strings.TrimSuffix(fi.Name(), ".log")) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, fi.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		total -= fi.Size()
	}
	if total >= maxSandboxLogBytes {
		return errLogFull
	}

	return diskHasRoom(dir, l.minFree)
}

// execLogWriter tells readers about every write, and stops when there is no
// room left.
type execLogWriter struct {
	f         *os.File
	room      func() error
	written   func()
	unchecked int
}

func (w *execLogWriter) Write(p []byte) (int, error) {
	if w.unchecked += len(p); w.unchecked >= logCheckEvery {
		w.unchecked = 0
		if err := w.room(); err != nil {
			return 0, err
		}
	}
	n, err := w.f.Write(p)
	w.written()
	return n, err
}

// copyExecOutput records output up to limit bytes and returns what it wrote and
// whether output was dropped. It reads to the end in any case: a process whose
// output nobody reads would block.
func copyExecOutput(w io.Writer, r io.Reader, limit int64) (written int64, truncated bool) {
	buf := make([]byte, 32<<10)
	for {
		n, rerr := r.Read(buf)
		if n > 0 && !truncated {
			keep := min(int64(n), limit-written)
			m, werr := w.Write(buf[:keep])
			written += int64(m)
			if keep < int64(n) || werr != nil {
				truncated = true
				m, _ := io.WriteString(w, truncationMarker)
				written += int64(m)
			}
		}
		if rerr != nil {
			return written, truncated
		}
	}
}

// PruneExecLogs removes logs older than maxAge and those of sandboxes that no
// longer exist. It returns how many files it removed.
func (s *Server) PruneExecLogs(ctx context.Context, maxAge time.Duration) (int, error) {
	root := s.execLogs.dir()
	entries, err := os.ReadDir(root)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	now := time.Now()
	removed := 0
	var errs []error
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return removed, err
		}
		if !e.IsDir() { // written before logs were kept per sandbox
			n, err := s.pruneLogs(root, []os.DirEntry{e}, now.Add(-maxAge))
			removed, errs = removed+n, append(errs, err)
			continue
		}
		cutoff := now.Add(-maxAge)
		sb, err := s.store.GetSandbox(ctx, e.Name())
		if errors.Is(err, store.ErrNotFound) || err == nil && sb.State == store.StateDestroyed {
			cutoff = now.Add(-min(destroyedLogGrace, maxAge))
		} else if err != nil {
			errs = append(errs, err)
			continue
		}
		dir := filepath.Join(root, e.Name())
		logs, err := os.ReadDir(dir)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		n, err := s.pruneLogs(dir, logs, cutoff)
		removed, errs = removed+n, append(errs, err)
		_ = os.Remove(dir) // succeeds only when it is empty
	}
	return removed, errors.Join(errs...)
}

func (s *Server) pruneLogs(dir string, logs []os.DirEntry, cutoff time.Time) (int, error) {
	removed := 0
	var errs []error
	for _, e := range logs {
		fi, err := e.Info()
		if err != nil || fi.ModTime().After(cutoff) || s.isLiveExec(strings.TrimSuffix(e.Name(), ".log")) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			errs = append(errs, err)
			continue
		}
		removed++
	}
	return removed, errors.Join(errs...)
}
