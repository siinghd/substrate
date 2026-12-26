package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"syscall"
)

// maxRequestBody bounds a file sent with PUT fs, the only route that takes more
// than JSON. A var, so that tests can reach the ceiling without moving 64MiB.
var maxRequestBody int64 = 64 << 20

const (
	// bodySpillThreshold is how much of one body is kept in RAM. Anything larger
	// goes to an unlinked file.
	bodySpillThreshold = 1 << 20

	// A client may take over an hour to send a body, so what all of them have
	// sent so far is bounded, per organisation as well.
	maxSpoolMemBytes  = 256 << 20
	maxSpoolDiskBytes = 4 << 30
)

var (
	errBodyTooLarge = errors.New("request body too large")
	errSpoolFull    = errors.New("too many request bodies in flight")
)

// bodySpool receives request bodies in full, so that they can be hashed for the
// idempotency claim and then handed to the handler.
type bodySpool struct {
	dir       func() string
	minFree   uint64
	mem, disk *byteBudget
}

// spooledBody must be closed. It is in memory or in a file, never both.
type spooledBody struct {
	spool   *bodySpool
	owner   string
	mem     []byte
	memHeld int64
	file    *os.File
	onDisk  int64
	size    int64
	hash    string // of the whole body
}

// receive never shortens a body: past limit it fails with errBodyTooLarge.
func (sp *bodySpool) receive(owner string, body io.Reader, limit int64) (b *spooledBody, err error) {
	b = &spooledBody{spool: sp, owner: owner}
	defer func() {
		if err != nil {
			b.Close()
			b = nil
		}
	}()
	h := sha256.New()
	buf := make([]byte, 32<<10)
	unchecked := logCheckEvery // look at the disk before the first byte
	for {
		n, rerr := body.Read(buf)
		p := buf[:n]
		if b.size+int64(n) > limit {
			return b, errBodyTooLarge
		}
		h.Write(p)
		if b.file == nil && n > 0 && !b.keep(p) {
			if err := b.spill(); err != nil {
				return b, err
			}
		}
		if b.file != nil && n > 0 {
			if unchecked += n; unchecked >= logCheckEvery {
				unchecked = 0
				if err := diskHasRoom(sp.dir(), sp.minFree); err != nil {
					return b, err
				}
			}
			if err := b.store(p); err != nil {
				return b, err
			}
		}
		b.size += int64(n)
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return b, rerr
		}
	}
	b.hash = hex.EncodeToString(h.Sum(nil))
	if b.file != nil {
		_, err = b.file.Seek(0, io.SeekStart)
	}
	return b, err
}

// keep adds p to the part in memory if there is room for it.
func (b *spooledBody) keep(p []byte) bool {
	n := int64(len(p))
	if b.size+n > bodySpillThreshold || !b.spool.mem.acquire(b.owner, n) {
		return false
	}
	b.memHeld += n
	b.mem = append(b.mem, p...)
	return true
}

func (b *spooledBody) spill() error {
	if err := os.MkdirAll(b.spool.dir(), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(b.spool.dir(), "body-*")
	if err != nil {
		return err
	}
	// Unlinked at once: the open file keeps the data, and nothing is left behind
	// if this process dies.
	_ = os.Remove(f.Name())
	b.file = f
	head, held := b.mem, b.memHeld
	b.mem = nil
	if err := b.store(head); err != nil {
		return err
	}
	b.memHeld = 0
	b.spool.mem.release(b.owner, held)
	return nil
}

func (b *spooledBody) store(p []byte) error {
	if !b.spool.disk.acquire(b.owner, int64(len(p))) {
		return errSpoolFull
	}
	b.onDisk += int64(len(p))
	_, err := b.file.Write(p)
	return err
}

func (b *spooledBody) reader() io.ReadCloser {
	if b.file != nil {
		return io.NopCloser(b.file)
	}
	return io.NopCloser(bytes.NewReader(b.mem))
}

func (b *spooledBody) Close() {
	if b.file != nil {
		b.file.Close()
	}
	b.spool.disk.release(b.owner, b.onDisk)
	b.spool.mem.release(b.owner, b.memHeld)
	b.onDisk, b.memHeld = 0, 0
}

func diskHasRoom(dir string, minFree uint64) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return err
	}
	if st.Bavail*uint64(st.Bsize) < minFree {
		return errDiskLow
	}
	return nil
}
