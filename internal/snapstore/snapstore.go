// Package snapstore implements the content-addressed chunk store behind
// snapshots and rootfs images (plan §3.2): 512KB sha256-addressed chunks,
// zero-page elision, a hotness-ordered index per snapshot, an LRU-bounded
// node-local NVMe cache, and a pluggable object-storage demotion tier.
package snapstore

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const DefaultChunkSize = 512 << 10 // 512KB, matching Lambda's documented design

var (
	ErrChunkMissing = errors.New("snapstore: chunk not in cache or origin")
	// ErrCacheTooSmall is returned when a blob does not fit the budget. Without
	// an origin that includes the space other blobs' indexes already hold.
	ErrCacheTooSmall = errors.New("snapstore: blob exceeds the chunk cache budget")
)

// ChunkRef describes one chunk of a snapshot blob. Hash == "" means the range
// is implicitly zeros (zero-page elision: never stored, never resident).
type ChunkRef struct {
	Hash string `json:"h,omitempty"`
	Len  int    `json:"len"`
}

// Index is the restore map for one snapshot blob: ordered chunk refs plus the
// hotness order recorded during template warm-runs / previous restores.
type Index struct {
	ID        string     `json:"id"`
	TotalSize int64      `json:"total_size"`
	ChunkSize int        `json:"chunk_size"`
	Chunks    []ChunkRef `json:"chunks"`
	Hot       []int      `json:"hot"` // indices into Chunks, hottest first

	// Remote means the origin confirmed it holds every chunk, so the local
	// copies may be evicted.
	Remote bool `json:"remote,omitempty"`
}

// validate rejects an index that could not have been written by this package.
// Readers slice and allocate by these numbers.
func (ix *Index) validate() error {
	if !validID(ix.ID) {
		return fmt.Errorf("invalid index id %q", ix.ID)
	}
	var total int64
	for i, c := range ix.Chunks {
		if c.Len <= 0 || c.Len > ix.ChunkSize {
			return fmt.Errorf("index %s: chunk %d has length %d, chunk size is %d", ix.ID, i, c.Len, ix.ChunkSize)
		}
		if c.Hash != "" && !validHash(c.Hash) {
			return fmt.Errorf("index %s: chunk %d has an invalid hash", ix.ID, i)
		}
		total += int64(c.Len)
	}
	if total != ix.TotalSize {
		return fmt.Errorf("index %s: chunks add up to %d bytes, total_size is %d", ix.ID, total, ix.TotalSize)
	}
	for _, i := range ix.Hot {
		if i < 0 || i >= len(ix.Chunks) {
			return fmt.Errorf("index %s: hot chunk %d does not exist", ix.ID, i)
		}
	}
	return nil
}

// hashes returns the distinct stored chunks of the index.
func (ix *Index) hashes() map[string]bool {
	set := map[string]bool{}
	for _, c := range ix.Chunks {
		if c.Hash != "" {
			set[c.Hash] = true
		}
	}
	return set
}

// validID accepts what is safe as a single path component.
func validID(id string) bool {
	return id != "" && !strings.ContainsAny(id, "/\\\x00") && !strings.Contains(id, "..")
}

func validHash(h string) bool {
	return len(h) == sha256.Size*2 && strings.Trim(h, "0123456789abcdef") == ""
}

// HotBytes returns how many bytes the eager-install hot set covers.
func (ix *Index) HotBytes() int64 {
	var n int64
	for _, i := range ix.Hot {
		n += int64(ix.Chunks[i].Len)
	}
	return n
}

type ObjectStore interface {
	Put(ctx context.Context, key string, r io.Reader) error
	Get(ctx context.Context, key string) (io.ReadCloser, error)
	Delete(ctx context.Context, key string) error
}

// Store is the node-local chunk store with an optional object-storage origin.
// Safe for concurrent use.
//
// With an origin it is a cache: chunks are uploaded as they are stored, and the
// least recently used ones are evicted to stay within the budget. Without one the
// local copy is the only copy, so a chunk that a saved index refers to is never
// evicted and the budget is a hard limit on what can be stored.
type Store struct {
	mu        sync.Mutex
	root      string
	chunkSize int
	maxBytes  int64
	curBytes  int64
	lru       list
	items     map[string]*entry
	origin    ObjectStore

	// pins counts the calls using a chunk right now, refs the saved indexes that
	// contain it. indexes remembers what each index contributed to refs.
	pins    map[string]int
	refs    map[string]int
	indexes map[string]map[string]bool

	indexMu sync.Mutex // serialises index writes; taken before mu
}

type entry struct {
	size   int64
	el     *element
	remote bool // the origin has it too
}

type element struct {
	key        string
	prev, next *element
}

type list struct{ head, tail *element }

func (l *list) pushFront(e *element) {
	e.next = l.head
	e.prev = nil
	if l.head != nil {
		l.head.prev = e
	}
	l.head = e
	if l.tail == nil {
		l.tail = e
	}
}

func (l *list) remove(e *element) {
	if e.prev != nil {
		e.prev.next = e.next
	} else {
		l.head = e.next
	}
	if e.next != nil {
		e.next.prev = e.prev
	} else {
		l.tail = e.prev
	}
}

func (l *list) moveToFront(e *element) {
	l.remove(e)
	l.pushFront(e)
}

func New(root string, maxCacheBytes int64, origin ObjectStore) (*Store, error) {
	s := &Store{
		root:      root,
		chunkSize: DefaultChunkSize,
		maxBytes:  maxCacheBytes,
		items:     map[string]*entry{},
		origin:    origin,
		pins:      map[string]int{},
		refs:      map[string]int{},
		indexes:   map[string]map[string]bool{},
	}
	for _, d := range []string{s.chunksDir(), s.indexDir()} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	if err := s.rebuildLRU(); err != nil {
		return nil, err
	}
	if err := s.loadRefs(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) chunksDir() string { return filepath.Join(s.root, "chunks") }
func (s *Store) indexDir() string  { return filepath.Join(s.root, "indexes") }

// rebuildLRU indexes on-disk chunks. Only valid sha256 hex basenames are
// tracked: stray files (partial writes, *.tmp leftovers from a crash) would
// otherwise panic chunkPath via hash[:2] on names shorter than 2 bytes.
func (s *Store) rebuildLRU() error {
	return filepath.Walk(s.chunksDir(), func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		hash := filepath.Base(path)
		if strings.HasSuffix(hash, ".tmp") {
			// A leftover from a writer that died. No writer survives a process
			// restart, so this is unconditionally garbage. Left in place they
			// accumulated forever: invisible to Stats(), never evicted, and
			// eventually filling the disk while the budget looked healthy.
			_ = os.Remove(path)
			return nil
		}
		if !validHash(hash) {
			// Not a chunk we can address, but it is still occupying the budget
			// we are supposed to be managing. Count it so eviction reflects
			// real disk usage instead of an optimistic fiction.
			s.curBytes += info.Size()
			return nil
		}
		s.insertLocked(hash, info.Size(), false)
		return nil
	})
}

func chunkPath(root, hash string) string {
	return filepath.Join(root, "chunks", hash[:2], hash)
}

// loadRefs learns from the saved indexes which chunks must be kept. An index that
// cannot be read is an error: skipping it would expose its chunks to eviction.
func (s *Store) loadRefs() error {
	entries, err := os.ReadDir(s.indexDir())
	if err != nil {
		return err
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") { // left by a writer that died
			if err := os.Remove(filepath.Join(s.indexDir(), e.Name())); err != nil {
				return err
			}
			continue
		}
		id, ok := strings.CutSuffix(e.Name(), ".json")
		if !ok {
			continue
		}
		ix, err := s.LoadIndex(id)
		if err != nil {
			return fmt.Errorf("snapstore: index file %s: %w", filepath.Join(s.indexDir(), e.Name()), err)
		}
		s.indexes[id] = ix.hashes()
		for h := range s.indexes[id] {
			s.refs[h]++
			if it := s.items[h]; it != nil && ix.Remote {
				it.remote = true
			}
		}
	}
	return nil
}

// Functions named ...Locked need s.mu held.

func (s *Store) insertLocked(hash string, size int64, remote bool) {
	if e := s.items[hash]; e != nil {
		e.remote = e.remote || remote
		return
	}
	e := &entry{size: size, el: &element{key: hash}, remote: remote}
	s.lru.pushFront(e.el)
	s.items[hash] = e
	s.curBytes += size
}

func (s *Store) removeLocked(hash string, e *entry) {
	s.lru.remove(e.el)
	delete(s.items, hash)
	s.curBytes -= e.size
	_ = os.Remove(chunkPath(s.root, hash))
}

func releaseLocked(counts map[string]int, hash string) {
	if counts[hash]--; counts[hash] <= 0 {
		delete(counts, hash)
	}
}

// evictLocked deletes the least recently used chunks until the budget is met.
//
// It skips chunks in use and chunks whose only copy is here while an index needs
// them. The budget can therefore stay exceeded: that is a capacity problem to
// report, whereas deleting such a chunk is silent data loss.
func (s *Store) evictLocked() {
	for cur := s.lru.tail; s.curBytes > s.maxBytes && cur != nil; {
		hash, prev := cur.key, cur.prev
		e := s.items[hash]
		if s.pins[hash] == 0 && (e.remote || s.refs[hash] == 0) {
			s.removeLocked(hash, e)
		}
		cur = prev
	}
}

// PutBlob chunks r, stores the chunks it does not have yet and saves and returns
// the index. All-zero chunks are elided entirely.
//
// It either fails or returns an index that can be read back. Memory use is one
// chunk, whatever the size of the blob.
func (s *Store) PutBlob(ctx context.Context, id string, r io.Reader) (*Index, error) {
	if !validID(id) {
		return nil, fmt.Errorf("invalid index id %q", id)
	}
	ix := &Index{ID: id, ChunkSize: s.chunkSize, Hot: []int{}, Remote: s.origin != nil}
	buf := make([]byte, s.chunkSize)
	stored := map[string]bool{} // each distinct chunk is pinned until the index is saved
	var storedBytes int64
	defer func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		for h := range stored {
			releaseLocked(s.pins, h)
		}
		s.evictLocked()
	}()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			chunk, ref := buf[:n], ChunkRef{Len: n}
			if !isZero(chunk) {
				ref.Hash = hashOf(chunk)
				// Until warm runs record a better order, everything non-zero is
				// hot, in blob order.
				ix.Hot = append(ix.Hot, len(ix.Chunks))
				if !stored[ref.Hash] {
					if storedBytes += int64(n); storedBytes > s.maxBytes {
						return nil, fmt.Errorf("%w: blob %s has more than %d bytes of distinct chunks",
							ErrCacheTooSmall, id, s.maxBytes)
					}
					stored[ref.Hash] = true
					if err := s.putChunk(ctx, ref.Hash, chunk); err != nil {
						return nil, fmt.Errorf("store blob %s: %w", id, err)
					}
				}
			}
			ix.Chunks = append(ix.Chunks, ref)
			ix.TotalSize += int64(n)
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	if err := s.SaveIndex(ix); err != nil {
		return nil, err
	}
	return ix, nil
}

// putChunk pins a chunk and makes sure it is stored, here and at the origin. The
// caller releases the pin, also after an error.
func (s *Store) putChunk(ctx context.Context, hash string, data []byte) error {
	// Pinned in the same step as the lookup, or the chunk could be evicted
	// between being found and being pinned.
	s.mu.Lock()
	s.pins[hash]++
	e := s.items[hash]
	remote := e != nil && e.remote
	if e != nil {
		s.lru.moveToFront(e.el)
	}
	s.mu.Unlock()

	if e == nil {
		if err := writeChunk(s.root, hash, data); err != nil {
			return err
		}
	}
	if s.origin != nil && !remote {
		if err := s.origin.Put(ctx, originKey(hash), bytes.NewReader(data)); err != nil {
			err = fmt.Errorf("upload chunk %s: %w", hash, err)
			// The file is not needed, but must be accounted for to be evicted.
			s.mu.Lock()
			s.insertLocked(hash, int64(len(data)), false)
			s.mu.Unlock()
			return err
		}
		remote = true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.insertLocked(hash, int64(len(data)), remote)
	s.evictLocked()
	if s.origin == nil && s.curBytes > s.maxBytes {
		return fmt.Errorf("%w: other blobs hold the rest of the %d bytes, and there is no origin to move them to",
			ErrCacheTooSmall, s.maxBytes)
	}
	return nil
}

func originKey(hash string) string { return "chunks/" + hash }

func hashOf(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func writeChunk(root, hash string, data []byte) error {
	p := chunkPath(root, hash)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return writeFileDurably(p, data)
}

// writeFileDurably creates or replaces path so that, even across a power cut, it
// holds either all of data or what it held before.
func writeFileDurably(path string, data []byte) error {
	// A unique temp file per writer: sharing one let a concurrent truncate
	// publish a half-written chunk under its content-addressed name.
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // a no-op once renamed
	_, err = tmp.Write(data)
	if err == nil {
		// The data must be on disk before the name is, or a power cut leaves a
		// short file under a valid name.
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync() // or the rename itself can be lost
}

func isZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// WriteBlobTo streams a blob to w, fetching missing chunks from the origin. Memory
// use is one chunk, whatever the size of the blob, and zero-elided chunks cost no
// I/O. Every chunk is verified before any of it is written.
func (s *Store) WriteBlobTo(ctx context.Context, ix *Index, w io.Writer) (int64, error) {
	if err := ix.validate(); err != nil {
		return 0, err
	}
	var written int64
	var zeros []byte
	for _, c := range ix.Chunks {
		if err := ctx.Err(); err != nil {
			return written, err
		}
		var data []byte
		if c.Hash == "" {
			// One reusable buffer instead of an allocation per hole.
			if len(zeros) < c.Len {
				zeros = make([]byte, c.Len)
			}
			data = zeros[:c.Len]
		} else {
			var err error
			if data, err = s.getChunk(ctx, c); err != nil {
				return written, err
			}
		}
		n, err := w.Write(data)
		written += int64(n)
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

// ReadBlob materialises a whole blob. Prefer WriteBlobTo on any path where the
// blob can be large; this exists for callers that genuinely need one slice.
func (s *Store) ReadBlob(ctx context.Context, ix *Index) ([]byte, error) {
	if err := ix.validate(); err != nil {
		return nil, err
	}
	buf := make([]byte, 0, ix.TotalSize)
	w := &sliceWriter{buf: buf}
	if _, err := s.WriteBlobTo(ctx, ix, w); err != nil {
		return nil, err
	}
	return w.buf, nil
}

// sliceWriter appends into a pre-sized slice, so the exact-size allocation
// made up front is the only one.
type sliceWriter struct{ buf []byte }

func (w *sliceWriter) Write(p []byte) (int, error) {
	w.buf = append(w.buf, p...)
	return len(p), nil
}

// ReadRange reads [offset, offset+length) without materializing the whole blob.
// Like a file read, it returns less where the range passes the end.
func (s *Store) ReadRange(ctx context.Context, ix *Index, offset, length int64) ([]byte, error) {
	if err := ix.validate(); err != nil {
		return nil, err
	}
	if offset < 0 {
		return nil, fmt.Errorf("snapstore: negative offset %d", offset)
	}
	length = min(length, ix.TotalSize-offset)
	if length <= 0 {
		return nil, nil
	}
	out := make([]byte, 0, length)
	pos := int64(0)
	for _, c := range ix.Chunks {
		cEnd := pos + int64(c.Len)
		if cEnd > offset && pos < offset+length {
			start := offset - pos
			if start < 0 {
				start = 0
			}
			end := offset + length - pos
			if end > int64(c.Len) {
				end = int64(c.Len)
			}
			if c.Hash == "" {
				out = append(out, make([]byte, end-start)...)
			} else {
				data, err := s.getChunk(ctx, c)
				if err != nil {
					return nil, err
				}
				out = append(out, data[start:end]...)
			}
		}
		pos = cEnd
		if pos >= offset+length {
			break
		}
	}
	return out, nil
}

// getChunk returns a chunk's verified contents. A damaged local copy is replaced
// from the origin, or reported as missing if there is none: the store is deduped,
// so bad bytes would reach every blob that shares the chunk.
func (s *Store) getChunk(ctx context.Context, c ChunkRef) ([]byte, error) {
	data, err := s.readLocal(c)
	if data != nil || err != nil && s.origin == nil {
		return data, err
	}
	if s.origin == nil {
		return nil, fmt.Errorf("%w: %s", ErrChunkMissing, c.Hash)
	}
	rc, err := s.origin.Get(ctx, originKey(c.Hash))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: origin: %w", ErrChunkMissing, c.Hash, err)
	}
	defer rc.Close()
	// One byte more than expected is enough to tell that it is not the chunk.
	data, err = io.ReadAll(io.LimitReader(rc, int64(c.Len)+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: origin: %w", ErrChunkMissing, c.Hash, err)
	}
	if !matches(c, data) {
		return nil, fmt.Errorf("%w: origin returned content that does not match %s", ErrChunkMissing, c.Hash)
	}
	// Caching is best effort: the caller has its data either way. Only a chunk
	// that reached the disk may count towards the budget.
	if err := writeChunk(s.root, c.Hash, data); err == nil {
		s.mu.Lock()
		s.insertLocked(c.Hash, int64(len(data)), true)
		s.evictLocked()
		s.mu.Unlock()
	}
	return data, nil
}

func matches(c ChunkRef, data []byte) bool {
	return len(data) == c.Len && hashOf(data) == c.Hash
}

// readLocal returns nil, nil if there is no usable local copy.
func (s *Store) readLocal(c ChunkRef) ([]byte, error) {
	s.mu.Lock()
	e := s.items[c.Hash]
	if e == nil {
		s.mu.Unlock()
		return nil, nil
	}
	s.pins[c.Hash]++
	s.lru.moveToFront(e.el)
	s.mu.Unlock()

	data, err := os.ReadFile(chunkPath(s.root, c.Hash))

	s.mu.Lock()
	defer s.mu.Unlock()
	releaseLocked(s.pins, c.Hash)
	switch {
	case err == nil && matches(c, data):
		return data, nil
	case err != nil && !errors.Is(err, os.ErrNotExist):
		// Possibly transient, such as too many open files. The chunk may be the
		// only copy, so it is kept.
		return nil, fmt.Errorf("read chunk %s: %w", c.Hash, err)
	}
	// Damaged or gone. Stop charging the budget for it, unless somebody has
	// replaced it since.
	if s.items[c.Hash] == e {
		s.removeLocked(c.Hash, e)
	}
	return nil, nil
}

// PrefetchHot pulls the hot set into cache in hotness order (background path
// used before resume-from-object-storage). ix.Hot is already ordered
// hottest-first by RecordHotness — the previous explicit sort by chunk index
// discarded that ordering and warmed pages in effectively arbitrary order,
// defeating the hotness index this path exists to exploit.
func (s *Store) PrefetchHot(ctx context.Context, ix *Index) error {
	if s.origin == nil {
		return nil
	}
	if err := ix.validate(); err != nil {
		return err
	}
	for _, i := range ix.Hot {
		if c := ix.Chunks[i]; c.Hash != "" {
			if _, err := s.getChunk(ctx, c); err != nil {
				return err
			}
		}
	}
	return nil
}

// RecordHotness merges observed fault order into the index's hot list.
func (s *Store) RecordHotness(ix *Index, faultOrder []int) error {
	seen := map[int]bool{}
	hot := make([]int, 0, len(ix.Hot)+len(faultOrder))
	for _, i := range faultOrder {
		if i >= 0 && i < len(ix.Chunks) && ix.Chunks[i].Hash != "" && !seen[i] {
			seen[i] = true
			hot = append(hot, i)
		}
	}
	for _, i := range ix.Hot {
		if !seen[i] {
			hot = append(hot, i)
		}
	}
	ix.Hot = hot
	return s.SaveIndex(ix)
}

func (s *Store) indexPath(id string) string {
	return filepath.Join(s.indexDir(), id+".json")
}

// SaveIndex durably creates or replaces an index. Its chunks are kept from then
// on, and those only the previous version used become evictable.
func (s *Store) SaveIndex(ix *Index) error {
	if err := ix.validate(); err != nil {
		return err
	}
	b, err := json.Marshal(ix)
	if err != nil {
		return err
	}
	s.indexMu.Lock()
	defer s.indexMu.Unlock()
	// Reference the new chunks before the index appears, and release the old
	// ones only after, so that no saved index is ever unprotected.
	hashes := ix.hashes()
	s.mu.Lock()
	for h := range hashes {
		s.refs[h]++
	}
	s.mu.Unlock()

	err = writeFileDurably(s.indexPath(ix.ID), b)

	s.mu.Lock()
	defer s.mu.Unlock()
	stale := s.indexes[ix.ID]
	if err != nil {
		stale = hashes
	} else {
		s.indexes[ix.ID] = hashes
	}
	for h := range stale {
		releaseLocked(s.refs, h)
	}
	return err
}

// DeleteIndex removes a blob's index and frees the chunks nothing else uses. It
// succeeds if there is no such index.
func (s *Store) DeleteIndex(id string) error {
	if !validID(id) {
		return fmt.Errorf("invalid index id %q", id)
	}
	s.indexMu.Lock()
	defer s.indexMu.Unlock()
	if err := os.Remove(s.indexPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for h := range s.indexes[id] {
		releaseLocked(s.refs, h)
	}
	delete(s.indexes, id)
	s.evictLocked()
	return nil
}

func (s *Store) LoadIndex(id string) (*Index, error) {
	// Index ids become path components; only platform-generated shapes are
	// honored, so a hostile id can't traverse out of the index dir.
	if !validID(id) {
		return nil, fmt.Errorf("invalid index id %q", id)
	}
	b, err := os.ReadFile(s.indexPath(id))
	if err != nil {
		return nil, mapOsErr(err)
	}
	var ix Index
	if err := json.Unmarshal(b, &ix); err != nil {
		return nil, err
	}
	if ix.ID != id {
		return nil, fmt.Errorf("index %s says it is %q", id, ix.ID)
	}
	if err := ix.validate(); err != nil {
		return nil, err
	}
	return &ix, nil
}

func mapOsErr(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}

var ErrNotFound = errors.New("snapstore: not found")

// Stats exposes cache occupancy for metrics.
func (s *Store) Stats() (chunks int, bytes int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items), s.curBytes
}
