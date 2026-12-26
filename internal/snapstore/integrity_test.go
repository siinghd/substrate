package snapstore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const testChunk = 4096

// openStore opens dir with small chunks and a budget counted in them.
func openStore(t *testing.T, dir string, budgetChunks int64, origin ObjectStore) *Store {
	t.Helper()
	s, err := New(dir, budgetChunks*testChunk, origin)
	if err != nil {
		t.Fatal(err)
	}
	s.chunkSize = testChunk
	return s
}

func mustPut(t *testing.T, s *Store, id string, blob []byte) *Index {
	t.Helper()
	ix, err := s.PutBlob(context.Background(), id, bytes.NewReader(blob))
	if err != nil {
		t.Fatalf("put %s: %v", id, err)
	}
	return ix
}

func mustRead(t *testing.T, s *Store, ix *Index, want []byte) {
	t.Helper()
	got, err := s.ReadBlob(context.Background(), ix)
	if err != nil {
		t.Fatalf("read %s: %v", ix.ID, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("read %s: %d bytes that differ from the %d written", ix.ID, len(got), len(want))
	}
}

// TestDamagedChunkIsNeverServed covers F95: a truncated chunk used to shorten the
// blob without an error, and to panic ReadRange.
func TestDamagedChunkIsNeverServed(t *testing.T) {
	ctx := context.Background()
	damage := map[string]func(path string) error{
		"truncated": func(p string) error { return os.Truncate(p, 100) },
		"extended":  func(p string) error { return os.Truncate(p, testChunk+1) },
		"bit flip": func(p string) error {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			b[7] ^= 1
			return os.WriteFile(p, b, 0o644)
		},
		"deleted": os.Remove,
	}
	reads := map[string]func(*Store, *Index) ([]byte, error){
		"ReadBlob":  func(s *Store, ix *Index) ([]byte, error) { return s.ReadBlob(ctx, ix) },
		"ReadRange": func(s *Store, ix *Index) ([]byte, error) { return s.ReadRange(ctx, ix, 0, ix.TotalSize) },
	}
	for how, breakIt := range damage {
		for name, read := range reads {
			t.Run(how+"/"+name, func(t *testing.T) {
				blob := randomBytes(2 * testChunk)

				local := openStore(t, t.TempDir(), 10, nil)
				ix := mustPut(t, local, "a", blob)
				if err := breakIt(chunkPath(local.root, ix.Chunks[0].Hash)); err != nil {
					t.Fatal(err)
				}
				if got, err := read(local, ix); !errors.Is(err, ErrChunkMissing) {
					t.Fatalf("got %d bytes, err = %v; want ErrChunkMissing", len(got), err)
				}
				if n, sz := local.Stats(); n != 1 || sz != testChunk {
					t.Errorf("stats = %d chunks, %d bytes; the damaged chunk is still counted", n, sz)
				}
				mustPut(t, local, "a", blob) // storing it again repairs it
				mustRead(t, local, ix, blob)

				cached := openStore(t, t.TempDir(), 10, &localOrigin{root: t.TempDir()})
				ix = mustPut(t, cached, "a", blob)
				p := chunkPath(cached.root, ix.Chunks[0].Hash)
				if err := breakIt(p); err != nil {
					t.Fatal(err)
				}
				if got, err := read(cached, ix); err != nil || !bytes.Equal(got, blob) {
					t.Fatalf("not repaired from the origin: %d bytes, err = %v", len(got), err)
				}
				if b, err := os.ReadFile(p); err != nil || !bytes.Equal(b, blob[:testChunk]) {
					t.Errorf("the local copy was not repaired (%v)", err)
				}
			})
		}
	}
}

func TestReadRangeBounds(t *testing.T) {
	s := openStore(t, t.TempDir(), 10, nil)
	blob := randomBytes(2*testChunk + 10)
	ix := mustPut(t, s, "a", blob)
	const maxInt64 = 1<<63 - 1
	for _, tc := range []struct{ off, n, from, to int64 }{
		{testChunk - 5, 10, testChunk - 5, testChunk + 5},
		{2 * testChunk, 1000, 2 * testChunk, ix.TotalSize},
		{1, maxInt64, 1, ix.TotalSize}, // off+n overflows
		{ix.TotalSize, 1, 0, 0}, {maxInt64, maxInt64, 0, 0}, {0, 0, 0, 0}, {0, -1, 0, 0},
	} {
		got, err := s.ReadRange(context.Background(), ix, tc.off, tc.n)
		if err != nil || !bytes.Equal(got, blob[tc.from:tc.to]) {
			t.Errorf("ReadRange(%d, %d) = %d bytes, %v", tc.off, tc.n, len(got), err)
		}
	}
	if _, err := s.ReadRange(context.Background(), ix, -1, 5); err == nil {
		t.Error("a negative offset was accepted")
	}
}

// TestOnlyCopyIsNeverEvicted covers F96: without an origin eviction is deletion.
func TestOnlyCopyIsNeverEvicted(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir, 3, nil)
	a, b := randomBytes(2*testChunk), randomBytes(2*testChunk)
	ixA := mustPut(t, s, "a", a)
	refused := func(s *Store) {
		t.Helper()
		if _, err := s.PutBlob(context.Background(), "b", bytes.NewReader(b)); !errors.Is(err, ErrCacheTooSmall) {
			t.Fatalf("err = %v, want ErrCacheTooSmall", err)
		}
		mustRead(t, s, ixA, a)
		if _, err := s.LoadIndex("b"); !errors.Is(err, ErrNotFound) {
			t.Errorf("the refused blob has an index (%v)", err)
		}
		if _, sz := s.Stats(); sz > 3*testChunk {
			t.Errorf("%d bytes stored, over the budget", sz)
		}
	}
	refused(s)
	// What must be kept is known again after a restart.
	s = openStore(t, dir, 3, nil)
	refused(s)
	// Deleting the blob makes the room.
	if err := s.DeleteIndex("a"); err != nil {
		t.Fatal(err)
	}
	mustRead(t, s, mustPut(t, s, "b", b), b)
	if err := s.DeleteIndex("a"); err != nil {
		t.Errorf("deleting twice: %v", err)
	}
}

// TestReplacedBlobIsReleased: storing an id again frees what only the old version
// used, but not what another blob shares.
func TestReplacedBlobIsReleased(t *testing.T) {
	s := openStore(t, t.TempDir(), 4, nil)
	shared, old := randomBytes(testChunk), randomBytes(testChunk)
	keep := mustPut(t, s, "keep", shared)
	mustPut(t, s, "a", append(bytes.Clone(shared), old...))
	next := randomBytes(3 * testChunk)
	mustRead(t, s, mustPut(t, s, "a", next[:testChunk]), next[:testChunk])
	// 2 chunks are in use, so 2 more only fit if the old version is gone.
	mustRead(t, s, mustPut(t, s, "c", next[testChunk:]), next[testChunk:])
	mustRead(t, s, keep, shared)
}

// TestRepeatedChunksCountOnce covers F97.
func TestRepeatedChunksCountOnce(t *testing.T) {
	s := openStore(t, t.TempDir(), 3, nil)
	blob := bytes.Repeat(randomBytes(testChunk), 10)
	mustRead(t, s, mustPut(t, s, "dup", blob), blob)
	if n, sz := s.Stats(); n != 1 || sz != testChunk {
		t.Errorf("stats = %d chunks, %d bytes", n, sz)
	}
}

// flakyOrigin refuses uploads while down is set.
type flakyOrigin struct {
	localOrigin
	down bool
}

func (o *flakyOrigin) Put(ctx context.Context, key string, r io.Reader) error {
	if o.down {
		return errors.New("origin is down")
	}
	return o.localOrigin.Put(ctx, key, r)
}

// TestUploadedBeforeEvictable is the origin half of F96.
func TestUploadedBeforeEvictable(t *testing.T) {
	dir := t.TempDir()
	origin := &flakyOrigin{localOrigin: localOrigin{root: t.TempDir()}}
	s := openStore(t, dir, 2, origin)

	// Everything stays readable although only the last blob still fits.
	blobs := map[*Index][]byte{}
	for _, id := range []string{"a", "b", "c"} {
		blob := randomBytes(2 * testChunk)
		blobs[mustPut(t, s, id, blob)] = blob
	}
	for ix, blob := range blobs {
		mustRead(t, s, ix, blob)
		if _, sz := s.Stats(); sz > 2*testChunk {
			t.Errorf("%d bytes cached; chunks fetched from the origin ignore the budget", sz)
		}
	}
	origin.down = true
	if _, err := s.PutBlob(context.Background(), "d", bytes.NewReader(randomBytes(testChunk))); err == nil || !strings.Contains(err.Error(), "origin is down") {
		t.Errorf("err = %v; the chunk could be evicted without a copy anywhere", err)
	}
	if _, err := s.LoadIndex("d"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a failed blob has an index (%v)", err)
	}
}

// TestLocalOnlyChunksSurviveGainingAnOrigin: they were stored before there was an
// origin, so nothing has uploaded them.
func TestLocalOnlyChunksSurviveGainingAnOrigin(t *testing.T) {
	dir := t.TempDir()
	blob := randomBytes(2 * testChunk)
	ix := mustPut(t, openStore(t, dir, 3, nil), "local", blob)
	s := openStore(t, dir, 3, &localOrigin{root: t.TempDir()})
	mustPut(t, s, "new", randomBytes(3*testChunk))
	mustRead(t, s, ix, blob)
}

// TestConcurrentPutsStayReadable: a chunk found in the store must not be evicted
// before it is pinned.
func TestConcurrentPutsStayReadable(t *testing.T) {
	s := openStore(t, t.TempDir(), 64, nil)
	shared := randomBytes(4 * testChunk)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := "blob" + string(rune('a'+i))
			for range 10 {
				blob := append(bytes.Clone(shared), randomBytes(testChunk)...)
				ix, err := s.PutBlob(context.Background(), id, bytes.NewReader(blob))
				if err != nil {
					t.Error(err)
					return
				}
				if got, err := s.ReadBlob(context.Background(), ix); err != nil || !bytes.Equal(got, blob) {
					t.Errorf("%s: unreadable after a successful put: %v", id, err)
				}
				if err := s.DeleteIndex(id); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	if len(s.pins) != 0 || len(s.refs) != 0 {
		t.Errorf("leaked %d pins and %d refs", len(s.pins), len(s.refs))
	}
}

func TestBadIndexesAreRefused(t *testing.T) {
	dir := t.TempDir()
	s := openStore(t, dir, 10, nil)
	mustPut(t, s, "good", randomBytes(testChunk))
	hash := strings.Repeat("a", 64)
	for name, content := range map[string]string{
		"not json":          `{"id":"bad"`,
		"other id":          `{"id":"good","total_size":0,"chunk_size":4096}`,
		"bad hash":          `{"id":"bad","total_size":1,"chunk_size":4096,"chunks":[{"h":"../../etc/passwd","len":1}]}`,
		"negative length":   `{"id":"bad","total_size":-1,"chunk_size":4096,"chunks":[{"len":-1}]}`,
		"oversized chunk":   `{"id":"bad","total_size":4097,"chunk_size":4096,"chunks":[{"h":"` + hash + `","len":4097}]}`,
		"wrong total":       `{"id":"bad","total_size":9,"chunk_size":4096,"chunks":[{"h":"` + hash + `","len":1}]}`,
		"hot out of range":  `{"id":"bad","total_size":1,"chunk_size":4096,"chunks":[{"h":"` + hash + `","len":1}],"hot":[1]}`,
		"empty after crash": ``,
	} {
		p := filepath.Join(dir, "indexes", "bad.json")
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := s.LoadIndex("bad"); err == nil {
			t.Errorf("%s: loaded", name)
		}
		// Opening anyway would leave that blob's chunks open to eviction.
		if _, err := New(dir, 1<<20, nil); err == nil || !strings.Contains(err.Error(), p) {
			t.Errorf("%s: New = %v, want an error naming the file", name, err)
		}
	}
	for _, id := range []string{"", "../x", "a/b", `a\b`, "a\x00b"} {
		if _, err := s.PutBlob(context.Background(), id, strings.NewReader("x")); err == nil {
			t.Errorf("id %q was accepted", id)
		}
		if err := s.DeleteIndex(id); err == nil {
			t.Errorf("DeleteIndex accepted id %q", id)
		}
	}
}

// TestInterruptedIndexWriteIsSwept: indexes are replaced by rename, so a crash
// leaves a temp file and the previous version.
func TestInterruptedIndexWriteIsSwept(t *testing.T) {
	dir := t.TempDir()
	blob := randomBytes(testChunk)
	ix := mustPut(t, openStore(t, dir, 10, nil), "a", blob)
	tmp := filepath.Join(dir, "indexes", "a.json.123.tmp")
	if err := os.WriteFile(tmp, []byte(`{"id"`), 0o644); err != nil {
		t.Fatal(err)
	}
	mustRead(t, openStore(t, dir, 10, nil), ix, blob)
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Errorf("the temp file is still there (%v)", err)
	}
}
