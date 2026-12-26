package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/substrate-sh/substrate/internal/config"
	"github.com/substrate-sh/substrate/internal/logging"
	"github.com/substrate-sh/substrate/internal/store"
)

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

// ---- query parameters ----

// queryInt reads a non-negative integer. A malformed value is an error, never
// the default: a wrapped or defaulted offset returns the wrong part of a file
// with a 200.
func queryInt(q url.Values, name string, def int64) (int64, *apiError) {
	return parseNonNegative(name, q.Get(name), def)
}

func parseNonNegative(name, v string, def int64) (int64, *apiError) {
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, errBadRequest(name+" must be a non-negative integer", "")
	}
	return n, nil
}

// pageLimit reads ?limit=. A value over the cap means the cap: callers that ask
// for more follow the cursor.
func pageLimit(q url.Values, def, cap int) (int, *apiError) {
	n, err := strconv.ParseInt(q.Get("limit"), 10, 64)
	switch {
	case q.Get("limit") == "" || err == nil && n == 0:
		return def, nil
	case errors.Is(err, strconv.ErrRange) && n > 0:
		return cap, nil
	case err != nil || n < 0:
		return 0, errBadRequest("limit must be a positive integer", "")
	}
	return int(min(n, int64(cap))), nil
}

func pageCursor(q url.Values) (*store.Cursor, *apiError) {
	c, err := store.ParseCursor(q.Get("cursor"))
	if err != nil {
		return nil, errBadRequest("malformed cursor", "pass next_cursor from the previous page unchanged")
	}
	return c, nil
}

// cutPage trims rows fetched with limit+1 to one page and returns the cursor of
// the next one, or "" on the last page.
func cutPage[T any](rows []T, limit int, cursor func(T) store.Cursor) ([]T, string) {
	if len(rows) <= limit {
		return rows, ""
	}
	return rows[:limit], cursor(rows[limit-1]).String()
}

func pageBody(name string, items any, next string) map[string]any {
	body := map[string]any{name: items}
	if next != "" {
		body["next_cursor"] = next
	}
	return body
}

// ---- request bodies ----

// bodyGrace is a var so that tests need not wait.
var bodyGrace = 30 * time.Second

const bodyMinRate = 16 << 10 // bytes per second

// pacedBody bounds how slowly a client may send its body. There is no global
// read timeout, because it would cut large uploads, and without any limit a
// client that sends one byte a minute holds a connection for ever.
type pacedBody struct {
	io.ReadCloser
	rc    *http.ResponseController
	start time.Time
	n     int64
}

// paceDeadline is when the next bytes have to be through, n bytes after start.
// Bytes sent early earn time for slow ones later, but never for a pause longer
// than grace.
func paceDeadline(start time.Time, n int64, grace time.Duration) time.Time {
	total := start.Add(grace + time.Duration(n/bodyMinRate)*time.Second)
	if stall := time.Now().Add(grace); stall.Before(total) {
		return stall
	}
	return total
}

func paceBody(w http.ResponseWriter, body io.ReadCloser) io.ReadCloser {
	return &pacedBody{ReadCloser: body, rc: http.NewResponseController(w)}
}

func (b *pacedBody) Read(p []byte) (int, error) {
	if b.start.IsZero() {
		b.start = time.Now()
	}
	// Not every writer supports deadlines (tests, some wrappers); the limit is
	// then simply absent.
	_ = b.rc.SetReadDeadline(paceDeadline(b.start, b.n, bodyGrace))
	n, err := b.ReadCloser.Read(p)
	b.n += int64(n)
	if err == io.EOF {
		// The connection outlives the body.
		_ = b.rc.SetReadDeadline(time.Time{})
	}
	return n, err
}

// ---- memory held for file contents ----

const maxInflightFsBytes = 512 << 20

// byteBudget bounds bytes held for requests, on the whole node and for each
// organisation. Without the second limit one tenant could keep all of it by
// being slow, and every other tenant would be refused.
type byteBudget struct {
	mu       sync.Mutex
	used     int64
	max      int64
	perOwner int64 // 0 means no limit
	owners   map[string]int64
}

// sharedBudget leaves at least three quarters to others.
func sharedBudget(max int64) *byteBudget { return &byteBudget{max: max, perOwner: max / 4} }

func (b *byteBudget) acquire(owner string, n int64) bool {
	if n == 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.used+n > b.max || b.perOwner > 0 && b.owners[owner]+n > b.perOwner {
		return false
	}
	if b.owners == nil {
		b.owners = map[string]int64{}
	}
	b.used += n
	b.owners[owner] += n
	return true
}

func (b *byteBudget) release(owner string, n int64) {
	if n == 0 {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= n
	if b.owners[owner] -= n; b.owners[owner] <= 0 {
		delete(b.owners, owner)
	}
}

func (b *byteBudget) inUse() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.used
}

// ---- node memory ----

// sandboxMemoryMiB is how much memory may be promised to sandboxes, or 0 for no
// limit when the node's size is unknown.
func sandboxMemoryMiB(cfg *config.Config, log *logging.Logger) int {
	total := cfg.Node.MemTotalMiB
	if total <= 0 {
		var err error
		if total, err = hostMemoryMiB(); err != nil {
			log.Warn("node memory unknown; not limiting sandbox memory", "err", err.Error(),
				"fix", "set node.mem_total_mib")
			return 0
		}
	}
	ratio := cfg.Limits.MemoryOvercommitRatio
	if ratio <= 0 {
		ratio = 1
	}
	return int(float64(total) * ratio)
}

func hostMemoryMiB() (int, error) {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) >= 2 && f[0] == "MemTotal:" {
			kb, err := strconv.Atoi(f[1])
			return kb / 1024, err
		}
	}
	return 0, errors.New("no MemTotal in /proc/meminfo")
}
