package metrics

import (
	"context"
	"sync"
)

// NetBytes are cumulative counters as the sandbox sees them: Tx left the
// sandbox, Rx entered it.
type NetBytes struct {
	RxBytes, TxBytes uint64
}

// NetSource reads the counters of every sandbox in one call. A read per
// sandbox would fork one nft process each, every tick.
type NetSource func(ctx context.Context) (map[string]NetBytes, error)

// NetSourceOf adapts a counter reader that has its own type for the pair, such
// as netns.Manager.Counters, so this package does not import the network layer.
func NetSourceOf[T ~struct{ RxBytes, TxBytes uint64 }](read func(ctx context.Context) (map[string]T, error)) NetSource {
	return func(ctx context.Context) (map[string]NetBytes, error) {
		in, err := read(ctx)
		if err != nil {
			return nil, err
		}
		out := make(map[string]NetBytes, len(in))
		for id, c := range in {
			out[id] = NetBytes(c)
		}
		return out, nil
	}
}

// NetMeter turns cumulative counters into the bytes to bill since the last
// reading.
type NetMeter struct {
	src NetSource

	mu     sync.Mutex
	last   map[string]NetBytes
	owed   map[string]NetBytes // final bytes of torn-down networks, not yet billed
	primed bool
	// ended holds sandboxes finalised while Collect was reading. Their entry in
	// that reading may be from before the teardown, and is already billed.
	ended map[string]bool
}

func NewNetMeter(src NetSource) *NetMeter {
	return &NetMeter{src: src, last: map[string]NetBytes{}, owed: map[string]NetBytes{}, ended: map[string]bool{}}
}

// Final records the last reading of a sandbox whose network is about to be
// removed. Without it the traffic since the previous tick is never billed. The
// next network of the same sandbox starts counting from zero again.
func (m *NetMeter) Final(sandboxID string, c NetBytes) {
	m.mu.Lock()
	defer m.mu.Unlock()
	prev, seen := m.last[sandboxID]
	delete(m.last, sandboxID)
	m.ended[sandboxID] = true
	if !seen && !m.primed {
		return // cannot tell what an earlier process already billed
	}
	m.owed[sandboxID] = addBytes(m.owed[sandboxID], since(prev, c))
}

// Collect returns the bytes each sandbox moved since the previous call. On
// error nothing is lost: the next successful call covers the gap.
func (m *NetMeter) Collect(ctx context.Context) (map[string]NetBytes, error) {
	m.mu.Lock()
	clear(m.ended)
	m.mu.Unlock()

	// Read outside the lock, so a slow nft does not hold up a teardown.
	now, err := m.src(ctx)

	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.owed
	m.owed = map[string]NetBytes{}
	if err != nil {
		return out, err
	}
	last := make(map[string]NetBytes, len(now))
	for id, c := range now {
		if m.ended[id] {
			continue
		}
		last[id] = c
		prev, seen := m.last[id]
		// The counters outlive this daemon. Its first reading is therefore only
		// a baseline; a sandbox that appears later started at zero.
		if seen || m.primed {
			if d := addBytes(out[id], since(prev, c)); d != (NetBytes{}) {
				out[id] = d
			}
		}
	}
	m.last = last
	m.primed = true
	return out, nil
}

// Drain returns only what Final recorded, without reading the source.
func (m *NetMeter) Drain() map[string]NetBytes {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.owed
	m.owed = map[string]NetBytes{}
	return out
}

// since is the growth from prev to cur. A counter that went down was recreated
// and has counted cur bytes from zero.
func since(prev, cur NetBytes) NetBytes {
	grown := func(prev, cur uint64) uint64 {
		if cur < prev {
			return cur
		}
		return cur - prev
	}
	return NetBytes{grown(prev.RxBytes, cur.RxBytes), grown(prev.TxBytes, cur.TxBytes)}
}

func addBytes(a, b NetBytes) NetBytes {
	return NetBytes{a.RxBytes + b.RxBytes, a.TxBytes + b.TxBytes}
}
