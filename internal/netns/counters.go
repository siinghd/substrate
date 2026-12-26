package netns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/substrate-sh/substrate/internal/ids"
)

// Counters are one sandbox's traffic totals, named from the sandbox's side:
// TxBytes left it, RxBytes reached it. Dropped packets are not included.
type Counters struct {
	RxBytes uint64
	TxBytes uint64
}

func (c Counters) add(o Counters) Counters {
	return Counters{RxBytes: c.RxBytes + o.RxBytes, TxBytes: c.TxBytes + o.TxBytes}
}

// atLeast is the larger of two readings of the same counters.
func (c Counters) atLeast(o Counters) Counters {
	return Counters{RxBytes: max(c.RxBytes, o.RxBytes), TxBytes: max(c.TxBytes, o.TxBytes)}
}

// Counters returns every sandbox's traffic with a single nft call.
//
// Totals only grow while a sandbox exists, including across restarts in place.
// A sandbox torn down since the previous call is reported one last time with
// its final total, so short-lived sandboxes are billed too. If its id then
// comes back, it starts again from zero.
//
// Traffic to and from the preview gateway is included. Do not also count bytes
// in the gateway.
func (m *Manager) Counters(ctx context.Context) (map[string]Counters, error) {
	m.fwMu.Lock()
	defer m.fwMu.Unlock()
	live, err := m.readCounters(ctx)
	if err != nil {
		return nil, fmt.Errorf("read traffic counters: %w", err)
	}
	m.metered = true
	out := make(map[string]Counters, len(m.policies))
	for id := range m.policies {
		out[id] = m.banked[id].add(m.final[id].atLeast(live[id]))
	}
	for id, total := range m.banked {
		if m.policies[id] == nil {
			out[id] = total
			delete(m.banked, id)
		}
	}
	return out, nil
}

func (m *Manager) readCounters(ctx context.Context) (map[string]Counters, error) {
	out, err := m.listCounters(ctx)
	if err != nil {
		return nil, err
	}
	return parseCounters(out)
}

// PacketsSent returns how many packets each live sandbox has sent. Unlike
// Counters it consumes nothing, so abuse detection can use it beside billing. A
// total can drop back when the table is rebuilt; readers must allow for that.
func (m *Manager) PacketsSent(ctx context.Context) (map[string]uint64, error) {
	m.fwMu.Lock()
	defer m.fwMu.Unlock()
	raw, err := m.listCounters(ctx)
	if err != nil {
		return nil, fmt.Errorf("read packet counters: %w", err)
	}
	counters, err := decodeCounters(raw)
	if err != nil {
		return nil, err
	}
	out := map[string]uint64{}
	for _, c := range counters {
		if id, ok := strings.CutPrefix(c.Name, txPrefix); ok && ids.ValidSandboxID(id) {
			out[id] = c.Packets
		}
	}
	return out, nil
}

func (m *Manager) listCounters(ctx context.Context) ([]byte, error) {
	return m.run.Run(ctx, "", "nft", "-j", "list", "counters", "table", "inet", Table)
}

type nftCounter struct {
	Name    string `json:"name"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

func decodeCounters(raw []byte) ([]nftCounter, error) {
	var doc struct {
		Nftables []struct {
			Counter *nftCounter `json:"counter"`
		} `json:"nftables"`
	}
	// Dry-run mode prints nothing at all.
	if err := json.NewDecoder(bytes.NewReader(raw)).Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse nft counters: %w", err)
	}
	var out []nftCounter
	for _, item := range doc.Nftables {
		if item.Counter != nil {
			out = append(out, *item.Counter)
		}
	}
	return out, nil
}

func parseCounters(raw []byte) (map[string]Counters, error) {
	counters, err := decodeCounters(raw)
	if err != nil {
		return nil, err
	}
	out := map[string]Counters{}
	for _, counter := range counters {
		if id, ok := strings.CutPrefix(counter.Name, txPrefix); ok && ids.ValidSandboxID(id) {
			c := out[id]
			c.TxBytes = counter.Bytes
			out[id] = c
		} else if id, ok := strings.CutPrefix(counter.Name, rxPrefix); ok && ids.ValidSandboxID(id) {
			c := out[id]
			c.RxBytes = counter.Bytes
			out[id] = c
		}
	}
	return out, nil
}

// SetBlocked replaces the set of sandboxes that may not send anything, for
// example because their organization used up its egress quota. Ids mapped to
// false are not blocked. It cuts open connections and preview responses too;
// exec and file access do not use the network and keep working.
//
// An id may be blocked before its sandbox has a network, and stays blocked
// across restarts of the sandbox until a later call leaves it out.
func (m *Manager) SetBlocked(ctx context.Context, sandboxIDs map[string]bool) error {
	var blocked []string
	for _, id := range sortedKeys(sandboxIDs) {
		if !ids.ValidSandboxID(id) {
			return fmt.Errorf("refusing hostile sandbox id %q", id)
		}
		if sandboxIDs[id] {
			blocked = append(blocked, id)
		}
	}
	m.fwMu.Lock()
	defer m.fwMu.Unlock()
	if err := m.applyNFT(ctx, blockedRules(blocked)); err != nil {
		return fmt.Errorf("block egress: %w", err)
	}
	m.blocked = blocked
	return nil
}
