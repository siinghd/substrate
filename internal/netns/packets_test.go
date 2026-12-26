package netns

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Abuse detection reads packets beside billing. If its read used up the final
// total of a sandbox that has gone, that traffic would never be billed.
func TestPacketsSentLeavesFinalTotalsToBilling(t *testing.T) {
	ctx, h := context.Background(), newFakeHost()
	m := testManager(t, h, Options{})
	if err := m.Sweep(ctx, nil); err != nil {
		t.Fatal(err)
	}
	const gone, live = "sb_gone000000001", "sb_live000000001"
	for _, id := range []string{gone, live} {
		if _, err := m.Setup(id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := m.Counters(ctx); err != nil {
		t.Fatal(err)
	}
	h.nft.counters[txPrefix+gone] = 700
	if err := m.Teardown(gone); err != nil {
		t.Fatal(err)
	}

	packets, err := m.PacketsSent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(packets) != 1 || packets[live] != 1 {
		t.Errorf("packets = %v, want one from %s", packets, live)
	}
	final, err := m.Counters(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if final[gone].TxBytes != 700 {
		t.Errorf("final total = %+v, want 700 bytes sent", final[gone])
	}

	h.fail = func(cmd string) error {
		if strings.HasPrefix(cmd, "nft -j") {
			return errors.New("nft is missing")
		}
		return nil
	}
	if _, err := m.PacketsSent(ctx); err == nil {
		t.Error("a failed read looks like silence")
	}
}
