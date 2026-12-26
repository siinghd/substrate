package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// A node may forget a record only after the cell has it.
func TestOutboxKeepsRecordsUntilTheyAreMarked(t *testing.T) {
	st, err := OpenSQLite(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	box := st.(Outbox)
	base := time.UnixMilli(1_790_000_000_000)
	// Out of order on purpose: a sampler that retries writes old samples late.
	for _, offset := range []int{20, 0, 10} {
		u := UsageSample{SandboxID: "sb_1", TS: base.Add(time.Duration(offset) * time.Second), CPUUS: int64(offset), Running: true, IntervalS: 10}
		if err := st.InsertUsageSample(ctx, u); err != nil {
			t.Fatal(err)
		}
	}
	first, err := box.UnshippedUsage(ctx, 2)
	if err != nil || len(first) != 2 || first[0].CPUUS != 0 || first[1].CPUUS != 10 || !first[0].Running || first[0].IntervalS != 10 {
		t.Fatalf("%+v, %v", first, err)
	}
	if again, _ := box.UnshippedUsage(ctx, 2); len(again) != 2 {
		t.Fatal("reading consumed the samples")
	}
	if err := box.MarkUsageShipped(ctx, first); err != nil {
		t.Fatal(err)
	}
	// Older than what was already sent: a cursor by time would skip it.
	if err := st.InsertUsageSample(ctx, UsageSample{SandboxID: "sb_2", TS: base.Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	rest, err := box.UnshippedUsage(ctx, 10)
	if err != nil || len(rest) != 2 || rest[0].SandboxID != "sb_2" || rest[1].CPUUS != 20 {
		t.Fatalf("%+v, %v", rest, err)
	}

	for _, id := range []string{"ev_a", "ev_b"} {
		if err := st.AppendEvent(ctx, &Event{ID: id, TS: base, SandboxID: "sb_1", Type: "created", Data: []byte(`{"a":1}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := box.MarkEventsShipped(ctx, []string{"ev_a"}); err != nil {
		t.Fatal(err)
	}
	evs, err := box.UnshippedEvents(ctx, 10)
	if err != nil || len(evs) != 1 || evs[0].ID != "ev_b" || string(evs[0].Data) != `{"a":1}` {
		t.Fatalf("%+v, %v", evs, err)
	}
}
