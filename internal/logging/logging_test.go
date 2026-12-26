package logging

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type nilStringer struct{ s string }

func (n *nilStringer) String() string { return n.s }

// record runs fn against a logger writing to a file and decodes the one line.
func record(t *testing.T, fn func(*Logger)) map[string]any {
	t.Helper()
	path := filepath.Join(t.TempDir(), "log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	l := New("debug")
	l.out = f
	fn(l)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rec map[string]any
	if err := json.Unmarshal(b, &rec); err != nil {
		t.Fatalf("not one JSON record: %v: %q", err, b)
	}
	return rec
}

func TestErrorsAndStringersKeepTheirText(t *testing.T) {
	wrapped := fmt.Errorf("start sandbox: %w", errors.New("disk full"))
	rec := record(t, func(l *Logger) {
		l.With("cause", errors.New("base")).Error("failed", "err", wrapped, "took", 2*time.Second, "rows", 3)
	})
	want := map[string]any{"err": "start sandbox: disk full", "cause": "base", "took": "2s", "rows": 3.0}
	for k, v := range want {
		if rec[k] != v {
			t.Errorf("%s = %v, want %v", k, rec[k], v)
		}
	}
}

func TestNilPointerStringerDoesNotPanic(t *testing.T) {
	var n *nilStringer
	if rec := record(t, func(l *Logger) { l.Info("m", "v", n) }); rec["msg"] != "m" {
		t.Errorf("record = %v", rec)
	}
}

func TestUnmarshalableValueKeepsTheRecord(t *testing.T) {
	rec := record(t, func(l *Logger) { l.Warn("still here", "bad", make(chan int), "id", "sb_1") })
	if rec["msg"] != "still here" || rec["id"] != "sb_1" || rec["bad"] == nil {
		t.Errorf("record = %v", rec)
	}
}
