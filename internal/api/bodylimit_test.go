package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/substrate-sh/substrate/internal/store"
)

func testSpool(t *testing.T) *bodySpool {
	dir := t.TempDir()
	return &bodySpool{dir: func() string { return dir }, mem: sharedBudget(64 << 20), disk: sharedBudget(1 << 30)}
}

// TestBufferBodyNeverTruncates: the idempotency middleware has to read the
// whole body to hash it and then replay it to the handler. The previous
// io.LimitReader(4MiB) returned a SHORT body with no error, so a handler
// downstream would have written truncated data and answered 2xx. Latent today
// (only POST/DELETE reach the middleware, and those carry JSON), but the trap
// is one binary POST route away from being live.
func TestBufferBodyNeverTruncates(t *testing.T) {
	for _, size := range []int{0, 1, bodySpillThreshold - 1, bodySpillThreshold, bodySpillThreshold + 1, 5 << 20} {
		t.Run(fmt.Sprintf("%d", size), func(t *testing.T) {
			payload := bytes.Repeat([]byte("substrate-body-"), size/15+1)[:size]
			req := httptest.NewRequest("POST", "/x", bytes.NewReader(payload))

			sp := testSpool(t)
			b, err := sp.receive("org_1", req.Body, maxRequestBody)
			if err != nil {
				t.Fatalf("receive: %v", err)
			}
			defer b.Close()
			got, err := io.ReadAll(b.reader())
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != size {
				t.Fatalf("replayed %d bytes, body was %d — truncation", len(got), size)
			}
			if !bytes.Equal(got, payload) {
				t.Fatal("replayed body differs from what was sent")
			}
			sum := sha256.Sum256(payload)
			if b.hash != hex.EncodeToString(sum[:]) {
				t.Fatal("hash is not over the full body")
			}
			// Bodies past the spill threshold must not sit on the heap.
			if size > bodySpillThreshold && (b.file == nil || b.mem != nil) {
				t.Fatalf("body of %d bytes was kept in memory; want spill to disk", size)
			}
		})
	}
}

// TestBufferBodyRefusesOversize: past the ceiling the answer is an error the
// caller can see, never a quietly shortened body.
func TestBufferBodyRefusesOversize(t *testing.T) {
	orig := maxRequestBody
	maxRequestBody = 2 * bodySpillThreshold
	defer func() { maxRequestBody = orig }()

	payload := bytes.Repeat([]byte("x"), int(maxRequestBody)+1)
	req := httptest.NewRequest("POST", "/x", bytes.NewReader(payload))
	sp := testSpool(t)
	if _, err := sp.receive("org_1", req.Body, maxRequestBody); !errors.Is(err, errBodyTooLarge) {
		t.Fatalf("got %v; want errBodyTooLarge", err)
	}
	if sp.mem.used != 0 || sp.disk.used != 0 {
		t.Fatalf("a refused body still holds %d + %d bytes", sp.mem.used, sp.disk.used)
	}
}

// TestFsWriteRefusesOversizeInsteadOfTruncating: handleFsWrite used to cut the
// body at its limit and report 201 with the SHORT length — a corrupt file the
// caller had no signal about.
func TestFsWriteRefusesOversizeInsteadOfTruncating(t *testing.T) {
	e := newAttackEnv(t)
	e.st.PutTemplate(t.Context(), &store.Template{
		ID: "tpl_bodylimit01", ProjectID: "prj_1", Name: "b", MemMiB: 512, VCPUs: 1, CreatedAt: timeNow(),
	})
	code, body := e.do("POST", "/v1/sandboxes", `{"template_id":"tpl_bodylimit01"}`, e.apiKey, true)
	if code != 201 && code != 202 {
		t.Fatalf("create: %d %s", code, body)
	}
	sbID := extractJSON(body, "id")
	waitRunningAttack(e, sbID)

	orig := maxRequestBody
	maxRequestBody = 4096
	defer func() { maxRequestBody = orig }()

	payload := strings.Repeat("A", int(maxRequestBody)+1)
	code, resp := e.do("PUT", fmt.Sprintf("/v1/sandboxes/%s/fs/tmp/over.bin", sbID), payload, e.apiKey, false)
	if code != 413 {
		t.Fatalf("oversize write returned %d (%s); want 413 — a 2xx here means the file was silently truncated", code, resp)
	}
}

// TestBodySpoolIsShared: slow uploads of one organisation must neither fill the
// disk nor take the room of the others.
func TestBodySpoolIsShared(t *testing.T) {
	dir := t.TempDir()
	sp := &bodySpool{dir: func() string { return dir }, mem: sharedBudget(1 << 20), disk: sharedBudget(16 << 20)}
	send := func(org string, size int) (*spooledBody, error) {
		return sp.receive(org, bytes.NewReader(make([]byte, size)), maxRequestBody)
	}
	a, err := send("org_a", 3<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := send("org_a", 3<<20); !errors.Is(err, errSpoolFull) {
		t.Fatalf("over the organisation's share: %v", err)
	}
	b, err := send("org_b", 3<<20)
	if err != nil {
		t.Fatalf("another organisation was refused: %v", err)
	}
	// Small bodies count too: with no room in memory they go to disk.
	sp.mem = &byteBudget{max: 10}
	small, err := send("org_b", 1000)
	if err != nil || small.file == nil {
		t.Fatalf("%+v %v", small, err)
	}
	for _, x := range []*spooledBody{a, b, small} {
		x.Close()
	}
	if sp.mem.used != 0 || sp.disk.used != 0 {
		t.Fatalf("%d + %d bytes never released", sp.mem.used, sp.disk.used)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("files left: %v", left)
	}

	sp.minFree = 1 << 62
	if _, err := send("org_b", 3<<20); !errors.Is(err, errDiskLow) {
		t.Fatalf("full disk: %v", err)
	}
}

// TestBodyLimitsBeforeSpooling: only a file may be large, and only one for a
// sandbox that the caller may use.
func TestBodyLimitsBeforeSpooling(t *testing.T) {
	e := newAttackEnv(t)
	sb := e.sandbox("")
	big := strings.Repeat("x", maxJSONBody+1)
	e.srv.bodies.disk = &byteBudget{max: maxJSONBody} // spooling big whole would give 503

	wantStatus(t, e.call("POST", "/v1/sandboxes/"+sb+"/exec", big, e.apiKey, nil), 413, "body_too_large")
	wantStatus(t, e.call("PUT", "/v1/sandboxes/sb_doesnotexist/fs/f", big, e.apiKey, nil), 404, "not_found")
	wantStatus(t, e.call("PUT", "/v1/sandboxes/"+sb+"/fs/f", big, e.apiKey, nil), 503, "busy")
	e.srv.bodies.minFree = 1 << 62
	wantStatus(t, e.call("PUT", "/v1/sandboxes/"+sb+"/fs/f", big, e.apiKey, nil), 503, "unavailable")
	if used := e.srv.bodies.disk.used + e.srv.bodies.mem.used; used != 0 {
		t.Fatalf("%d bytes never released", used)
	}
}
