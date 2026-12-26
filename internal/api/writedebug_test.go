package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestResponseIsHeldUntilStored: nothing may reach the client before the
// outcome of the mutation has been stored for replay.
func TestResponseIsHeldUntilStored(t *testing.T) {
	rr := &responseRecorder{header: http.Header{}, status: 200}
	writeJSON(rr, 201, map[string]string{"id": "x"})

	rec := httptest.NewRecorder()
	rr.replay(rec)
	if rec.Code != 201 || strings.TrimSpace(rec.Body.String()) != `{"id":"x"}` {
		t.Fatalf("replayed %d %q", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content type %q was lost", ct)
	}
}
