package gateway

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Requests that never end must not add up to every connection the gateway has.
func TestOpenRequestsAreBoundedPerVisitorAndSandbox(t *testing.T) {
	entered, finish := make(chan struct{}), make(chan struct{})
	guest := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hang" {
			entered <- struct{}{}
			<-finish
		}
	}))
	defer guest.Close()
	const busy, other = "sb_busy000000001", "sb_other00000001"
	routes := map[string]*Route{}
	for _, id := range []string{busy, other} {
		routes[id+":80"] = &Route{SandboxID: id, Port: 80, Target: hostOf(guest), Public: true, State: stateRunning}
	}
	g := New(mapResolver{routes: routes}, "run.localhost", "", "")
	get := func(id, visitor, path string) int {
		r := httptest.NewRequest("GET", "http://80-"+id+".run.localhost"+path, nil)
		r.RemoteAddr = visitor + ":1"
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w.Code
	}

	const visitors = maxOpenPerSandbox / maxOpenPerVisitor
	ended := make(chan int)
	for i := range maxOpenPerSandbox {
		go func() { ended <- get(busy, fmt.Sprintf("192.0.2.%d", i%visitors), "/hang") }()
	}
	for range maxOpenPerSandbox {
		<-entered
	}
	if code := get(other, "192.0.2.0", "/"); code != http.StatusTooManyRequests {
		t.Errorf("a visitor at its limit: %d", code)
	}
	if code := get(busy, "198.51.100.1", "/"); code != http.StatusServiceUnavailable {
		t.Errorf("a sandbox at its limit: %d", code)
	}
	if code := get(other, "198.51.100.1", "/"); code != http.StatusOK {
		t.Errorf("somebody else's preview: %d", code)
	}
	close(finish)
	for range maxOpenPerSandbox {
		if code := <-ended; code != http.StatusOK {
			t.Fatalf("an accepted request ended with %d", code)
		}
	}
	if code := get(busy, "192.0.2.0", "/"); code != http.StatusOK {
		t.Errorf("after the others ended: %d", code)
	}
}
