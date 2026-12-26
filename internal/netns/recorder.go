package netns

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// Recorder is a Runner that logs commands instead of executing them: dry-run
// mode lets the full stack run unprivileged and makes rule programming
// unit-testable. Each line of a batch fed on stdin (`nft -f -`) is logged as a
// command of its own, after the batch command.
type Recorder struct {
	mu   sync.Mutex
	log  []string
	fail map[string]bool
}

func NewRecorder() *Recorder {
	return &Recorder{fail: map[string]bool{}}
}

func (r *Recorder) Run(_ context.Context, stdin, name string, args ...string) ([]byte, error) {
	cmds := []string{name + " " + strings.Join(args, " ")}
	for _, line := range strings.Split(strings.TrimSpace(stdin), "\n") {
		if line != "" {
			cmds = append(cmds, name+" "+line)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// A batch is a transaction: if any line fails, none of it happened.
	for _, cmd := range cmds {
		if r.fail[cmd] {
			return nil, fmt.Errorf("injected failure: %s", cmd)
		}
	}
	r.log = append(r.log, cmds...)
	return nil, nil
}

func (r *Recorder) Commands() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.log...)
}

func (r *Recorder) FailOn(cmd string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fail[cmd] = true
}
