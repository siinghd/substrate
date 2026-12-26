package netns

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const (
	// commandTimeout bounds every ip/nft/tc/iptables call. Without it one hung
	// command stalled every later create on the node for good.
	commandTimeout = 10 * time.Second
	maxStderr      = 1024
)

// Runner executes system commands; swapped for a recorder in tests and
// dry-run mode so unprivileged hosts can run the full stack. stdin is empty
// for commands that take no input.
type Runner interface {
	Run(ctx context.Context, stdin, name string, args ...string) ([]byte, error)
}

// commandError keeps stderr apart from the message so callers can tell "it was
// already gone" from a real failure without matching on their own arguments.
type commandError struct {
	command string
	stderr  string
	err     error
}

func (e *commandError) Error() string {
	if e.stderr == "" {
		return fmt.Sprintf("%s: %v", e.command, e.err)
	}
	return fmt.Sprintf("%s: %v: %s", e.command, e.err, e.stderr)
}

func (e *commandError) Unwrap() error { return e.err }

type execRunner struct{ timeout time.Duration }

func (r execRunner) Run(ctx context.Context, stdin, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	// isNotFound matches message text, so pin the language.
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	// A grandchild (ip netns exec) can hold the pipes open after the kill.
	cmd.WaitDelay = time.Second
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.Bytes(), nil
	}
	if ctx.Err() != nil {
		// "signal: killed" alone does not say why it was killed.
		err = errors.Join(ctx.Err(), err)
	}
	msg := strings.TrimSpace(stderr.String())
	if len(msg) > maxStderr {
		msg = msg[:maxStderr] + "..."
	}
	return nil, &commandError{command: strings.Join(append([]string{name}, args...), " "), stderr: msg, err: err}
}

// isNotFound reports whether a delete failed only because the object was
// already gone, which is success for a teardown.
func isNotFound(err error) bool {
	var ce *commandError
	if !errors.As(err, &ce) {
		return false
	}
	return strings.Contains(ce.stderr, "Cannot find device") ||
		strings.Contains(ce.stderr, "does not exist") ||
		strings.Contains(ce.stderr, "No such file or directory")
}
