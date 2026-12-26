package substrate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

const (
	// Server chunks are 32 KiB; anything near this size is not our protocol.
	maxEventBytes = 8 << 20
	// Connections in a row that fail before the server accepts the stream.
	maxConnectFailures = 10
	// The server reads at most 1 MiB of stdin per request and ignores the rest.
	stdinChunk = 1 << 20
)

// ErrStreamProtocol means the exec stream was not understood.
var ErrStreamProtocol = errors.New("substrate: exec stream not understood")

// ExecOptions configures Run and StartExec.
type ExecOptions struct {
	Cwd string
	Env map[string]string
	TTY bool
	// IdempotencyKey makes the start repeatable across processes.
	IdempotencyKey string

	// The fields below apply to Run and Wait only.

	// Stdin is copied to the process and then closed. When it is nil the
	// process's stdin stays open, so a command that reads to end of input
	// does not finish. Run may return before a blocked Read on it does.
	Stdin io.Reader
	// Timeout kills the process and returns an *ExecTimeoutError. Zero means
	// that only ctx limits the run.
	Timeout time.Duration
	// LeaveRunning keeps the process alive when Timeout passes.
	LeaveRunning bool
	// OnOutput receives raw output as it arrives. An error from it ends Run.
	OnOutput func([]byte) error
	// DiscardOutput leaves ExecResult.Output empty; use it with OnOutput for
	// output too large to hold in memory.
	DiscardOutput bool
}

// ExecResult is the outcome of an exec. stdout and stderr arrive as one stream.
type ExecResult struct {
	ExecID   string
	ExitCode int
	State    string // "exited", "killed" or "failed"
	Output   string // exactly the bytes the process wrote
}

// OK reports whether the process exited by itself with code 0.
func (r *ExecResult) OK() bool { return r.ExitCode == 0 && r.State == "exited" }

// ExecInfo is the server's record of an exec.
type ExecInfo struct {
	ID         string     `json:"id"`
	SandboxID  string     `json:"sandbox_id"`
	Argv       []string   `json:"argv"`
	State      string     `json:"state"`
	ExitCode   int        `json:"exit_code"`
	CreatedAt  time.Time  `json:"created_at"`
	FinishedAt *time.Time `json:"finished_at,omitempty"`
}

// ExecTimeoutError means an exec outlived ExecOptions.Timeout.
type ExecTimeoutError struct {
	ExecID  string
	Timeout time.Duration
	Output  string // what arrived so far
	Offset  int64  // where Exec.Stream would resume
	Killed  bool   // whether the kill request was accepted
}

func (e *ExecTimeoutError) Error() string {
	fate := "may still be running"
	if e.Killed {
		fate = "was killed"
	}
	return fmt.Sprintf("exec %s did not finish within %s and %s", e.ExecID, e.Timeout, fate)
}

func (e *ExecTimeoutError) Is(target error) bool { return target == ErrTimeout }

// Exec is a process started in a sandbox. It keeps running if you stop reading.
type Exec struct {
	ID string
	c  *Client
}

// ExecByID returns a handle to an exec that was started earlier.
func (c *Client) ExecByID(id string) *Exec { return &Exec{ID: id, c: c} }

// StartExec starts a process and returns at once with a handle to it.
func (c *Client) StartExec(ctx context.Context, sandboxID string, argv []string, o ExecOptions) (*Exec, error) {
	id, err := EscapeID(sandboxID)
	if err != nil {
		return nil, err
	}
	body := map[string]any{"argv": argv}
	if o.Cwd != "" {
		body["cwd"] = o.Cwd
	}
	if len(o.Env) > 0 {
		body["env"] = o.Env
	}
	if o.TTY {
		body["tty"] = true
	}
	var started struct {
		ExecID string `json:"exec_id"`
	}
	err = c.doJSON(ctx, call{method: "POST", path: "/v1/sandboxes/" + id + "/exec", body: body,
		idempotencyKey: o.IdempotencyKey}, &started)
	if err != nil {
		return nil, err
	}
	if started.ExecID == "" {
		return nil, fmt.Errorf("%w: the server sent no exec_id", ErrConnection)
	}
	return c.ExecByID(started.ExecID), nil
}

// Run runs a command to completion. When it fails after the process started,
// the returned result is not nil and holds the exec id and the output so far.
func (c *Client) Run(ctx context.Context, sandboxID string, argv []string, o ExecOptions) (*ExecResult, error) {
	e, err := c.StartExec(ctx, sandboxID, argv, o)
	if err != nil {
		return nil, err
	}
	return e.Wait(ctx, o)
}

// Exec runs a command to completion, streaming output through onOutput if set.
// It gives up and kills the command after 10 minutes; use Run to choose.
func (c *Client) Exec(ctx context.Context, sandboxID string, argv []string, env map[string]string, onOutput func(string)) (*ExecResult, error) {
	o := ExecOptions{Env: env, Timeout: 10 * time.Minute}
	if onOutput != nil {
		o.OnOutput = func(b []byte) error { onOutput(string(b)); return nil }
	}
	return c.Run(ctx, sandboxID, argv, o)
}

// Wait follows the process until it ends, applying the fields of o that are
// marked as applying to Run and Wait. The result is not nil even when it fails.
func (e *Exec) Wait(ctx context.Context, o ExecOptions) (*ExecResult, error) {
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	streamCtx := context.Context(runCtx)
	if o.Timeout > 0 {
		var stop context.CancelFunc
		streamCtx, stop = context.WithTimeout(runCtx, o.Timeout)
		defer stop()
	}
	if o.Stdin != nil {
		// Concurrently: the process may write before it has read everything.
		go func() {
			if err := e.copyStdin(streamCtx, o.Stdin); err != nil && streamCtx.Err() == nil {
				cancel(fmt.Errorf("stdin: %w", err))
			}
		}()
	}

	var output bytes.Buffer
	s := execStream{c: e.c, execID: e.ID}
	err := s.run(streamCtx, func(chunk []byte) error {
		if !o.DiscardOutput {
			output.Write(chunk)
		}
		if o.OnOutput != nil {
			return o.OnOutput(chunk)
		}
		return nil
	})
	res := &ExecResult{ExecID: e.ID, ExitCode: -1, State: "running", Output: output.String()}
	if err != nil {
		if ctx.Err() == nil && runCtx.Err() != nil {
			return res, context.Cause(runCtx) // stdin failed
		}
		if ctx.Err() == nil && streamCtx.Err() != nil {
			te := &ExecTimeoutError{ExecID: e.ID, Timeout: o.Timeout, Output: res.Output, Offset: s.offset}
			if !o.LeaveRunning {
				te.Killed = e.Kill(ctx) == nil
			}
			return res, te
		}
		return res, err
	}
	res.State = s.exit.State
	if s.exit.ExitCode != nil {
		res.ExitCode = *s.exit.ExitCode
	} else {
		info, err := e.Status(ctx)
		if err != nil {
			return res, err
		}
		res.ExitCode = info.ExitCode
	}
	if res.State == "" {
		res.State = "exited"
	}
	return res, nil
}

// Stream passes raw output to fn from a byte offset until the process ends.
// It returns the offset reached, which is valid for resuming after an error.
func (e *Exec) Stream(ctx context.Context, offset int64, fn func([]byte) error) (int64, error) {
	s := execStream{c: e.c, execID: e.ID, offset: offset}
	err := s.run(ctx, fn)
	return s.offset, err
}

func (e *Exec) path(suffix string) (string, error) {
	id, err := EscapeID(e.ID)
	return "/v1/execs/" + id + suffix, err
}

// Status asks for the current state and exit code.
func (e *Exec) Status(ctx context.Context) (*ExecInfo, error) {
	path, err := e.path("")
	if err != nil {
		return nil, err
	}
	var info ExecInfo
	if err := e.c.doJSON(ctx, call{method: "GET", path: path}, &info); err != nil {
		return nil, err
	}
	return &info, nil
}

// Kill sends SIGKILL. Killing an exec that already finished is not an error.
func (e *Exec) Kill(ctx context.Context) error {
	path, err := e.path("")
	if err != nil {
		return err
	}
	_, err = e.c.do(ctx, call{method: "DELETE", path: path})
	if hasCode(err, "exec_finished") {
		return nil
	}
	return err
}

// WriteStdin writes to stdin; closeAfter then signals end of input.
func (e *Exec) WriteStdin(ctx context.Context, data []byte, closeAfter bool) error {
	for {
		n := min(len(data), stdinChunk)
		last := n == len(data)
		if n > 0 || closeAfter {
			if err := e.postStdin(ctx, data[:n], closeAfter && last); err != nil {
				return err
			}
		}
		if last {
			return nil
		}
		data = data[n:]
	}
}

func (e *Exec) postStdin(ctx context.Context, data []byte, closeAfter bool) error {
	suffix := "/stdin"
	if closeAfter {
		suffix += "?close=1"
	}
	path, err := e.path(suffix)
	if err != nil {
		return err
	}
	if data == nil {
		data = []byte{}
	}
	_, err = e.c.do(ctx, call{method: "POST", path: path, raw: data})
	return err
}

func (e *Exec) copyStdin(ctx context.Context, r io.Reader) error {
	buf := make([]byte, stdinChunk)
	for {
		n, readErr := r.Read(buf)
		if readErr != nil && readErr != io.EOF {
			return readErr
		}
		eof := readErr == io.EOF
		if n > 0 || eof {
			err := e.postStdin(ctx, buf[:n], eof)
			if hasCode(err, "exec_finished", "stdin_closed") {
				// The process ended, or closed its stdin, without reading it
				// all. That is its choice (think `head -1`), not a failure.
				return nil
			}
			if err != nil {
				return err
			}
		}
		if eof {
			return nil
		}
	}
}

// ---- stream ----

type exitEvent struct {
	ExitCode *int   `json:"exit_code"`
	State    string `json:"state"`
}

// execStream follows one exec's output across reconnects.
//
// An event counts only once its terminating blank line has arrived. The offset
// moves at that moment and never earlier, so a connection cut anywhere inside
// an event loses nothing and repeats nothing.
type execStream struct {
	c      *Client
	execID string
	offset int64
	exit   *exitEvent
}

func (s *execStream) run(ctx context.Context, fn func([]byte) error) error {
	id, err := EscapeID(s.execID)
	if err != nil {
		return err
	}
	failures := 0
	for {
		before := s.offset
		accepted, err := s.connect(ctx, id, fn)
		if s.exit != nil && err == nil {
			return nil
		}
		if cb, ok := err.(callbackError); ok {
			return cb.err
		}
		if ctx.Err() != nil {
			return fmt.Errorf("exec %s: %w", s.execID, ctx.Err())
		}
		if accepted {
			failures = 0
		} else {
			failures++
		}
		delay := s.c.backoff(max(failures, 1))
		if err != nil {
			// Silence and dropped connections are normal for a long command;
			// anything else is final.
			var retry bool
			if delay, retry = s.c.retryDelay(err, max(failures, 1), true); !retry || failures >= maxConnectFailures {
				return fmt.Errorf("exec %s: %w", s.execID, err)
			}
		}
		if s.offset > before {
			continue
		}
		if err := sleep(ctx, delay); err != nil {
			return fmt.Errorf("exec %s: %w", s.execID, err)
		}
	}
}

// callbackError marks an error from the caller's own function, which must
// never be mistaken for a network failure and retried.
type callbackError struct{ err error }

func (e callbackError) Error() string { return e.err.Error() }

// connect reads one connection until it ends. accepted reports whether the
// server agreed to stream at all.
func (s *execStream) connect(ctx context.Context, id string, fn func([]byte) error) (accepted bool, err error) {
	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	silence := s.c.timeout()
	watchdog := time.AfterFunc(silence, cancel)
	defer watchdog.Stop()

	path := fmt.Sprintf("/v1/execs/%s/stream?offset=%d&encoding=base64", id, s.offset)
	resp, err := s.c.open(reqCtx, "GET", path, nil, http.Header{"Accept": {"text/event-stream"}})
	if err != nil {
		return false, transportError(ctx, reqCtx, "exec stream", err)
	}
	defer resp.Body.Close()
	var parser eventParser
	buf := make([]byte, 64<<10)
	for {
		watchdog.Reset(silence)
		n, readErr := resp.Body.Read(buf)
		watchdog.Stop() // the caller's function may take as long as it likes
		err := parser.feed(buf[:n], func(ev event) error { return s.handle(ev, fn) })
		if err != nil || s.exit != nil {
			return true, err
		}
		if readErr == io.EOF {
			return true, nil
		}
		if readErr != nil {
			return true, transportError(ctx, reqCtx, "exec stream", readErr)
		}
	}
}

func (s *execStream) handle(ev event, fn func([]byte) error) error {
	switch ev.name {
	case "output.b64", "output":
		raw := ev.data
		if ev.name == "output.b64" {
			raw = make([]byte, base64.StdEncoding.DecodedLen(len(ev.data)))
			n, err := base64.StdEncoding.Decode(raw, ev.data)
			if err != nil {
				return fmt.Errorf("%w: %w", ErrStreamProtocol, err)
			}
			raw = raw[:n]
		} else {
			// Servers without encoding=base64. Their escaping is ambiguous for
			// a literal backslash-n, which is why it was replaced.
			raw = bytes.ReplaceAll(raw, []byte(`\n`), []byte("\n"))
			raw = bytes.ReplaceAll(raw, []byte(`\r`), []byte("\r"))
		}
		if len(raw) > 0 && fn != nil {
			if err := fn(raw); err != nil {
				return callbackError{err}
			}
		}
		if id, err := strconv.ParseInt(ev.id, 10, 64); err == nil {
			s.offset = id
		} else {
			s.offset += int64(len(raw))
		}
	case "exit":
		var exit exitEvent
		if json.Unmarshal(ev.data, &exit) != nil {
			exit = exitEvent{} // the caller asks for the status instead
		}
		s.exit = &exit
	case "error":
		return fmt.Errorf("%w: %s", ErrStreamProtocol, ev.data)
	}
	// "timeout" means the server recycled a long stream: it closes the
	// connection and run reconnects. Unknown events are ignored.
	return nil
}

type event struct {
	name string
	data []byte
	id   string
}

// eventParser is an incremental server-sent-events parser.
type eventParser struct {
	line    []byte // unfinished line
	cur     event
	hasData bool
	size    int
}

func (p *eventParser) feed(chunk []byte, fn func(event) error) error {
	for {
		end := bytes.IndexByte(chunk, '\n')
		if end < 0 {
			p.line = append(p.line, chunk...)
			if p.size+len(p.line) > maxEventBytes {
				return fmt.Errorf("%w: event is too large", ErrStreamProtocol)
			}
			return nil
		}
		line := append(p.line, chunk[:end]...)
		chunk = chunk[end+1:]
		p.line = nil
		p.size += len(line)
		if p.size > maxEventBytes {
			return fmt.Errorf("%w: event is too large", ErrStreamProtocol)
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if len(line) > 0 {
			p.field(line)
			continue
		}
		ev, complete := p.cur, p.cur.name != "" || p.hasData
		p.cur, p.hasData, p.size = event{}, false, 0
		if complete {
			if err := fn(ev); err != nil {
				return err
			}
			if ev.name == "exit" {
				return nil
			}
		}
	}
}

func (p *eventParser) field(line []byte) {
	name, value, _ := bytes.Cut(line, []byte(":"))
	value = bytes.TrimPrefix(value, []byte(" "))
	switch string(name) {
	case "event":
		p.cur.name = string(value)
	case "id":
		p.cur.id = string(value)
	case "data":
		if p.hasData {
			p.cur.data = append(p.cur.data, '\n')
		}
		p.cur.data = append(p.cur.data, value...)
		p.hasData = true
	}
	// An empty name is a ": ping" comment; other fields are not ours.
}
