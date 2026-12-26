package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/substrate-sh/substrate/internal/auth"
	"github.com/substrate-sh/substrate/internal/ids"
	"github.com/substrate-sh/substrate/internal/proto"
	"github.com/substrate-sh/substrate/internal/store"
	"github.com/substrate-sh/substrate/internal/vmm"
)

const (
	// maxRunningExecs bounds what one sandbox can make this process hold: each
	// running exec costs goroutines, a pipe buffer and an open log.
	maxRunningExecs = 64
	maxStdinWrite   = 1 << 20
	maxArgvBytes    = 512 << 10

	maxEnvEntries = 256
	maxEnvBytes   = 64 << 10
)

type execReq struct {
	Argv []string          `json:"argv"`
	Cwd  string            `json:"cwd"`
	Env  map[string]string `json:"env"`
	TTY  bool              `json:"tty"`
	// Stdin false starts the command with its input already closed.
	Stdin *bool `json:"stdin"`
}

// liveExec is an exec this process is tracking. handle is nil while it starts.
type liveExec struct {
	sandboxID string
	handle    *vmm.ExecHandle
}

func (s *Server) isLiveExec(execID string) bool {
	s.execMu.Lock()
	defer s.execMu.Unlock()
	return s.execs[execID] != nil
}

// reserveExec registers an exec before it starts, so that it counts against the
// sandbox's limit and is never taken for an abandoned one.
func (s *Server) reserveExec(sandboxID, execID string) bool {
	s.execMu.Lock()
	defer s.execMu.Unlock()
	running := 0
	for _, e := range s.execs {
		if e.sandboxID == sandboxID {
			running++
		}
	}
	if running >= maxRunningExecs {
		return false
	}
	s.execs[execID] = &liveExec{sandboxID: sandboxID}
	return true
}

func (s *Server) releaseExec(execID string) {
	s.execMu.Lock()
	delete(s.execs, execID)
	s.execMu.Unlock()
}

func validateEnv(env map[string]string) *apiError {
	if len(env) > maxEnvEntries {
		return errBadRequest(fmt.Sprintf("env has more than %d entries", maxEnvEntries), "")
	}
	size := 0
	for k, v := range env {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.Contains(v, "\x00") {
			return errBadRequest(fmt.Sprintf("invalid env entry %q", k), `names must not be empty or contain "="`)
		}
		size += len(k) + len(v)
	}
	if size > maxEnvBytes {
		return errBadRequest(fmt.Sprintf("env is larger than %d bytes", maxEnvBytes), "write large values to a file")
	}
	return nil
}

func (s *Server) handleExec(w http.ResponseWriter, r *http.Request) {
	sb, ok := s.loadUsableSandbox(w, r)
	if !ok {
		return
	}
	var req execReq
	if !readJSON(w, r, &req) {
		return
	}
	if len(req.Argv) == 0 || req.Argv[0] == "" {
		writeErr(w, errBadRequest("argv required", `{"argv": ["bash", "-lc", "make test"]}`))
		return
	}
	argvSize := 0
	for _, a := range req.Argv {
		argvSize += len(a) + 1
	}
	if argvSize > maxArgvBytes {
		writeErr(w, errBadRequest(fmt.Sprintf("argv is larger than %d bytes", maxArgvBytes), "write the script to a file and run that"))
		return
	}
	if e := validateEnv(req.Env); e != nil {
		writeErr(w, e)
		return
	}

	// The idempotency record normally answers a retry. It is missing if this
	// process died after starting the command, and running the command twice
	// must not happen then either. The request hash is part of the key, so a
	// different command is never answered with this one.
	var replayKey string
	if key := r.Header.Get("Idempotency-Key"); key != "" {
		canonical, err := json.Marshal(req)
		if err != nil {
			writeErr(w, errInternal(err))
			return
		}
		replayKey = principal(r).IdempotencyKey() + ":" + sb.ID + ":" + key + ":" + hashBody(canonical)
		prior, err := s.store.GetExecByIdempotencyKey(r.Context(), replayKey)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			writeErr(w, s.storeErr(r, "exec", err))
			return
		}
		if err == nil && prior.State != "error" {
			writeJSON(w, 201, map[string]any{"exec_id": prior.ID, "state": prior.State, "replayed": true})
			return
		}
	}

	m, ok := s.liveMachine(w, r, sb)
	if !ok {
		return
	}
	ex, e := s.startExec(r.Context(), m, sb, req, replayKey)
	if e != nil {
		writeErr(w, e)
		return
	}
	writeJSON(w, 201, map[string]any{"exec_id": ex.ID, "state": ex.State})
}

func (s *Server) startExec(ctx context.Context, m vmm.Machine, sb *store.Sandbox, req execReq, replayKey string) (*store.Exec, *apiError) {
	ex := &store.Exec{
		ID: ids.Exec(), SandboxID: sb.ID, Argv: req.Argv, State: "running", TTY: req.TTY,
		IdempotencyKey: replayKey, CreatedAt: time.Now(),
	}
	if !s.reserveExec(sb.ID, ex.ID) {
		return nil, &apiError{Status: 429, Code: "too_many_execs",
			Message: fmt.Sprintf("the sandbox already has %d commands running", maxRunningExecs),
			Fix:     "wait for some to finish, or kill them with DELETE /v1/execs/{id}"}
	}
	started := false
	defer func() {
		if !started {
			s.releaseExec(ex.ID)
		}
	}()

	logFile, err := s.execLogs.create(sb.ID, ex.ID, s.isLiveExec)
	if errors.Is(err, errDiskLow) || errors.Is(err, errLogFull) {
		s.log.Warn("exec refused: no room for its output", "sandbox", sb.ID, "err", err.Error())
		return nil, &apiError{Status: 507, Code: "insufficient_storage", Message: "no room to record output: " + err.Error()}
	}
	if err != nil {
		// A distinct code turns "why do all execs fail?" into a diagnosis.
		s.log.Error("exec log unavailable", "sandbox", sb.ID, "err", err.Error())
		return nil, &apiError{Status: 500, Code: "exec_log_unavailable", Message: "the node cannot record exec output"}
	}
	discardLog := func() {
		logFile.Close()
		os.Remove(logFile.Name())
	}
	ex.LogPath = logFile.Name()
	if err := s.store.CreateExec(ctx, ex); err != nil {
		discardLog()
		s.log.Error("exec not recorded", "sandbox", sb.ID, "err", err.Error())
		return nil, errUnavailable("storage")
	}

	// Values given with the command win over those the sandbox was created with.
	env := maps.Clone(sb.Env)
	if env == nil {
		env = map[string]string{}
	}
	maps.Copy(env, req.Env)

	// The exec outlives this request: stream, stdin and DELETE /v1/execs/{id}
	// own it from here, so it must not be tied to the request's context.
	h, err := m.Exec(context.Background(), vmm.ExecSpec{Argv: req.Argv, Cwd: req.Cwd, Env: env, TTY: req.TTY})
	if err != nil {
		discardLog()
		s.log.Warn("exec did not start", "sandbox", sb.ID, "err", err.Error())
		s.persistExecEnd(ex, "error", -1)
		return nil, &apiError{Status: 500, Code: "exec_failed", Message: "the command could not be started"}
	}
	s.execMu.Lock()
	s.execs[ex.ID].handle = h
	s.execMu.Unlock()
	started = true

	view := *ex // trackExec changes ex
	// Not every tier knows about running commands, and one that takes long must
	// not have its sandbox paused as idle.
	release := s.sup.Hold(sb.ID)
	s.spawn(func() {
		defer release()
		s.trackExec(ex, h, logFile)
	})

	if req.Stdin != nil && !*req.Stdin {
		err := h.WriteStdin(nil)
		// A command that has already finished does not need its input closed.
		if err != nil && !errors.Is(err, vmm.ErrStdinClosed) && !errors.Is(err, proto.ErrStreamClosed) {
			_ = h.Signal("KILL") // it would wait for input that never ends
			return nil, stdinError(err)
		}
	}
	return &view, nil
}

// trackExec records the output and the end of one exec. Everything about its end
// goes through here, in this order: output, row, live handle, notification.
// Whoever sees the exec finished can therefore read all of its output.
func (s *Server) trackExec(ex *store.Exec, h *vmm.ExecHandle, logFile *os.File) {
	notify := func() { s.execWaits.notify(ex.ID) }
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		limit := int64(s.cfg.Limits.MaxExecLogMiB) << 20
		if limit <= 0 {
			limit = defaultExecLogBytes
		}
		room := func() error { return s.execLogs.makeRoom(ex.SandboxID, s.isLiveExec) }
		copyExecOutput(&execLogWriter{f: logFile, room: room, written: notify}, h.Stdout, limit)
	}()

	ei := <-h.ExitCh
	select {
	case <-copied:
	case <-time.After(5 * time.Second):
		h.Stdout.Close() // unblocks the copy
		<-copied
	}
	if err := logFile.Close(); err != nil {
		s.log.Warn("exec log incomplete", "exec", ex.ID, "err", err.Error())
	}
	state := "exited"
	if ei.Killed {
		state = "killed"
	}
	s.persistExecEnd(ex, state, ei.Code)
	s.releaseExec(ex.ID)
	notify()
}

const defaultExecLogBytes = 64 << 20

// persistExecEnd retries, because a row left "running" misleads every reader.
// If it still fails, settleExec corrects the row when it is next read.
func (s *Server) persistExecEnd(ex *store.Exec, state string, code int) {
	now := time.Now()
	ex.State, ex.ExitCode, ex.FinishedAt = state, code, &now
	var err error
	for attempt := range 4 {
		time.Sleep(time.Duration(attempt) * 250 * time.Millisecond)
		ctx, cancel := contextWithTimeout(10 * time.Second)
		err = s.store.UpdateExec(ctx, ex)
		cancel()
		if err == nil {
			return
		}
	}
	s.log.Error("exec end not recorded", "exec", ex.ID, "state", state, "code", code, "err", err.Error())
}

// settleExec returns the current row. A row that says "running" although nothing
// tracks the exec was left by a crash of this process, and the command died with
// its connection; it is marked failed so that readers do not wait for ever.
func (s *Server) settleExec(ctx context.Context, ex *store.Exec) (*store.Exec, error) {
	if ex.State != "running" || s.isLiveExec(ex.ID) {
		return ex, nil
	}
	// It may have finished since the row was read.
	fresh, err := s.store.GetExec(ctx, ex.ID)
	if err != nil || fresh.State != "running" {
		return fresh, err
	}
	now := time.Now()
	fresh.State, fresh.ExitCode, fresh.FinishedAt = "error", -1, &now
	return fresh, s.store.UpdateExec(ctx, fresh)
}

func (s *Server) loadExec(w http.ResponseWriter, r *http.Request) (*store.Exec, bool) {
	id := r.PathValue("id")
	ex, err := s.store.GetExec(r.Context(), id)
	if err != nil {
		writeErr(w, s.storeErr(r, "exec "+id, err))
		return nil, false
	}
	// An exec belongs to its sandbox's tenant.
	sb, err := s.store.GetSandbox(r.Context(), ex.SandboxID)
	if err != nil {
		writeErr(w, s.storeErr(r, "exec "+id, err))
		return nil, false
	}
	if e := authorizeSandboxRecord(principal(r), sb); e != nil {
		if e.Status == 404 {
			e = errNotFound("exec " + id) // name what was asked for, not the sandbox
		}
		writeErr(w, e)
		return nil, false
	}
	return ex, true
}

func (s *Server) handleGetExec(w http.ResponseWriter, r *http.Request) {
	ex, ok := s.loadExec(w, r)
	if !ok {
		return
	}
	ex, err := s.settleExec(r.Context(), ex)
	if err != nil {
		writeErr(w, s.storeErr(r, "exec", err))
		return
	}
	v := map[string]any{
		"id": ex.ID, "sandbox_id": ex.SandboxID, "argv": ex.Argv,
		"state": ex.State, "exit_code": ex.ExitCode, "created_at": ex.CreatedAt,
	}
	if ex.FinishedAt != nil {
		v["finished_at"] = *ex.FinishedAt
	}
	writeJSON(w, 200, v)
}

func (s *Server) loadLiveExec(w http.ResponseWriter, r *http.Request) (*store.Exec, *vmm.ExecHandle, bool) {
	ex, ok := s.loadExec(w, r)
	if !ok {
		return nil, nil, false
	}
	s.execMu.Lock()
	var h *vmm.ExecHandle
	if live := s.execs[ex.ID]; live != nil {
		h = live.handle
	}
	s.execMu.Unlock()
	if h == nil {
		writeErr(w, errExecFinished())
		return nil, nil, false
	}
	return ex, h, true
}

func errExecFinished() *apiError {
	return &apiError{Status: 409, Code: "exec_finished",
		Message: "exec already finished; output is available via GET /v1/execs/{id}/stream"}
}

// handleExecStdin writes the body to the command's input, and with ?close=1 then
// ends the input.
func (s *Server) handleExecStdin(w http.ResponseWriter, r *http.Request) {
	ex, h, ok := s.loadLiveExec(w, r)
	if !ok {
		return
	}
	closeAfter := false
	switch r.URL.Query().Get("close") {
	case "", "0", "false":
	case "1", "true":
		closeAfter = true
	default:
		writeErr(w, errBadRequest("close must be 1 or 0", ""))
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxStdinWrite+1))
	if err != nil {
		writeErr(w, errBadRequest("unreadable body", ""))
		return
	}
	if len(body) > maxStdinWrite {
		writeErr(w, stdinError(vmm.ErrStdinTooLarge))
		return
	}
	s.touch(r.Context(), ex.SandboxID)
	if len(body) > 0 {
		if err := h.WriteStdin(body); err != nil {
			writeStdinError(w, err)
			return
		}
	}
	if closeAfter {
		if err := h.WriteStdin(nil); err != nil {
			writeStdinError(w, err)
			return
		}
	}
	writeJSON(w, 200, map[string]any{"written": len(body), "closed": closeAfter})
}

func writeStdinError(w http.ResponseWriter, err error) {
	if errors.Is(err, vmm.ErrStdinFull) {
		w.Header().Set("Retry-After", "1")
	}
	writeErr(w, stdinError(err))
}

func stdinError(err error) *apiError {
	switch {
	case errors.Is(err, vmm.ErrStdinFull):
		return &apiError{Status: 429, Code: "stdin_full",
			Message: "the command has not read its earlier input yet", Fix: "retry shortly"}
	case errors.Is(err, vmm.ErrStdinTooLarge):
		return &apiError{Status: 413, Code: "body_too_large",
			Message: fmt.Sprintf("one stdin write is limited to %d bytes", maxStdinWrite), Fix: "send the input in several writes"}
	case errors.Is(err, vmm.ErrUnsupported):
		return &apiError{Status: 409, Code: "stdin_close_unsupported",
			Message: "the agent in this sandbox cannot close a command's input", Fix: "create a new sandbox"}
	}
	return &apiError{Status: 409, Code: "stdin_closed", Message: "the command's input is closed"}
}

func (s *Server) handleExecKill(w http.ResponseWriter, r *http.Request) {
	ex, h, ok := s.loadLiveExec(w, r)
	if !ok {
		return
	}
	// A failed signal must not look like a successful kill: the client would
	// stop polling while the process keeps running.
	if err := h.Signal("KILL"); err != nil {
		if errors.Is(err, proto.ErrStreamClosed) {
			writeErr(w, errExecFinished())
			return
		}
		s.log.Warn("exec kill failed", "exec", ex.ID, "err", err.Error())
		writeErr(w, &apiError{Status: 409, Code: "kill_failed", Message: "the signal could not be delivered; retry"})
		return
	}
	writeJSON(w, 202, map[string]any{"id": ex.ID, "state": "killing"})
}

// ---- output stream ----

// Vars so that tests need not wait.
var (
	streamPingEvery    = 15 * time.Second
	streamMaxDuration  = 30 * time.Minute
	streamWriteTimeout = 30 * time.Second
)

// How many output streams one credential may have open. A sandbox token is held
// by an end user, an API key by a backend that serves many of them.
var maxStreamsPerToken, maxStreamsPerKey = 128, 2048

type streamOptions struct {
	offset int64
	base64 bool
	follow bool
}

func parseStreamOptions(r *http.Request) (streamOptions, *apiError) {
	q := r.URL.Query()
	o := streamOptions{follow: true}
	switch q.Get("encoding") {
	case "":
	case "base64":
		o.base64 = true
	default:
		return o, errBadRequest("unknown encoding", "use base64, or omit it")
	}
	switch q.Get("follow") {
	case "", "true", "1":
	case "false", "0":
		o.follow = false
	default:
		return o, errBadRequest("follow must be true or false", "")
	}
	// A reconnecting EventSource repeats the original URL and reports its
	// position only in the header, so the header wins.
	name, v := "Last-Event-ID", r.Header.Get("Last-Event-ID")
	if v == "" {
		name, v = "offset", q.Get("offset")
	}
	var e *apiError
	o.offset, e = parseNonNegative(name, v, 0)
	return o, e
}

// handleExecStream serves output as server-sent events. The id of an output
// event is the raw offset after its chunk, so a client resumes exactly there.
func (s *Server) handleExecStream(w http.ResponseWriter, r *http.Request) {
	ex, ok := s.loadExec(w, r)
	if !ok {
		return
	}
	opts, e := parseStreamOptions(r)
	if e != nil {
		writeErr(w, e)
		return
	}
	p := principal(r)
	limit := maxStreamsPerKey
	if p.Kind == auth.KindSandbox {
		limit = maxStreamsPerToken
	}
	// Streams stay open for long, so the rate limit does not bound how many
	// there are.
	if !s.streams.Acquire(p.Key(), limit) {
		writeErr(w, &apiError{Status: 429, Code: "too_many_streams",
			Message: fmt.Sprintf("this credential already has %d output streams open", limit),
			Fix:     "close streams you no longer read"})
		return
	}
	defer s.streams.Release(p.Key())
	logFile, err := os.Open(ex.LogPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.log.Error("exec log unreadable", "exec", ex.ID, "err", err.Error())
		}
		writeErr(w, &apiError{Status: 410, Code: "output_gone", Message: "the output of this exec is no longer stored",
			Fix: "the exit code is still available via GET /v1/execs/{id}"})
		return
	}
	defer logFile.Close()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(200)
	out := &sseWriter{w: w, rc: http.NewResponseController(w)}
	defer out.done()
	_ = out.rc.Flush()

	// Subscribed before the first look, so nothing that happens after it is missed.
	wake, unsubscribe := s.execWaits.subscribe(ex.ID)
	defer unsubscribe()
	ping := time.NewTicker(streamPingEvery)
	defer ping.Stop()
	deadline := time.NewTimer(streamMaxDuration)
	defer deadline.Stop()

	offset := opts.offset
	for {
		// Asked BEFORE reading the log: an exec that is no longer live has all
		// its output in the log already, so the read below is complete.
		live := s.isLiveExec(ex.ID)
		if offset, err = out.output(logFile, offset, opts.base64); err != nil {
			return
		}
		if !live {
			ex, err = s.settleExec(r.Context(), ex)
			if err != nil {
				s.log.Error("exec state unavailable", "path", r.URL.Path, "err", err.Error())
				return // no exit event: the client reconnects and asks again
			}
			if ex.State != "running" {
				_ = out.exit(ex, offset)
				return
			}
		}
		if !opts.follow {
			return
		}
		select {
		case <-r.Context().Done():
			return
		case <-wake:
		case <-ping.C:
			// Somebody is watching, so the sandbox is in use.
			s.touch(r.Context(), ex.SandboxID)
			if s.tokenRevoked(r.Context(), principal(r)) {
				return
			}
			if out.send(": ping\n\n") != nil {
				return
			}
		case <-deadline.C:
			_ = out.send("event: timeout\ndata: {}\n\n")
			return
		}
	}
}

// sseWriter sends whole events and gives up on a client that stopped reading.
type sseWriter struct {
	w  io.Writer
	rc *http.ResponseController
}

func (o *sseWriter) send(event string) error {
	// Writers that do not support deadlines have none.
	_ = o.rc.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
	if _, err := io.WriteString(o.w, event); err != nil {
		return err
	}
	if err := o.rc.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	return nil
}

func (o *sseWriter) done() { _ = o.rc.SetWriteDeadline(time.Time{}) }

// output sends the log from offset to its current end and returns the new offset.
func (o *sseWriter) output(log io.ReaderAt, offset int64, asBase64 bool) (int64, error) {
	buf := make([]byte, 32<<10)
	for {
		n, rerr := log.ReadAt(buf, offset)
		if n > 0 {
			offset += int64(n)
			event, data := "output", ""
			if asBase64 {
				event, data = "output.b64", base64.StdEncoding.EncodeToString(buf[:n])
			} else {
				data = sseEscape(buf[:n])
			}
			if err := o.send(fmt.Sprintf("id: %d\nevent: %s\ndata: %s\n\n", offset, event, data)); err != nil {
				return offset, err
			}
		}
		if rerr == io.EOF {
			return offset, nil
		}
		if rerr != nil {
			return offset, rerr
		}
	}
}

func (o *sseWriter) exit(ex *store.Exec, offset int64) error {
	state := ex.State
	if state == "error" {
		state = "failed"
	}
	data, err := json.Marshal(struct {
		ExitCode int    `json:"exit_code"`
		State    string `json:"state"`
	}{ex.ExitCode, state})
	if err != nil {
		return err
	}
	return o.send(fmt.Sprintf("id: %d\nevent: exit\ndata: %s\n\n", offset, data))
}

// sseEscape is the original encoding, kept for old clients. It cannot be
// reversed when the output itself contains a backslash followed by n or r; new
// clients ask for base64.
func sseEscape(b []byte) string {
	out := make([]byte, 0, len(b))
	for _, c := range b {
		switch c {
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		default:
			out = append(out, c)
		}
	}
	return string(out)
}
