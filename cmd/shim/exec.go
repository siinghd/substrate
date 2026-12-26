package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/substrate-sh/substrate/internal/proto"
)

const (
	codeBadRequest  = 125
	codeSpawnFailed = 126
)

// proc is a started exec: the leader of its own session and process group.
type proc struct {
	pid int

	mu     sync.Mutex
	exited bool
}

// signal reaches the whole process group. It does nothing once the leader has
// been reaped: its pid may belong to someone else by then.
func (p *proc) signal(sig syscall.Signal) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.exited {
		_ = syscall.Kill(-p.pid, sig)
	}
}

func (p *proc) markExited() {
	p.mu.Lock()
	p.exited = true
	p.mu.Unlock()
}

// stdio is the agent's side of an exec's file descriptors.
type stdio struct {
	in      *os.File
	tty     bool // in is the pty master, which is also the only output
	outputs map[byte]*os.File
}

func (c *agentConn) exec(stream *proto.Stream, first proto.Frame) {
	defer stream.Close()
	req, err := proto.Decode[proto.ExecRequest](first.Payload)
	if err != nil || len(req.Argv) == 0 {
		stream.SendFin(proto.OpExecExit, proto.Encode(proto.ExecExit{ExecID: req.ExecID, Code: codeBadRequest}))
		return
	}
	shimTrace("spawning id=%s argv=%v", req.ExecID, req.Argv)
	cmd, io, err := c.spawn(req)
	if err != nil {
		msg := append([]byte{proto.TagStderr}, "spawn failed: "+errText(err)+"\n"...)
		stream.SendBinary(proto.OpExecData, msg)
		stream.SendFin(proto.OpExecExit, proto.Encode(proto.ExecExit{ExecID: req.ExecID, Code: codeSpawnFailed}))
		return
	}

	p := &proc{pid: cmd.Process.Pid}
	c.mu.Lock()
	c.execs[req.ExecID] = p
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.execs, req.ExecID)
		c.mu.Unlock()
	}()

	out := newOutput(req.ExecID, stream, io.outputs)
	stdin := newStdinQueue()
	go stdin.pump(io.in, io.tty, out.report)
	go control(stream, p, stdin, io, out)

	code, killed := waitExit(cmd)
	p.markExited()
	stdin.abandon()
	interrupt(io.in) // a write only; reads of a pty go on until it is drained
	out.drain()
	shimTrace("sending-exit id=%s code=%d", req.ExecID, code)
	out.finish(proto.ExecExit{ExecID: req.ExecID, Code: code, Killed: killed})
}

// control handles what the host sends for a running exec. It never blocks on the
// process, and it goes on after stdin was closed. It ends when the stream does;
// a process still running then has nobody left to report to and is killed.
func control(stream *proto.Stream, p *proc, stdin *stdinQueue, io stdio, out *output) {
	for {
		f, err := stream.RecvControl()
		if err != nil {
			p.signal(syscall.SIGKILL)
			return
		}
		switch f.Op {
		case proto.OpExecData:
			if f.Flags&proto.FlagBinary != 0 && len(f.Payload) > 1 && !stdin.push(f.Payload[1:]) {
				stdin.abandon()
				go out.report(proto.ExecDataMeta{FD: "in", Error: "input exceeds the stdin window"})
			}
		case proto.OpExecSignal:
			if sig, err := proto.Decode[proto.ExecSignal](f.Payload); err == nil {
				p.signal(signalNum(sig.Signal))
			}
		case proto.OpExecResize:
			if sz, err := proto.Decode[proto.ExecResize](f.Payload); err == nil && io.tty {
				resizePTY(io.in, sz.Rows, sz.Cols)
			}
		}
		// A FIN on any frame ends stdin, whatever its op.
		if f.Flags&proto.FlagFin != 0 {
			stdin.closeInput()
		}
	}
}

// spawn starts the process and closes the child's ends of its stdio.
func (c *agentConn) spawn(req proto.ExecRequest) (*exec.Cmd, stdio, error) {
	dir := c.root
	if req.Cwd != "" {
		if dir = c.resolve(req.Cwd); dir == "" {
			return nil, stdio{}, errors.New("working directory escapes sandbox")
		}
	}
	env, path := execEnv(req)
	bin, err := lookPath(req.Argv[0], path)
	if err != nil {
		return nil, stdio{}, err
	}
	cmd := &exec.Cmd{Path: bin, Args: req.Argv, Dir: dir, Env: env,
		SysProcAttr: &syscall.SysProcAttr{Setsid: true}}

	var io stdio
	var child []*os.File
	if req.TTY {
		master, slave, err := openPTY(req.Rows, req.Cols)
		if err != nil {
			return nil, stdio{}, err
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
		cmd.SysProcAttr.Setctty = true // on fd 0
		child = []*os.File{slave}
		io = stdio{in: master, tty: true, outputs: map[byte]*os.File{proto.TagStdout: master}}
	} else {
		// Plain pipes, not cmd.StdoutPipe: Wait closes those, and output has to
		// be drained after the exit.
		var ends [6]*os.File
		for i := 0; i < len(ends); i += 2 {
			if ends[i], ends[i+1], err = os.Pipe(); err != nil {
				closeAll(ends[:i])
				return nil, stdio{}, err
			}
		}
		cmd.Stdin, cmd.Stdout, cmd.Stderr = ends[0], ends[3], ends[5]
		child = []*os.File{ends[0], ends[3], ends[5]}
		io = stdio{in: ends[1], outputs: map[byte]*os.File{
			proto.TagStdout: ends[2], proto.TagStderr: ends[4]}}
	}

	err = cmd.Start()
	closeAll(child)
	if err != nil {
		io.in.Close()
		for _, f := range io.outputs {
			f.Close()
		}
		return nil, stdio{}, err
	}
	return cmd, io, nil
}

func closeAll(files []*os.File) {
	for _, f := range files {
		f.Close()
	}
}

// waitExit returns the exit code, 128+n for a process killed by signal n.
func waitExit(cmd *exec.Cmd) (code int, killed bool) {
	defer forgetReaped(cmd.Process.Pid)
	err := cmd.Wait()
	if err == nil {
		return 0, false
	}
	var ws syscall.WaitStatus
	var ee *exec.ExitError
	ok := errors.As(err, &ee)
	if ok {
		ws, ok = ee.Sys().(syscall.WaitStatus)
	} else {
		// Wait came back without a status: the orphan reaper may have taken
		// this child first. Recover the real code rather than reporting -1 for
		// a process that exited normally.
		ws, ok = takeReaped(cmd.Process.Pid, 500*time.Millisecond)
	}
	switch {
	case !ok:
		return -1, false
	case ws.Signaled():
		return 128 + int(ws.Signal()), true
	default:
		return ws.ExitStatus(), false
	}
}

// After the process exits its output is drained until EOF. A background process
// it left behind can hold the pipes open for as long as it lives, so from
// drainGrace on, output that has gone quiet counts as complete, and drainLimit
// ends the wait for a background process that never goes quiet.
const (
	drainGrace = 2 * time.Second
	drainQuiet = 100 * time.Millisecond
	drainLimit = 30 * time.Second
)

// output forwards a process's output to the host.
type output struct {
	execID string
	eof    chan struct{} // closed when every output reached EOF

	busy atomic.Int32 // pumps that are sending, not waiting for the process
	last atomic.Int64 // unix nanoseconds of the last output

	mu     sync.Mutex
	stream *proto.Stream // nil once the exit was sent: nothing may follow it
}

func newOutput(execID string, stream *proto.Stream, files map[byte]*os.File) *output {
	o := &output{execID: execID, stream: stream, eof: make(chan struct{})}
	o.last.Store(time.Now().UnixNano())
	var wg sync.WaitGroup
	// One pump per descriptor: draining them in turn deadlocks when the
	// process fills the pipe that is not being read.
	for tag, f := range files {
		wg.Add(1)
		go func() {
			defer wg.Done()
			o.pump(f, tag)
		}()
	}
	go func() {
		wg.Wait()
		close(o.eof)
	}()
	return o
}

// pump runs until EOF even when the exit has been sent: a background process
// that still logs to the pipe must not be killed by SIGPIPE.
func (o *output) pump(r *os.File, tag byte) {
	defer r.Close()
	buf := make([]byte, 1+16<<10)
	buf[0] = tag
	for {
		n, err := r.Read(buf[1:])
		if n > 0 {
			o.busy.Add(1)
			o.send(func(st *proto.Stream) { st.SendBinary(proto.OpExecData, buf[:1+n]) })
			o.last.Store(time.Now().UnixNano())
			o.busy.Add(-1)
		}
		if err != nil {
			fd := "out"
			if tag == proto.TagStderr {
				fd = "err"
			}
			o.report(proto.ExecDataMeta{FD: fd, EOF: true})
			return
		}
	}
}

func (o *output) report(m proto.ExecDataMeta) {
	m.ExecID = o.execID
	o.send(func(st *proto.Stream) { st.Send(proto.OpExecData, proto.Encode(m)) })
}

func (o *output) send(f func(*proto.Stream)) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.stream != nil {
		f(o.stream)
	}
}

func (o *output) drain() {
	start := time.Now()
	select {
	case <-o.eof:
		return
	case <-time.After(drainGrace):
	}
	t := time.NewTicker(drainQuiet / 4)
	defer t.Stop()
	for time.Since(start) < drainLimit {
		if o.busy.Load() == 0 && time.Since(time.Unix(0, o.last.Load())) >= drainQuiet {
			return
		}
		select {
		case <-o.eof:
			return
		case <-t.C:
		}
	}
}

// finish sends the exit as the stream's last frame.
func (o *output) finish(exit proto.ExecExit) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.stream.SendFin(proto.OpExecExit, proto.Encode(exit))
	o.stream = nil
}

const defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// execEnv is the process's whole environment, and the PATH in it.
func execEnv(req proto.ExecRequest) (env []string, path string) {
	vars := map[string]string{"PATH": defaultPath, "HOME": "/root", "TERM": "dumb"}
	if req.TTY {
		vars["TERM"] = "xterm-256color"
	}
	for k, v := range req.Env {
		vars[k] = v
	}
	for k, v := range vars {
		env = append(env, k+"="+v)
	}
	return env, vars["PATH"]
}

// lookPath searches the PATH the process will have. exec.LookPath would search
// the agent's own.
func lookPath(name, path string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	for _, dir := range filepath.SplitList(path) {
		full := filepath.Join(dir, name)
		if fi, err := os.Stat(full); err == nil && !fi.IsDir() && unix.Access(full, unix.X_OK) == nil {
			return full, nil
		}
	}
	return "", fmt.Errorf("%s: %w", name, syscall.ENOENT)
}

var signals = map[string]syscall.Signal{
	"HUP": syscall.SIGHUP, "INT": syscall.SIGINT, "QUIT": syscall.SIGQUIT,
	"KILL": syscall.SIGKILL, "USR1": syscall.SIGUSR1, "USR2": syscall.SIGUSR2,
	"PIPE": syscall.SIGPIPE, "TERM": syscall.SIGTERM, "CONT": syscall.SIGCONT,
	"STOP": syscall.SIGSTOP,
}

// signalNum maps a name (with or without SIG) or a number to a signal, TERM if
// it knows neither. guestd's sig_num must agree; both are tested against
// internal/proto/testdata/signals.json.
func signalNum(name string) syscall.Signal {
	name = strings.TrimPrefix(strings.ToUpper(name), "SIG")
	if sig, ok := signals[name]; ok {
		return sig
	}
	if n, err := strconv.Atoi(name); err == nil && n > 0 && n <= 64 {
		return syscall.Signal(n)
	}
	return syscall.SIGTERM
}
