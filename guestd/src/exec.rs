use crate::messages::*;
use crate::protocol::*;
use crate::{pty, spawn_thread, stdin};
use std::collections::HashMap;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::os::fd::OwnedFd;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const CODE_BAD_REQUEST: i32 = 125;
const CODE_SPAWN_FAILED: i32 = 126;

/// Maps a name (with or without SIG) or a number to a signal, TERM if it knows
/// neither. The Go agent's signalNum must agree; both are tested against
/// internal/proto/testdata/signals.json.
pub fn sig_num(name: &str) -> i32 {
    let upper = name.to_uppercase();
    match upper.strip_prefix("SIG").unwrap_or(&upper) {
        "HUP" => libc::SIGHUP,
        "INT" => libc::SIGINT,
        "QUIT" => libc::SIGQUIT,
        "KILL" => libc::SIGKILL,
        "USR1" => libc::SIGUSR1,
        "USR2" => libc::SIGUSR2,
        "PIPE" => libc::SIGPIPE,
        "TERM" => libc::SIGTERM,
        "CONT" => libc::SIGCONT,
        "STOP" => libc::SIGSTOP,
        other => match other.parse::<i32>() {
            Ok(n) if (1..=64).contains(&n) => n,
            _ => libc::SIGTERM,
        },
    }
}

/// A started exec: the leader of its own session and process group.
pub struct Proc {
    pid: i32,
    exited: Mutex<bool>,
}

impl Proc {
    /// Reaches the whole process group. Does nothing once the leader has been
    /// reaped: its pid may belong to someone else by then.
    pub fn signal(&self, sig: i32) {
        let exited = self.exited.lock().unwrap();
        if !*exited {
            unsafe { libc::kill(-self.pid, sig) };
        }
    }
}

/// The running execs of one connection. They die with it, and exec ids are only
/// unique within it.
#[derive(Default)]
pub struct ExecManager {
    procs: Mutex<HashMap<String, Arc<Proc>>>,
}

impl ExecManager {
    /// The host's fallback for an exec whose own stream it has lost.
    pub fn signal(&self, sig: &ExecSignal) {
        let p = self.procs.lock().unwrap().get(&sig.exec_id).cloned();
        if let Some(p) = p {
            p.signal(sig_num(&sig.signal));
        }
    }
}

/// The agent's side of an exec's file descriptors.
struct Stdio3 {
    stdin: File,
    /// The pty master, for a tty exec.
    pty: Option<File>,
    outputs: Vec<(u8, File)>,
}

fn send_exit(stream: &Stream, exit: &ExecExit) {
    let _ = stream.send_fin(OP_EXEC_EXIT, to_json(exit));
}

fn to_json<T: serde::Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec(v).unwrap_or_default()
}

pub fn handle(mgr: &ExecManager, stream: Stream, first: Frame) {
    let req = match serde_json::from_slice::<ExecRequest>(&first.payload) {
        Ok(r) if !r.argv.is_empty() => r,
        _ => return send_exit(&stream, &ExecExit { exec_id: String::new(), code: CODE_BAD_REQUEST, killed: false }),
    };
    let exec_id = req.exec_id.clone();
    let spawn_failed = |e: std::io::Error| {
        let mut msg = vec![TAG_STDERR];
        msg.extend_from_slice(format!("spawn failed: {}\n", crate::err_text(&e)).as_bytes());
        let _ = stream.send_binary(OP_EXEC_DATA, msg);
        send_exit(&stream, &ExecExit { exec_id: exec_id.clone(), code: CODE_SPAWN_FAILED, killed: false });
    };
    let (mut child, io) = match spawn(&req) {
        Ok(v) => v,
        Err(e) => return spawn_failed(e),
    };
    let proc = Arc::new(Proc { pid: child.id() as i32, exited: Mutex::new(false) });
    mgr.procs.lock().unwrap().insert(exec_id.clone(), proc.clone());

    let out = Output::new(&exec_id, stream.clone(), io.outputs.len());
    let queue = Arc::new(stdin::Queue::default());
    let started = start_threads(&stream, &proc, &out, &queue, io);
    if started.is_err() {
        // Out of threads: without them the process would run unobserved.
        proc.signal(libc::SIGKILL);
    }

    let status = child.wait();
    *proc.exited.lock().unwrap() = true;
    mgr.procs.lock().unwrap().remove(&exec_id);
    queue.abandon();
    if let Err(e) = started {
        out.stream.lock().unwrap().take();
        return spawn_failed(e);
    }

    out.drain();
    let (code, killed) = match status {
        Ok(s) => match (s.code(), s.signal()) {
            (Some(code), _) => (code, false),
            (None, Some(sig)) => (128 + sig, true),
            (None, None) => (-1, false),
        },
        Err(_) => (-1, false),
    };
    // Taking the stream first makes the exit the last frame: a background
    // process that still writes is drained but no longer forwarded.
    out.stream.lock().unwrap().take();
    send_exit(&stream, &ExecExit { exec_id, code, killed });
    // Ends the control thread, which holds the other handle.
    stream.close();
}

fn start_threads(
    stream: &Stream,
    proc: &Arc<Proc>,
    out: &Arc<Output>,
    queue: &Arc<stdin::Queue>,
    io: Stdio3,
) -> std::io::Result<()> {
    // One pump per descriptor: draining them in turn deadlocks when the process
    // fills the pipe that is not being read.
    for (tag, file) in io.outputs {
        let out = out.clone();
        spawn_thread(move || out.pump(file, tag))?;
    }
    let tty = io.pty.is_some();
    {
        let (queue, out) = (queue.clone(), out.clone());
        let file = io.stdin;
        spawn_thread(move || queue.pump(file, tty, |m| out.report(m)))?;
    }
    let (stream, proc, out, queue) = (stream.clone(), proc.clone(), out.clone(), queue.clone());
    spawn_thread(move || control(&stream, &proc, &queue, io.pty, &out))
}

/// Handles what the host sends for a running exec. It never blocks on the
/// process, and it goes on after stdin was closed. It ends when the stream does;
/// a process still running then has nobody left to report to and is killed.
fn control(stream: &Stream, proc: &Proc, queue: &stdin::Queue, pty: Option<File>, out: &Arc<Output>) {
    while let Some(f) = stream.recv_control() {
        match f.op {
            OP_EXEC_DATA if f.has(FLAG_BINARY) && f.payload.len() > 1 => {
                if !queue.push(f.payload[1..].to_vec()) {
                    queue.abandon();
                    // From another thread: sending can block, this loop cannot.
                    let out = out.clone();
                    let _ = spawn_thread(move || {
                        out.report(stdin_meta(0, "input exceeds the stdin window"));
                    });
                }
            }
            OP_EXEC_SIGNAL => {
                if let Ok(sig) = serde_json::from_slice::<ExecSignal>(&f.payload) {
                    proc.signal(sig_num(&sig.signal));
                }
            }
            OP_EXEC_RESIZE => {
                if let (Ok(sz), Some(pty)) = (serde_json::from_slice::<ExecResize>(&f.payload), &pty) {
                    let _ = pty::resize(pty, sz.rows, sz.cols);
                }
            }
            _ => {}
        }
        // A FIN on any frame ends stdin, whatever its op.
        if f.flags & FLAG_FIN != 0 {
            queue.close_input();
        }
    }
    proc.signal(libc::SIGKILL);
}

pub fn stdin_meta(bytes: i64, error: &str) -> ExecDataMeta {
    ExecDataMeta { exec_id: String::new(), fd: "in".into(), eof: false, bytes, error: error.into() }
}

fn spawn(req: &ExecRequest) -> std::io::Result<(Child, Stdio3)> {
    let mut cmd = Command::new(&req.argv[0]);
    cmd.args(&req.argv[1..]);
    if !req.cwd.is_empty() {
        cmd.current_dir(&req.cwd);
    }
    cmd.env_clear();
    cmd.env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    cmd.env("HOME", "/root");
    cmd.env("TERM", if req.tty { "xterm-256color" } else { "dumb" });
    cmd.envs(&req.env);
    let tty = req.tty;
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 || (tty && libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0) {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    if tty {
        let (master, slave) = pty::open(req.rows, req.cols)?;
        let (stdin, output) = (master.try_clone()?, master.try_clone()?);
        cmd.stdin(slave.try_clone()?).stdout(slave.try_clone()?).stderr(slave);
        let child = cmd.spawn()?;
        // Returning drops cmd, and with it our copies of the slave. While we
        // hold one, the master never reports EOF.
        return Ok((child, Stdio3 { stdin, pty: Some(master), outputs: vec![(TAG_STDOUT, output)] }));
    }
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let (Some(i), Some(o), Some(e)) = (child.stdin.take(), child.stdout.take(), child.stderr.take()) else {
        return Err(std::io::Error::other("missing pipe"));
    };
    let stdin = File::from(OwnedFd::from(i));
    if let Err(e) = pty::set_nonblocking(&stdin) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    let outputs = vec![(TAG_STDOUT, OwnedFd::from(o).into()), (TAG_STDERR, OwnedFd::from(e).into())];
    Ok((child, Stdio3 { stdin, pty: None, outputs }))
}

/// After the process exits its output is drained until EOF. A background process
/// it left behind can hold the pipes open for as long as it lives, so from
/// DRAIN_GRACE on, output that has gone quiet counts as complete, and
/// DRAIN_LIMIT ends the wait for a background process that never goes quiet.
const DRAIN_GRACE: Duration = Duration::from_secs(2);
const DRAIN_QUIET: Duration = Duration::from_millis(100);
const DRAIN_LIMIT: Duration = Duration::from_secs(30);

struct DrainState {
    open: usize,
    /// Pumps that are sending, not waiting for the process.
    busy: usize,
    last: Instant,
}

/// Forwards a process's output to the host.
struct Output {
    exec_id: String,
    /// None once the exit was sent: nothing may follow it.
    stream: Mutex<Option<Stream>>,
    state: Mutex<DrainState>,
    cv: Condvar,
}

impl Output {
    fn new(exec_id: &str, stream: Stream, open: usize) -> Arc<Output> {
        Arc::new(Output {
            exec_id: exec_id.into(),
            stream: Mutex::new(Some(stream)),
            state: Mutex::new(DrainState { open, busy: 0, last: Instant::now() }),
            cv: Condvar::new(),
        })
    }

    /// Runs until EOF even when the exit has been sent: a background process
    /// that still logs to the pipe must not be killed by SIGPIPE.
    fn pump(&self, mut file: File, tag: u8) {
        let mut buf = vec![0u8; 1 + (16 << 10)];
        buf[0] = tag;
        loop {
            let n = match file.read(&mut buf[1..]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    pty::wait_ready(&file, libc::POLLIN, -1);
                    continue;
                }
                Err(_) => break, // EIO: the last process on the terminal is gone
            };
            self.state.lock().unwrap().busy += 1;
            if let Some(st) = self.stream.lock().unwrap().as_ref() {
                let _ = st.send_binary(OP_EXEC_DATA, buf[..1 + n].to_vec());
            }
            let mut st = self.state.lock().unwrap();
            st.busy -= 1;
            st.last = Instant::now();
        }
        let fd = if tag == TAG_STDERR { "err" } else { "out" };
        self.report(ExecDataMeta { exec_id: String::new(), fd: fd.into(), eof: true, bytes: 0, error: String::new() });
        self.state.lock().unwrap().open -= 1;
        self.cv.notify_all();
    }

    fn report(&self, mut m: ExecDataMeta) {
        m.exec_id = self.exec_id.clone();
        if let Some(st) = self.stream.lock().unwrap().as_ref() {
            let _ = st.send(OP_EXEC_DATA, to_json(&m));
        }
    }

    fn drain(&self) {
        let start = Instant::now();
        let mut st = self.state.lock().unwrap();
        while st.open > 0 && start.elapsed() < DRAIN_LIMIT {
            let quiet = st.busy == 0 && st.last.elapsed() >= DRAIN_QUIET;
            let wait = match DRAIN_GRACE.checked_sub(start.elapsed()) {
                Some(left) if !left.is_zero() => left,
                _ if quiet => return,
                _ => DRAIN_QUIET / 4,
            };
            st = self.cv.wait_timeout(st, wait).unwrap().0;
        }
    }
}
