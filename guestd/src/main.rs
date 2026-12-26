//! The guest agent of the `hv` tier. `cmd/shim` is its Go twin; the two must
//! behave the same, and internal/vmm/conformance runs one suite against both.

mod exec;
mod fsops;
mod messages;
mod protocol;
mod pty;
mod reseed;
mod stdin;
mod sysinfo;
#[cfg(test)]
mod tests;

use messages::*;
use protocol::*;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const VSOCK_PORT: u32 = 5000;
const PROTO_VERSION: i32 = 1;

const PORT_POLL_INTERVAL: Duration = Duration::from_secs(2);
const METRICS_INTERVAL: Duration = Duration::from_secs(15);

/// What the sandbox's own processes and files get. It must not depend on how
/// init happened to start us.
const GUEST_UMASK: libc::mode_t = 0o022;

struct Agent {
    root: PathBuf,
    reseeder: reseed::Reseeder,
}

fn main() {
    let mut unix_path: Option<String> = None;
    let mut vsock_port = VSOCK_PORT;
    let mut root: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next().unwrap_or_else(|| fatal(&format!("{arg} needs a value")));
        match arg.as_str() {
            "--unix" => unix_path = Some(value()),
            "--vsock-port" => {
                vsock_port = value().parse().unwrap_or_else(|_| fatal("--vsock-port is not a port number"))
            }
            // For tests: identity files live below this directory, and the
            // kernel's clock and RNG are left alone.
            "--root" => root = Some(value()),
            other => {
                eprintln!("guestd: unknown arg {other}");
                std::process::exit(2);
            }
        }
    }
    let kernel: Option<Box<dyn reseed::Kernel>> =
        if root.is_none() { Some(Box::new(reseed::GuestKernel)) } else { None };
    let root = PathBuf::from(root.unwrap_or_else(|| "/".into()));
    let agent = Arc::new(Agent { root: root.clone(), reseeder: reseed::Reseeder::new(root, kernel) });

    // LISTEN, don't dial. The transport contract (docs/protocol.md) is that
    // the HOST dials the guest (vsock CID:5000 / unix socket); the Go twin
    // (cmd/shim) listens the same way.
    match &unix_path {
        Some(path) => {
            let ln = listen_private(path).unwrap_or_else(|e| fatal(&format!("bind {path}: {e}")));
            for conn in ln.incoming() {
                match conn.and_then(|s| Ok((s.try_clone()?, s))) {
                    Ok((r, w)) => serve_on_thread(&agent, Box::new(r), Box::new(w)),
                    Err(e) => accept_failed(&e),
                }
            }
        }
        None => {
            unsafe { libc::umask(GUEST_UMASK) };
            // Bind ANY local CID: in the guest this accepts the host's
            // connection to our CID (the host dials guest_cid:5000).
            let ln = vsock::VsockListener::bind_with_cid_port(vsock::VMADDR_CID_ANY, vsock_port)
                .unwrap_or_else(|e| fatal(&format!("vsock bind :{vsock_port}: {e}")));
            for conn in ln.incoming() {
                match conn.and_then(|s| Ok((s.try_clone()?, s))) {
                    Ok((r, w)) => serve_on_thread(&agent, Box::new(r), Box::new(w)),
                    Err(e) => accept_failed(&e),
                }
            }
        }
    }
}

fn fatal(msg: &str) -> ! {
    eprintln!("guestd: {msg}");
    std::process::exit(1);
}

/// Binds the agent socket so that only our own user can connect: whoever can
/// dial it can run commands inside the sandbox. The strict umask covers just the
/// moment the inode is created, because every process we start inherits it.
fn listen_private(path: &str) -> std::io::Result<UnixListener> {
    let _ = std::fs::remove_file(path);
    unsafe { libc::umask(0o077) };
    let ln = UnixListener::bind(path);
    unsafe { libc::umask(GUEST_UMASK) };
    let ln = ln?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(ln)
}

/// Accepting fails when we are out of file descriptors, among other things;
/// retrying at once would spin.
fn accept_failed(e: &std::io::Error) {
    eprintln!("guestd: accept: {e}");
    std::thread::sleep(Duration::from_millis(100));
}

/// Connections are served side by side: the host dials a new one when it has
/// given up on the old, which we may not have noticed yet.
fn serve_on_thread(agent: &Arc<Agent>, r: Box<dyn Read + Send>, w: Box<dyn Write + Send>) {
    let agent = agent.clone();
    if let Err(e) = spawn_thread(move || serve(&agent, r, w)) {
        accept_failed(&e);
    }
}

/// Like std::thread::spawn, which panics when the guest is out of processes, and
/// a panic here ends the agent. Callers drop the request instead, and dropping
/// its stream tells the host.
fn spawn_thread(f: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
    std::thread::Builder::new().spawn(f).map(drop)
}

/// The operating system's message alone, worded as the Go agent words it.
fn err_text(e: &std::io::Error) -> String {
    let s = e.to_string();
    match (e.raw_os_error(), s.split_once(" (os error")) {
        (Some(_), Some((msg, _))) => {
            let mut c = msg.chars();
            c.next().map(|f| f.to_lowercase().collect::<String>() + c.as_str()).unwrap_or_default()
        }
        _ => s,
    }
}

fn serve(agent: &Arc<Agent>, r: Box<dyn Read + Send>, w: Box<dyn Write + Send>) {
    let mux = Mux::new(r, w, false);
    let mgr = Arc::new(exec::ExecManager::default());

    announce(&mux, OP_HELLO, &hello(agent));
    {
        let (mux, agent) = (mux.clone(), agent.clone());
        let _ = spawn_thread(move || announcer_loop(&mux, &agent.root));
    }

    // Everything that can take time runs on its own thread: this loop is what
    // answers PING.
    while let Some(stream) = mux.accept() {
        let Some(first) = stream.recv() else { continue };
        let op = first.op;
        let res = match op {
            OP_EXEC_REQ => {
                let mgr = mgr.clone();
                spawn_thread(move || exec::handle(&mgr, stream, first))
            }
            OP_FS_REQ => spawn_thread(move || fsops::handle(stream, first)),
            OP_RESEED => {
                let agent = agent.clone();
                spawn_thread(move || {
                    let ack = match serde_json::from_slice::<Reseed>(&first.payload) {
                        Ok(req) => agent.reseeder.reseed(&req),
                        Err(e) => ReseedAck { error: format!("bad request: {e}"), ..Default::default() },
                    };
                    let _ = stream.send_fin(OP_RESEED_ACK, serde_json::to_vec(&ack).unwrap_or_default());
                })
            }
            OP_TIME_SYNC => {
                if let Ok(ts) = serde_json::from_slice::<TimeSync>(&first.payload) {
                    if let Err(e) = agent.reseeder.sync_clock(ts.host_unix_nanos) {
                        eprintln!("guestd: time sync: {e}");
                    }
                }
                Ok(())
            }
            OP_PING => stream.send_fin(OP_PONG, vec![]),
            OP_EXEC_SIGNAL => {
                if let Ok(sig) = serde_json::from_slice::<ExecSignal>(&first.payload) {
                    mgr.signal(&sig);
                }
                Ok(())
            }
            _ => Ok(()),
        };
        if let Err(e) = res {
            eprintln!("guestd: request with op {op} failed: {e}");
        }
    }
}

fn hello(agent: &Agent) -> Hello {
    let mut features = vec!["exec", "fs", "pty", "reseed", "stdin_close", "stdin_flow"];
    if agent.reseeder.owns_kernel() {
        features.extend(["timesync", "reseed_entropy"]);
    }
    Hello {
        proto: PROTO_VERSION,
        agent: "guestd".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        boot_id: std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map(|s| s.trim().to_string())
            .unwrap_or_default(),
        features: features.into_iter().map(String::from).collect(),
    }
}

/// Sends a one-frame message on a stream of its own; dropping it closes it.
fn announce<T: serde::Serialize>(mux: &Arc<Mux>, op: u8, msg: &T) {
    let _ = mux.open(op, serde_json::to_vec(msg).unwrap_or_default());
}

/// Announces the listening ports at once and whenever they change, and the load
/// at its own slower pace.
fn announcer_loop(mux: &Arc<Mux>, root: &Path) {
    let mut last: Option<PortsAnnounce> = None;
    let mut last_metrics = Instant::now();
    while !mux.is_dead() {
        let ports = sysinfo::current_ports(root);
        if last.as_ref() != Some(&ports) {
            announce(mux, OP_PORTS, &ports);
            last = Some(ports);
        }
        if last_metrics.elapsed() >= METRICS_INTERVAL {
            announce(mux, OP_METRICS, &sysinfo::collect());
            last_metrics = Instant::now();
        }
        std::thread::sleep(PORT_POLL_INTERVAL);
    }
}
