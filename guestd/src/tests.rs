use crate::protocol::*;
use std::io::Cursor;
use std::time::Duration;

const GOLDEN_HEX: &str = "0100000001020b0000000000007b2270726f746f223a317d030000000103100000000000007b22657865635f6964223a226531227d";

#[test]
fn golden_vector() {
    let raw = hex_decode(GOLDEN_HEX);
    let mut r = Cursor::new(&raw[..]);
    let f1 = read_frame(&mut r).unwrap();
    assert_eq!(f1.stream_id, 1);
    assert_eq!(f1.op, OP_HELLO);
    assert_eq!(&f1.payload, b"{\"proto\":1}");
    let f2 = read_frame(&mut r).unwrap();
    assert_eq!(f2.stream_id, 3);
    assert_eq!(f2.op, OP_EXEC_REQ);
    assert_eq!(&f2.payload, b"{\"exec_id\":\"e1\"}");

    let mut out = Vec::new();
    write_frame(&mut out, &Frame { stream_id: 1, flags: FLAG_SYN, op: OP_HELLO, payload: b"{\"proto\":1}".to_vec() }).unwrap();
    write_frame(&mut out, &Frame { stream_id: 3, flags: FLAG_SYN, op: OP_EXEC_REQ, payload: b"{\"exec_id\":\"e1\"}".to_vec() }).unwrap();
    assert_eq!(hex_encode(&out), GOLDEN_HEX);
}

#[test]
fn frame_roundtrip_max_size() {
    let big = vec![0xABu8; MAX_FRAME_SIZE as usize];
    let f = Frame { stream_id: 9, flags: FLAG_BINARY, op: OP_EXEC_DATA, payload: big.clone() };
    let mut buf = Vec::new();
    write_frame(&mut buf, &f).unwrap();
    let got = read_frame(&mut Cursor::new(buf)).unwrap();
    assert_eq!(got.payload, big);

    let oversized = Frame { stream_id: 1, flags: 0, op: 0, payload: vec![0; (MAX_FRAME_SIZE + 1) as usize] };
    assert!(write_frame(&mut Vec::new(), &oversized).is_err());
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn socket_pair() -> (std::os::unix::net::UnixStream, std::os::unix::net::UnixStream) {
    std::os::unix::net::UnixStream::pair().unwrap()
}

#[test]
fn mux_ping_pong() {
    let (a, b) = socket_pair();
    let a2 = a.try_clone().unwrap();
    let b2 = b.try_clone().unwrap();
    let host = Mux::new(Box::new(a), Box::new(a2), true);
    let guest = Mux::new(Box::new(b), Box::new(b2), false);

    let st = host.open(OP_PING, vec![42]).unwrap();
    let got = guest.accept().unwrap();
    let f = got.recv().unwrap();
    assert_eq!(f.op, OP_PING);
    assert_eq!(f.payload, vec![42]);
    got.send_fin(OP_PONG, vec![43]).unwrap();

    let back = st.recv().unwrap();
    assert_eq!(back.payload, vec![43]);
}

#[test]
fn mux_many_streams() {
    let (a, b) = socket_pair();
    let a2 = a.try_clone().unwrap();
    let b2 = b.try_clone().unwrap();
    let host = Mux::new(Box::new(a), Box::new(a2), true);
    let guest = Mux::new(Box::new(b), Box::new(b2), false);

    let g = guest.clone();
    std::thread::spawn(move || {
        for _ in 0..20 {
            if let Some(s) = g.accept() {
                let f = s.recv().unwrap();
                s.send_fin(OP_PONG, f.payload).unwrap();
            }
        }
    });

    for i in 0..20u32 {
        let st = host.open(OP_PING, i.to_le_bytes().to_vec()).unwrap();
        let f = st.recv().unwrap();
        assert_eq!(f.payload, i.to_le_bytes().to_vec());
    }
}

/// Regression: `recv()` popped a frame without notifying the condvar, so a
/// producer parked because the queue was full never woke — even after the
/// queue drained. The producer is `read_loop`, the ONE thread reading the
/// vsock, so a single slow consumer wedged every stream on the sandbox.
///
/// Drives more than QUEUE_CAP frames through one stream while the consumer
/// reads slowly. Before the fix this hangs; the test asserts it does not.
#[test]
fn mux_slow_consumer_does_not_wedge_read_loop() {
    let (a, b) = socket_pair();
    let a2 = a.try_clone().unwrap();
    let b2 = b.try_clone().unwrap();
    let host = Mux::new(Box::new(a), Box::new(a2), true);
    let guest = Mux::new(Box::new(b), Box::new(b2), false);

    // Well past QUEUE_CAP so the producer must block at least once.
    const N: usize = 700;

    let h = host.clone();
    std::thread::spawn(move || {
        let st = h.open(OP_EXEC_DATA, vec![0]).unwrap();
        for i in 0..N {
            let _ = st.send(OP_EXEC_DATA, vec![(i % 251) as u8]);
        }
        let _ = st.send_fin(OP_EXEC_DATA, vec![]);
    });

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let s = match guest.accept() {
            Some(s) => s,
            None => {
                let _ = tx.send(0usize);
                return;
            }
        };
        // Be genuinely slow to start: the producer must reach QUEUE_CAP and
        // park in push() before this thread pops anything. Without the stall
        // the queue never fills and the lost wakeup is unreachable.
        std::thread::sleep(Duration::from_millis(300));
        let mut seen = 0usize;
        // The SYN frame counts as the first.
        while let Some(f) = s.recv_timeout(Duration::from_secs(5)) {
            seen += 1;
            if f.has(FLAG_FIN) {
                break;
            }
        }
        let _ = tx.send(seen);
    });

    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(seen) => {
            assert!(
                seen >= N,
                "consumer saw only {seen} of {N} frames: the demux thread stalled"
            );
        }
        Err(_) => panic!("read_loop wedged: a full queue parked the single vsock reader forever"),
    }
}

/// Regression: two halves of the same leak.
///
/// `close()` was a purely local map removal that put nothing on the wire, and
/// `read_loop` never reclaimed an entry on FIN. Either alone leaks; together
/// the peer's stream table grew for the life of the connection — an unbounded
/// map inside a 512MiB guest.
///
/// The accepting side deliberately never calls `close()`, so its table can
/// only drain if the initiator's close reaches it as a FIN and read_loop acts
/// on it.
#[test]
fn mux_reclaims_stream_table_on_fin() {
    let (a, b) = socket_pair();
    let a2 = a.try_clone().unwrap();
    let b2 = b.try_clone().unwrap();
    let host = Mux::new(Box::new(a), Box::new(a2), true);
    let guest = Mux::new(Box::new(b), Box::new(b2), false);

    let g = guest.clone();
    std::thread::spawn(move || {
        while let Some(s) = g.accept() {
            // Answers so the initiator can proceed, but never closes.
            if s.recv().is_some() {
                let _ = s.send(OP_PONG, vec![]);
            }
        }
    });

    const ROUNDS: u32 = 200;
    for i in 0..ROUNDS {
        let st = host.open(OP_PING, i.to_le_bytes().to_vec()).unwrap();
        assert!(
            st.recv_timeout(Duration::from_secs(5)).is_some(),
            "round {i}: peer never answered"
        );
        st.close();
    }

    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let n = guest.live_stream_count();
        if n < 32 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "peer stream table still holds {n} entries after {ROUNDS} closed streams: close() is not reaching the peer, or FIN is not reclaiming it"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Shared with internal/proto/vectors_test.go, so neither side can change the
/// layout alone.
#[test]
fn exec_frame_vectors() {
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../internal/proto/testdata/exec_frames.json")).unwrap();
    assert!(!vectors.is_empty());
    for v in vectors {
        let wire = hex_decode(v["wire"].as_str().unwrap());
        let f = read_frame(&mut Cursor::new(&wire)).unwrap();
        assert_eq!(f.stream_id as u64, v["stream"], "{v}");
        assert_eq!(f.flags, v["flags"], "{v}");
        assert_eq!(f.op, v["op"], "{v}");
        assert_eq!(hex_encode(&f.payload), v["payload"], "{v}");
        let mut out = Vec::new();
        write_frame(&mut out, &f).unwrap();
        assert_eq!(out, wire, "{v}");
    }
}

#[test]
fn signal_vectors() {
    let vectors: std::collections::HashMap<String, i32> =
        serde_json::from_str(include_str!("../../internal/proto/testdata/signals.json")).unwrap();
    for (name, want) in vectors {
        assert_eq!(crate::exec::sig_num(&name), want, "{name:?}");
    }
}

#[test]
fn listener_vectors() {
    let vectors: Vec<serde_json::Value> =
        serde_json::from_str(include_str!("../../internal/proto/testdata/listeners.json")).unwrap();
    for v in vectors {
        let got = crate::sysinfo::parse_listening(v["table"].as_str().unwrap());
        assert_eq!(serde_json::json!(got), v["ports"], "{}", v["name"]);
    }
}

fn mux_pair() -> (std::sync::Arc<Mux>, std::sync::Arc<Mux>) {
    let (a, b) = socket_pair();
    let (a2, b2) = (a.try_clone().unwrap(), b.try_clone().unwrap());
    (Mux::new(Box::new(a), Box::new(a2), true), Mux::new(Box::new(b), Box::new(b2), false))
}

/// After the peer's FIN, `recv` ends but `recv_control` still delivers, and the
/// entry goes away once both sides have finished.
#[test]
fn half_close_keeps_control_frames_flowing() {
    let (host, guest) = mux_pair();
    let st = host.open(OP_EXEC_REQ, vec![]).unwrap();
    let got = guest.accept().unwrap();
    assert_eq!(got.recv().unwrap().op, OP_EXEC_REQ);

    st.send_fin(OP_PING, vec![]).unwrap();
    assert!(got.recv().unwrap().has(FLAG_FIN));
    assert!(got.recv().is_none(), "recv must end at the peer's FIN");

    st.send(OP_EXEC_SIGNAL, vec![1]).unwrap();
    assert_eq!(got.recv_control().unwrap().op, OP_EXEC_SIGNAL);

    got.send_fin(OP_EXEC_EXIT, vec![]).unwrap();
    assert!(got.recv_control().is_none(), "both sides have sent FIN");
    assert_eq!(guest.live_stream_count(), 0);
    assert_eq!(st.recv().unwrap().op, OP_EXEC_EXIT);
    assert!(st.recv().is_none());
    assert!(st.send(OP_EXEC_SIGNAL, vec![]).is_err(), "a send on a finished stream must fail");
}

#[test]
fn oversized_frame_does_not_kill_the_mux() {
    let (host, guest) = mux_pair();
    let st = host.open(OP_PING, vec![]).unwrap();
    let too_big = vec![0; MAX_FRAME_SIZE as usize + 1];
    assert!(st.send(OP_PING, too_big.clone()).is_err());
    assert!(st.send_fin(OP_PING, too_big).is_err());
    let got = guest.accept().unwrap();
    got.recv().unwrap();
    got.send_fin(OP_PONG, vec![]).unwrap();
    assert_eq!(st.recv().unwrap().op, OP_PONG);
}

mod reseed_tests {
    use crate::messages::Reseed;
    use crate::reseed::{Kernel, Reseeder};
    use std::io::{Error, Result};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    #[derive(Default, Clone)]
    struct FakeKernel {
        calls: Arc<Mutex<Vec<String>>>,
        root: PathBuf,
        fail: &'static str,
    }

    impl FakeKernel {
        fn call(&self, name: &str, detail: String) -> Result<()> {
            // The identity must not exist yet: it has to be derived afterwards.
            let early = self.root.join("etc/machine-id").exists();
            self.calls.lock().unwrap().push(format!("{name} {detail} early_id={early}"));
            if self.fail == name {
                return Err(Error::from_raw_os_error(libc::EPERM));
            }
            Ok(())
        }
    }

    impl Kernel for FakeKernel {
        fn set_clock(&self, unix_nanos: i64) -> Result<()> {
            self.call("clock", unix_nanos.to_string())
        }
        fn reseed_rng(&self, entropy: &[u8]) -> Result<()> {
            self.call("rng", entropy.len().to_string())
        }
    }

    fn setup(name: &str, fail: &'static str) -> (PathBuf, FakeKernel, Reseeder) {
        let root = std::env::temp_dir().join(format!("guestd-reseed-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let k = FakeKernel { root: root.clone(), fail, ..Default::default() };
        let r = Reseeder::new(root.clone(), Some(Box::new(k.clone())));
        (root, k, r)
    }

    fn request() -> Reseed {
        Reseed { vmgenid: "g1".into(), entropy: "ab".repeat(64), host_unix_nanos: 1_700_000_000_000_000_001 }
    }

    #[test]
    fn clock_then_rng_then_identity() {
        let (root, k, r) = setup("order", "");
        let ack = r.reseed(&request());
        assert_eq!(ack.error, "");
        assert_eq!(ack.machine_id.len(), 32);
        assert_eq!(
            *k.calls.lock().unwrap(),
            ["clock 1700000000000000001 early_id=false", "rng 64 early_id=false"]
        );
        assert_eq!(std::fs::read_to_string(root.join("run/substrate/vmgenid")).unwrap(), "g1\n");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn kernel_failures_fail_the_reseed() {
        for (fail, want) in [("clock", "set clock: "), ("rng", "reseed rng: ")] {
            let (root, _, r) = setup(fail, fail);
            let ack = r.reseed(&request());
            assert!(ack.error.starts_with(want), "{:?}", ack.error);
            assert_eq!(ack.machine_id, "");
            assert!(!root.join("etc/machine-id").exists(), "an identity was derived from the frozen RNG");
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    /// The ioctl numbers are ours, not libc's. Unprivileged, the kernel answers a
    /// known request with EPERM and an unknown one with EINVAL; as root this adds
    /// (real) randomness, which is harmless.
    #[test]
    fn rng_ioctls_are_known_to_the_kernel() {
        use std::io::Read;
        let mut entropy = [0u8; 64];
        std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut entropy).unwrap();
        match crate::reseed::GuestKernel.reseed_rng(&entropy) {
            Ok(()) => {}
            Err(e) => assert_eq!(e.raw_os_error(), Some(libc::EPERM), "{e}"),
        }
    }

    #[test]
    fn missing_entropy_fails_the_reseed() {
        let (root, _, r) = setup("noentropy", "");
        let ack = r.reseed(&Reseed { entropy: String::new(), ..request() });
        assert!(!ack.error.is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reconnect_steps_the_clock_only_on_real_drift() {
        let (root, k, r) = setup("drift", "");
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as i64;
        r.sync_clock(now).unwrap();
        assert!(k.calls.lock().unwrap().is_empty(), "stepped a correct clock");
        r.sync_clock(now + 3_600_000_000_000).unwrap();
        assert_eq!(k.calls.lock().unwrap().len(), 1);
        std::fs::remove_dir_all(root).unwrap();
    }
}

mod agent_tests {
    use super::*;

    #[test]
    fn fs_ops_roundtrip() {
        let dir = std::env::temp_dir().join(format!("guestd-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("hello.txt");
        std::fs::write(&file, b"hello world").unwrap();

        let req = crate::messages::FsRequest {
            op: "read".into(),
            path: file.to_string_lossy().into_owned(),
            offset: 0,
            length: 0,
            mode: 0,
            append: false,
        };
        let frame = Frame {
            stream_id: 7,
            flags: FLAG_SYN,
            op: OP_FS_REQ,
            payload: serde_json::to_vec(&req).unwrap(),
        };

        // drive handle() over an in-memory stream pair via the mux
        let (a, b) = socket_pair();
        let a2 = a.try_clone().unwrap();
        let b2 = b.try_clone().unwrap();
        let host = Mux::new(Box::new(a), Box::new(a2), true);
        let guest = Mux::new(Box::new(b), Box::new(b2), false);

        let st = host.open(OP_FS_REQ, frame.payload.clone()).unwrap();
        let gst = guest.accept().unwrap();
        let first = gst.recv().unwrap();
        crate::fsops::handle(gst, first);

        let mut data = Vec::new();
        loop {
            match st.recv() {
                Some(f) if f.op == OP_FS_DATA && f.has(FLAG_BINARY) => data.extend_from_slice(&f.payload),
                Some(f) if f.op == OP_FS_RESP => {
                    let resp: crate::messages::FsResponse = serde_json::from_slice(&f.payload).unwrap();
                    assert!(resp.ok);
                    break;
                }
                None => panic!("stream closed early"),
                _ => {}
            }
        }
        assert_eq!(data, b"hello world");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sysinfo_parses() {
        let m = crate::sysinfo::collect();
        assert!(m.mem_total_kb > 0);
        assert!(m.uptime_s > 0);
        let ports = crate::sysinfo::current_ports(std::path::Path::new("/"));
        let _ = ports;
    }
}
