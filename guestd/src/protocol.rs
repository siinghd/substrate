use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const MAX_FRAME_SIZE: u32 = 1 << 20;
pub const HEADER_LEN: usize = 13;

pub const FLAG_SYN: u8 = 1;
pub const FLAG_FIN: u8 = 2;
pub const FLAG_BINARY: u8 = 4;

pub const OP_PING: u8 = 0;
pub const OP_PONG: u8 = 1;
pub const OP_HELLO: u8 = 2;
pub const OP_EXEC_REQ: u8 = 3;
pub const OP_EXEC_DATA: u8 = 4;
pub const OP_EXEC_EXIT: u8 = 5;
pub const OP_EXEC_SIGNAL: u8 = 6;
pub const OP_FS_REQ: u8 = 7;
pub const OP_FS_DATA: u8 = 8;
pub const OP_FS_RESP: u8 = 9;
pub const OP_PORTS: u8 = 10;
pub const OP_METRICS: u8 = 11;
pub const OP_RESEED: u8 = 12;
pub const OP_RESEED_ACK: u8 = 13;
pub const OP_EXEC_RESIZE: u8 = 14;
pub const OP_TIME_SYNC: u8 = 15;

/// Byte 0 of every binary EXEC_DATA payload (stdin is 0, which we only skip).
pub const TAG_STDOUT: u8 = 1;
pub const TAG_STDERR: u8 = 2;

#[derive(Clone)]
pub struct Frame {
    pub stream_id: u32,
    pub flags: u8,
    pub op: u8,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

pub fn write_frame(w: &mut dyn Write, f: &Frame) -> std::io::Result<()> {
    if f.payload.len() > MAX_FRAME_SIZE as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut hdr = [0u8; HEADER_LEN];
    hdr[0..4].copy_from_slice(&f.stream_id.to_le_bytes());
    hdr[4] = f.flags;
    hdr[5] = f.op;
    hdr[6..10].copy_from_slice(&(f.payload.len() as u32).to_le_bytes());
    w.write_all(&hdr)?;
    if !f.payload.is_empty() {
        w.write_all(&f.payload)?;
    }
    Ok(())
}

pub fn read_frame<R: Read>(r: &mut R) -> std::io::Result<Frame> {
    let mut hdr = [0u8; HEADER_LEN];
    r.read_exact(&mut hdr)?;
    let stream_id = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let flags = hdr[4];
    let op = hdr[5];
    let len = u32::from_le_bytes(hdr[6..10].try_into().unwrap());
    if len > MAX_FRAME_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    let mut payload = vec![0u8; len as usize];
    if len > 0 {
        r.read_exact(&mut payload)?;
    }
    Ok(Frame { stream_id, flags, op, payload })
}

const QUEUE_CAP: usize = 256;

/// What a stream still delivers. One lock for the queue and both end-of-stream
/// facts, so a reader can never see the end before the frames that precede it.
#[derive(Default)]
struct StreamState {
    queue: VecDeque<Frame>,
    /// The peer's FIN arrived: no more data. It may still send control frames
    /// until we send FIN too (see `Stream::recv_control`).
    remote_fin: bool,
    /// Over in both directions, abandoned locally, or the mux died.
    closed: bool,
}

struct StreamInner {
    id: u32,
    state: Mutex<StreamState>,
    cv: Condvar,
    /// Exactly one FIN per stream reaches the peer, whichever of send_fin or
    /// close gets there first. Shared, so cloned handles cannot double-send.
    fin_sent: AtomicBool,
}

/// How long the demux thread will wait for one slow consumer before giving up
/// on that stream. It must never wait forever: `read_loop` is the ONLY reader
/// of the vsock, so parking it stops every other stream on the sandbox too.
const PUSH_TIMEOUT: Duration = Duration::from_secs(30);

impl StreamInner {
    fn push(&self, f: Frame) -> bool {
        let deadline = Instant::now() + PUSH_TIMEOUT;
        let mut st = self.state.lock().unwrap();
        while !st.closed && st.queue.len() >= QUEUE_CAP {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                // Consumer is gone or hopelessly behind: fail THIS stream so
                // the demux thread lives on.
                return false;
            }
            st = self.cv.wait_timeout(st, left).unwrap().0;
        }
        if st.closed {
            return false;
        }
        st.queue.push_back(f);
        self.cv.notify_all();
        true
    }

    /// Next frame, or None at the end. `past_fin` waits for the stream to close
    /// rather than for the peer's FIN; with a deadline, None can also mean that
    /// it passed.
    fn pop(&self, past_fin: bool, deadline: Option<Instant>) -> Option<Frame> {
        let mut st = self.state.lock().unwrap();
        loop {
            if let Some(f) = st.queue.pop_front() {
                // A producer blocked on a full queue waits on this condvar.
                // Without the wakeup `read_loop` parked for good, and with it
                // the whole sandbox's control channel.
                self.cv.notify_all();
                return Some(f);
            }
            if st.closed || (st.remote_fin && !past_fin) {
                return None;
            }
            st = match deadline {
                None => self.cv.wait(st).unwrap(),
                Some(d) => {
                    let left = d.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return None;
                    }
                    self.cv.wait_timeout(st, left).unwrap().0
                }
            };
        }
    }

    fn mark_closed(&self) {
        self.state.lock().unwrap().closed = true;
        self.cv.notify_all();
    }

    fn mark_remote_fin(&self) {
        self.state.lock().unwrap().remote_fin = true;
        self.cv.notify_all();
    }
}

pub struct Mux {
    /// None once a write failed: part of a frame may be on the wire, and the
    /// protocol cannot resynchronise after that.
    writer: Mutex<Option<Box<dyn Write + Send>>>,
    streams: Mutex<HashMap<u32, Arc<StreamInner>>>,
    /// None once the mux is dead, which ends `accept`.
    incoming_tx: Mutex<Option<Sender<Arc<StreamInner>>>>,
    incoming_rx: Mutex<Receiver<Arc<StreamInner>>>,
    dead: AtomicBool,
    next_id: AtomicU32,
}

/// Handle to one stream. Clones share it; when the last one is dropped the
/// stream is closed, so no code path can leak an entry in either side's table.
#[derive(Clone)]
pub struct Stream {
    handle: Arc<Handle>,
}

struct Handle {
    inner: Arc<StreamInner>,
    mux: Arc<Mux>,
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.close();
    }
}

fn closed_error() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::BrokenPipe, "stream closed")
}

impl Mux {
    pub fn new(r: Box<dyn Read + Send>, w: Box<dyn Write + Send>, initiator: bool) -> Arc<Mux> {
        let (tx, rx) = mpsc::channel();
        let mux = Arc::new(Mux {
            writer: Mutex::new(Some(w)),
            streams: Mutex::new(HashMap::new()),
            incoming_tx: Mutex::new(Some(tx)),
            incoming_rx: Mutex::new(rx),
            dead: AtomicBool::new(false),
            next_id: AtomicU32::new(if initiator { 1 } else { 2 }),
        });
        let m2 = mux.clone();
        if std::thread::Builder::new().spawn(move || read_loop(m2, r)).is_err() {
            mux.die();
        }
        mux
    }

    fn handle(self: &Arc<Mux>, inner: Arc<StreamInner>) -> Stream {
        Stream { handle: Arc::new(Handle { inner, mux: self.clone() }) }
    }

    pub fn open(self: &Arc<Mux>, op: u8, payload: Vec<u8>) -> std::io::Result<Stream> {
        let id = self.next_id.fetch_add(2, Ordering::Relaxed);
        let stream = self.handle(self.register(id));
        // Checked after registering: die() closes what is registered, so one of
        // the two always notices the other.
        if self.is_dead() {
            return Err(closed_error());
        }
        self.send_raw(&Frame { stream_id: id, flags: FLAG_SYN, op, payload })?;
        Ok(stream)
    }

    pub fn accept(self: &Arc<Mux>) -> Option<Stream> {
        let inner = self.incoming_rx.lock().unwrap().recv().ok()?;
        Some(self.handle(inner))
    }

    fn register(&self, id: u32) -> Arc<StreamInner> {
        let st = Arc::new(StreamInner {
            id,
            state: Mutex::new(StreamState::default()),
            cv: Condvar::new(),
            fin_sent: AtomicBool::new(false),
        });
        self.streams.lock().unwrap().insert(id, st.clone());
        st
    }

    fn send_raw(&self, f: &Frame) -> std::io::Result<()> {
        // Refused before touching the wire, so the connection stays in step.
        if f.payload.len() > MAX_FRAME_SIZE as usize {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
        }
        let mut guard = self.writer.lock().unwrap();
        let Some(w) = guard.as_mut() else { return Err(closed_error()) };
        let res = write_frame(w.as_mut(), f);
        if res.is_err() {
            *guard = None;
            drop(guard);
            self.die();
        }
        res
    }

    /// Number of streams the mux is still tracking. Test-facing: an
    /// ever-growing table is the leak this exists to catch.
    #[cfg(test)]
    pub fn live_stream_count(&self) -> usize {
        self.streams.lock().unwrap().len()
    }

    fn drop_stream(&self, id: u32) {
        let st = self.streams.lock().unwrap().remove(&id);
        if let Some(st) = st {
            st.mark_closed();
        }
    }

    pub fn is_dead(&self) -> bool {
        self.dead.load(Ordering::SeqCst)
    }

    fn die(&self) {
        if self.dead.swap(true, Ordering::SeqCst) {
            return;
        }
        *self.incoming_tx.lock().unwrap() = None;
        let streams = std::mem::take(&mut *self.streams.lock().unwrap());
        for st in streams.values() {
            st.mark_closed();
        }
    }
}

fn read_loop(mux: Arc<Mux>, mut r: Box<dyn Read + Send>) {
    while let Ok(f) = read_frame(&mut r) {
        let id = f.stream_id;
        let existing = mux.streams.lock().unwrap().get(&id).cloned();
        let st = match existing {
            Some(st) => st,
            None if f.has(FLAG_SYN) => {
                let st = mux.register(id);
                if let Some(tx) = mux.incoming_tx.lock().unwrap().as_ref() {
                    let _ = tx.send(st.clone());
                }
                st
            }
            None => continue,
        };
        let fin = f.has(FLAG_FIN);
        if !st.push(f) {
            // Stalled or already closed: drop the stream, keep the mux.
            mux.drop_stream(id);
            continue;
        }
        if fin {
            st.mark_remote_fin();
            // Reclaimed only once both sides have sent FIN: until then a signal
            // can still arrive for an exec whose stdin was closed.
            if st.fin_sent.load(Ordering::SeqCst) {
                mux.drop_stream(id);
            }
        }
    }
    mux.die();
}

impl Handle {
    fn send(&self, flags: u8, op: u8, payload: Vec<u8>) -> std::io::Result<()> {
        if self.inner.state.lock().unwrap().closed {
            return Err(closed_error());
        }
        self.mux.send_raw(&Frame { stream_id: self.inner.id, flags, op, payload })
    }

    fn send_fin(&self, op: u8, payload: Vec<u8>) -> std::io::Result<()> {
        if payload.len() > MAX_FRAME_SIZE as usize {
            // Must not use up the only FIN on a frame that cannot be sent.
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
        }
        if self.inner.fin_sent.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let res = self.mux.send_raw(&Frame { stream_id: self.inner.id, flags: FLAG_FIN, op, payload });
        if self.inner.state.lock().unwrap().remote_fin {
            self.mux.drop_stream(self.inner.id);
        }
        res
    }

    fn close(&self) {
        let _ = self.send_fin(OP_PING, Vec::new());
        self.mux.drop_stream(self.inner.id);
        // Also when the table no longer had it, e.g. after die().
        self.inner.mark_closed();
    }
}

impl Stream {
    /// Next frame, up to and including the one with the peer's FIN; then None.
    pub fn recv(&self) -> Option<Frame> {
        self.handle.inner.pop(false, None)
    }

    #[cfg(test)]
    pub fn recv_timeout(&self, dur: Duration) -> Option<Frame> {
        self.handle.inner.pop(false, Some(Instant::now() + dur))
    }

    /// Like `recv`, but keeps delivering after the peer's FIN, until the stream
    /// is over in both directions or the mux is dead.
    pub fn recv_control(&self) -> Option<Frame> {
        self.handle.inner.pop(true, None)
    }

    pub fn send(&self, op: u8, payload: Vec<u8>) -> std::io::Result<()> {
        self.handle.send(0, op, payload)
    }

    pub fn send_binary(&self, op: u8, payload: Vec<u8>) -> std::io::Result<()> {
        self.handle.send(FLAG_BINARY, op, payload)
    }

    pub fn send_fin(&self, op: u8, payload: Vec<u8>) -> std::io::Result<()> {
        self.handle.send_fin(op, payload)
    }

    /// Close ends the stream for BOTH sides. It used to be a local map removal
    /// that put nothing on the wire, so the peer kept one ghost entry per
    /// closed stream, forever.
    pub fn close(&self) {
        self.handle.close();
    }
}
