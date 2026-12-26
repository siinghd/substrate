use crate::exec::stdin_meta;
use crate::messages::ExecDataMeta;
use crate::pty;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{ErrorKind, Write};
use std::sync::{Condvar, Mutex};

/// How much stdin may be accepted but not yet written to the process. The host
/// tracks the same window (proto.StdinWindow).
pub const WINDOW: usize = 1 << 20;

/// Bytes offered to the pipe per write.
const WRITE_CHUNK: usize = 64 << 10;

/// How often a write that is blocked on a full pipe looks whether the process
/// has exited meanwhile.
const STOP_POLL_MS: i32 = 250;

#[derive(Default)]
struct State {
    chunks: VecDeque<Vec<u8>>,
    size: usize, // bytes accepted and not yet written
    eof: bool,   // no more input will come; finish writing what is queued
    stop: bool,  // drop everything
}

/// Sits between the exec's control loop and the process's stdin. The control
/// loop must never block on a process that does not read: it is also what
/// delivers KILL, and while it is stuck so is every other stream.
#[derive(Default)]
pub struct Queue {
    state: Mutex<State>,
    cv: Condvar,
}

impl Queue {
    /// False if `b` does not fit. The host never sends more than fits, so that
    /// means a host that ignores the window.
    pub fn push(&self, b: Vec<u8>) -> bool {
        let mut st = self.state.lock().unwrap();
        if st.eof || st.stop {
            return true; // discarded; the host was told, or closed stdin itself
        }
        if st.size + b.len() > WINDOW {
            return false;
        }
        st.size += b.len();
        st.chunks.push_back(b);
        self.cv.notify_all();
        true
    }

    pub fn close_input(&self) {
        self.state.lock().unwrap().eof = true;
        self.cv.notify_all();
    }

    pub fn abandon(&self) {
        let mut st = self.state.lock().unwrap();
        st.stop = true;
        st.chunks.clear();
        self.cv.notify_all();
    }

    fn stopped(&self) -> bool {
        self.state.lock().unwrap().stop
    }

    fn next(&self) -> Option<Vec<u8>> {
        let mut st = self.state.lock().unwrap();
        while st.chunks.is_empty() && !st.eof && !st.stop {
            st = self.cv.wait(st).unwrap();
        }
        st.chunks.pop_front()
    }

    /// Writes queued input to the process, reporting progress to the host, until
    /// stdin is closed or the queue abandoned. For a terminal, closing means
    /// typing ^D: closing the pty would hang up the whole session.
    pub fn pump(&self, mut file: File, tty: bool, report: impl Fn(ExecDataMeta)) {
        let mut total: i64 = 0;
        let mut at_line_start = true;
        while let Some(chunk) = self.next() {
            for part in chunk.chunks(WRITE_CHUNK) {
                let (n, err) = self.write_all(&mut file, part);
                self.state.lock().unwrap().size -= n;
                total += n as i64;
                if let Some(e) = err {
                    self.abandon();
                    report(stdin_meta(total, &crate::err_text(&e)));
                    return;
                }
                if n < part.len() {
                    return; // abandoned
                }
                at_line_start = part.last() == Some(&b'\n');
                report(stdin_meta(total, ""));
            }
        }
        if tty && !self.stopped() {
            // A first ^D in the middle of a line only submits that line.
            let eot: &[u8] = if at_line_start { &[4] } else { &[4, 4] };
            self.write_all(&mut file, eot);
        }
    }

    /// Writes until done, failed, or abandoned; the descriptor is non-blocking.
    fn write_all(&self, file: &mut File, b: &[u8]) -> (usize, Option<std::io::Error>) {
        let mut done = 0;
        while done < b.len() && !self.stopped() {
            match file.write(&b[done..]) {
                Ok(n) => done += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    pty::wait_ready(file, libc::POLLOUT, STOP_POLL_MS);
                }
                Err(e) => return (done, Some(e)),
            }
        }
        (done, None)
    }
}
