use std::fs::{File, OpenOptions};
use std::io::{Error, Result};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;

/// Opens both ends of a new terminal, close-on-exec from the start so that no
/// concurrently spawned process can inherit them. The master is non-blocking:
/// see stdin::Queue.
pub fn open(rows: u16, cols: u16) -> Result<(File, File)> {
    let master = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
        .open("/dev/ptmx")?;
    let unlock: libc::c_int = 0;
    let mut n: libc::c_uint = 0;
    unsafe {
        check(libc::ioctl(master.as_raw_fd(), libc::TIOCSPTLCK as _, &unlock))?;
        check(libc::ioctl(master.as_raw_fd(), libc::TIOCGPTN as _, &mut n))?;
    }
    if rows > 0 && cols > 0 {
        resize(&master, rows, cols)?;
    }
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(format!("/dev/pts/{n}"))?;
    Ok((master, slave))
}

pub fn resize(master: &File, rows: u16, cols: u16) -> Result<()> {
    let ws = libc::winsize { ws_row: rows, ws_col: cols, ws_xpixel: 0, ws_ypixel: 0 };
    check(unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ as _, &ws) })
}

pub fn set_nonblocking(f: &File) -> Result<()> {
    unsafe {
        let flags = libc::fcntl(f.as_raw_fd(), libc::F_GETFL);
        check(flags)?;
        check(libc::fcntl(f.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK))
    }
}

/// Waits until a non-blocking descriptor is ready, failed, or `timeout_ms` has
/// passed (-1: no limit). The caller retries its operation either way.
pub fn wait_ready(f: &File, events: libc::c_short, timeout_ms: i32) {
    let mut p = libc::pollfd { fd: f.as_raw_fd(), events, revents: 0 };
    unsafe { libc::poll(&mut p, 1, timeout_ms) };
}

fn check(r: libc::c_int) -> Result<()> {
    if r < 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}
