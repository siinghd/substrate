use crate::messages::{Reseed, ReseedAck};
use std::fs;
use std::io::{Error, Read, Result};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The guest kernel's state that a snapshot freezes. A trait so that tests can
/// check values and order without touching the machine they run on.
pub trait Kernel: Send + Sync {
    fn set_clock(&self, unix_nanos: i64) -> Result<()>;
    fn reseed_rng(&self, entropy: &[u8]) -> Result<()>;
}

pub struct GuestKernel;

impl Kernel for GuestKernel {
    fn set_clock(&self, unix_nanos: i64) -> Result<()> {
        let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
        ts.tv_sec = (unix_nanos / 1_000_000_000) as _;
        ts.tv_nsec = (unix_nanos % 1_000_000_000) as _;
        check(unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) })
    }

    fn reseed_rng(&self, entropy: &[u8]) -> Result<()> {
        use std::os::fd::AsRawFd;
        // <linux/random.h>; libc has neither the numbers nor the struct.
        const RNDADDENTROPY: u32 = 0x4008_5203;
        const RNDRESEEDCRNG: u32 = 0x5207;
        #[repr(C)]
        struct PoolInfo {
            entropy_count: libc::c_int, // bits
            buf_size: libc::c_int,      // bytes
            buf: [u8; ENTROPY_LEN],
        }
        let buf: [u8; ENTROPY_LEN] = entropy.try_into().map_err(|_| Error::other("wrong entropy size"))?;
        let info = PoolInfo { entropy_count: 8 * ENTROPY_LEN as i32, buf_size: ENTROPY_LEN as i32, buf };
        let dev = fs::File::open("/dev/urandom")?;
        // Adding entropy only fills the input pool. Without the second call the
        // generator keeps its snapshotted key until its next scheduled reseed.
        check(unsafe { libc::ioctl(dev.as_raw_fd(), RNDADDENTROPY as _, &info) })?;
        check(unsafe { libc::ioctl(dev.as_raw_fd(), RNDRESEEDCRNG as _, 0) })
    }
}

fn check(r: libc::c_int) -> Result<()> {
    if r < 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

const ENTROPY_LEN: usize = 64;

/// How far the clock may be off on a new connection before it is stepped. A
/// reseed always sets it.
const CONNECT_DRIFT: Duration = Duration::from_secs(1);

/// Uniqueness protocol (plan §7.4): after every restore the host sends RESEED,
/// and guestd replaces every identity the snapshot froze.
pub struct Reseeder {
    root: PathBuf,
    /// None when running against a directory instead of a booted guest: clock
    /// and RNG are then the host's, and not ours to change.
    kernel: Option<Box<dyn Kernel>>,
    lock: Mutex<()>,
}

impl Reseeder {
    pub fn new(root: PathBuf, kernel: Option<Box<dyn Kernel>>) -> Self {
        Reseeder { root, kernel, lock: Mutex::new(()) }
    }

    pub fn owns_kernel(&self) -> bool {
        self.kernel.is_some()
    }

    /// Any failure is reported: the host must not put a guest into service that
    /// may still carry the identity of the snapshot.
    pub fn reseed(&self, req: &Reseed) -> ReseedAck {
        let _one_at_a_time = self.lock.lock().unwrap();
        self.run(req).unwrap_or_else(|error| ReseedAck { error, ..Default::default() })
    }

    /// The order matters: files get the right timestamps only after the clock is
    /// set, and everything random is drawn after the RNG has new entropy.
    fn run(&self, req: &Reseed) -> std::result::Result<ReseedAck, String> {
        let at = |what: &'static str| move |e: Error| format!("{what}: {}", crate::err_text(&e));
        if let Some(k) = &self.kernel {
            if req.host_unix_nanos > 0 {
                k.set_clock(req.host_unix_nanos).map_err(at("set clock"))?;
            }
            let entropy = decode_hex(&req.entropy).ok_or("reseed rng: invalid entropy from host")?;
            k.reseed_rng(&entropy).map_err(at("reseed rng"))?;
        }
        let machine_id = self.write_machine_id().map_err(at("machine-id"))?;
        let ssh_fingerprint = self.renew_ssh_host_keys().map_err(at("ssh host keys"))?;
        self.write_random_seed().map_err(at("random-seed"))?;
        let run = self.root.join("run/substrate");
        fs::create_dir_all(&run)
            .and_then(|_| fs::write(run.join("vmgenid"), format!("{}\n", req.vmgenid)))
            .map_err(at("vmgenid"))?;
        Ok(ReseedAck { machine_id, ssh_fingerprint, error: String::new() })
    }

    /// Steps the clock if it is off by more than a second.
    pub fn sync_clock(&self, host_unix_nanos: i64) -> Result<()> {
        let Some(k) = &self.kernel else { return Ok(()) };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let host = Duration::from_nanos(host_unix_nanos.max(0) as u64);
        if host_unix_nanos <= 0 || now.abs_diff(host) <= CONNECT_DRIFT {
            return Ok(());
        }
        k.set_clock(host_unix_nanos)
    }

    fn write_machine_id(&self) -> Result<String> {
        let mut raw = [0u8; 16];
        random(&mut raw)?;
        let id: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        let etc = self.root.join("etc");
        fs::create_dir_all(&etc)?;
        fs::write(etc.join("machine-id"), format!("{id}\n"))?;
        let dbus = self.root.join("var/lib/dbus");
        if dbus.is_dir() {
            fs::write(dbus.join("machine-id"), format!("{id}\n"))?;
        }
        Ok(id)
    }

    /// Replaces the host keys if the image has any, and returns the new
    /// fingerprint. The new keys are complete before an old one is touched, so a
    /// failure never leaves sshd without keys.
    fn renew_ssh_host_keys(&self) -> Result<String> {
        let dir = self.root.join("etc/ssh");
        let old = host_keys(&dir)?;
        if old.is_empty() {
            return Ok(String::new());
        }
        let tmp = dir.join(format!(".reseed-{}", std::process::id()));
        // One left by a crash; its absence is the normal case.
        let _ = fs::remove_dir_all(&tmp);
        let res = replace_keys(&dir, &tmp, &old);
        let _ = fs::remove_dir_all(&tmp);
        res?;
        let out = output(Command::new("ssh-keygen").arg("-lf").arg(dir.join("ssh_host_ed25519_key.pub")))?;
        out.split_whitespace().nth(1).map(str::to_string).ok_or_else(|| Error::other("ssh-keygen printed no fingerprint"))
    }

    /// The seed systemd feeds the kernel at the NEXT boot must not be shared with
    /// another instance of this snapshot either.
    fn write_random_seed(&self) -> Result<()> {
        let dir = self.root.join("var/lib/systemd");
        if !dir.is_dir() {
            return Ok(());
        }
        let mut seed = [0u8; 512];
        random(&mut seed)?;
        fs::write(dir.join("random-seed"), seed)
    }
}

fn replace_keys(dir: &Path, tmp: &Path, old: &[PathBuf]) -> Result<()> {
    let fresh = tmp.join("etc/ssh");
    fs::create_dir_all(&fresh)?;
    output(Command::new("ssh-keygen").arg("-A").arg("-f").arg(tmp))?;
    let new = host_keys(&fresh)?;
    if new.is_empty() {
        return Err(Error::other("ssh-keygen created no keys"));
    }
    let mut replaced = Vec::new();
    for key in new {
        let dst = dir.join(key.file_name().unwrap_or_default());
        fs::rename(&key, &dst)?;
        replaced.push(dst);
    }
    // Key types that ssh-keygen no longer makes.
    for stale in old.iter().filter(|k| !replaced.contains(k)) {
        fs::remove_file(stale)?;
    }
    Ok(())
}

fn host_keys(dir: &Path) -> Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for e in entries {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with("ssh_host_") && name.contains("_key") {
            out.push(e.path());
        }
    }
    Ok(out)
}

fn output(cmd: &mut Command) -> Result<String> {
    let out = cmd.output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(Error::other(format!("ssh-keygen: {}: {}", out.status, err.trim())));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn random(buf: &mut [u8]) -> Result<()> {
    fs::File::open("/dev/urandom")?.read_exact(buf)
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.is_ascii() || s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}
