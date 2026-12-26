use crate::err_text;
use crate::messages::*;
use crate::protocol::*;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Error, ErrorKind, Read, Result, Seek, SeekFrom, Write};
use std::os::unix::fs::{fchown, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const MAX_READ: u64 = 32 << 20; // of one read request
const MAX_ENTRIES: usize = 2000; // of one listing

/// None means the host is gone and there is nobody to answer.
type Outcome = Option<Result<FsResponse>>;

pub fn handle(stream: Stream, first: Frame) {
    let Some(outcome) = run(&stream, &first) else { return };
    let mut resp = match outcome {
        Ok(r) => FsResponse { ok: true, ..r },
        Err(e) => FsResponse { error: err_text(&e), ..Default::default() },
    };
    // 2000 long names can exceed a frame. A shorter listing is what the entry
    // limit already means; an unsendable one would leave the host waiting.
    let payload = loop {
        let p = serde_json::to_vec(&resp).unwrap_or_default();
        if p.len() <= MAX_FRAME_SIZE as usize {
            break p;
        }
        resp.entries.truncate(resp.entries.len() / 2);
        resp.size = resp.entries.len() as i64;
    };
    let _ = stream.send_fin(OP_FS_RESP, payload);
}

fn fail<T>(msg: &str) -> Result<T> {
    Err(Error::other(msg))
}

fn done(size: i64) -> Result<FsResponse> {
    Ok(FsResponse { size, ..Default::default() })
}

fn run(stream: &Stream, first: &Frame) -> Outcome {
    let Ok(req) = serde_json::from_slice::<FsRequest>(&first.payload) else {
        return Some(fail("bad request"));
    };
    let path = resolve(&req.path);
    Some(match req.op.as_str() {
        "read" => return send_file(stream, &path, req.offset, req.length),
        "write" => match recv_upload(stream, req.length)? {
            Ok(data) => write_file(&path, &data, req.mode, req.append).and_then(|_| done(data.len() as i64)),
            Err(e) => Err(e),
        },
        "list" => list(&path),
        "remove" => remove(&req.path),
        "mkdir" => fs::create_dir_all(&path).and_then(|_| done(0)),
        "stat" => stat(&path),
        other => fail(&format!("unknown op {other}")),
    })
}

/// Collects a write's payload. Only a FIN means it is all there: a connection
/// that drops half way must leave the target file alone.
fn recv_upload(stream: &Stream, want: i64) -> Option<Result<Vec<u8>>> {
    let mut data = Vec::new();
    loop {
        let f = stream.recv()?;
        if f.op == OP_FS_DATA && f.has(FLAG_BINARY) {
            data.extend_from_slice(&f.payload);
        }
        if f.has(FLAG_FIN) {
            break;
        }
    }
    if want > 0 && data.len() as i64 != want {
        return Some(fail("upload does not have the announced length"));
    }
    Some(Ok(data))
}

/// Streams the file in chunks of at most one frame.
fn send_file(stream: &Stream, path: &Path, offset: i64, length: i64) -> Outcome {
    let open = || -> Result<File> {
        let mut f = File::open(path)?;
        if f.metadata()?.is_dir() {
            return fail("is a directory");
        }
        if offset > 0 {
            f.seek(SeekFrom::Start(offset as u64))?;
        }
        Ok(f)
    };
    let f = match open() {
        Ok(f) => f,
        Err(e) => return Some(Err(e)),
    };
    let want = if length > 0 { MAX_READ.min(length as u64) } else { MAX_READ };
    let mut r = f.take(want);
    let mut sent = 0;
    loop {
        let mut buf = Vec::new();
        if let Err(e) = r.by_ref().take(MAX_FRAME_SIZE as u64).read_to_end(&mut buf) {
            return Some(Err(e));
        }
        if buf.is_empty() {
            return Some(done(sent));
        }
        sent += buf.len() as i64;
        stream.send_binary(OP_FS_DATA, buf).ok()?;
    }
}

/// Replaces `path` atomically, or appends to it. `mode` applies to a file that is
/// created; one that exists keeps its mode and owner, so that editing a script
/// through the API does not make it unexecutable.
fn write_file(path: &Path, data: &[u8], mode: u32, append: bool) -> Result<()> {
    let mode = if mode == 0 { 0o644 } else { mode & 0o7777 };
    let dir = path.parent().unwrap_or(Path::new("/"));
    fs::create_dir_all(dir)?;
    let old = match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => return fail("is a directory"),
        Ok(m) if m.is_symlink() => None, // a dangling link, or resolve would have followed it
        Ok(m) if !m.is_file() => return fail("not a regular file"), // replacing a device or fifo would break it
        Ok(m) => Some(m),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    if append {
        let mut f = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        if old.is_none() {
            f.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        return f.write_all(data);
    }

    // Unique, because two writes to one path can run at once.
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".substrate-{}-{n}.tmp", std::process::id()));
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    let mut fill = || -> Result<()> {
        f.write_all(data)?;
        let mut mode = mode;
        if let Some(m) = &old {
            mode = m.mode() & 0o7777;
            let t = f.metadata()?;
            if (m.uid(), m.gid()) != (t.uid(), t.gid()) {
                fchown(&f, Some(m.uid()), Some(m.gid()))?;
            }
        }
        // The mode goes on last: chown clears setuid, and the umask does not
        // apply to an explicit chmod.
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        fs::rename(&tmp, path)
    };
    let res = fill();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn list(path: &Path) -> Result<FsResponse> {
    let mut found = fs::read_dir(path)?.collect::<Result<Vec<_>>>()?;
    found.sort_by_key(|e| e.file_name());
    found.truncate(MAX_ENTRIES);
    let entries: Vec<FsEntry> = found
        .iter()
        .map(|e| FsEntry {
            name: e.file_name().to_string_lossy().into_owned(),
            size: e.metadata().map(|m| m.len() as i64).unwrap_or(0),
            dir: e.file_type().map(|t| t.is_dir()).unwrap_or(false),
        })
        .collect();
    Ok(FsResponse { size: entries.len() as i64, entries, ..Default::default() })
}

fn remove(requested: &str) -> Result<FsResponse> {
    let clean = clean(requested);
    let (Some(parent), Some(name)) = (clean.parent(), clean.file_name()) else {
        return fail("refusing to remove the root directory");
    };
    // A link itself, not what it points to.
    let path = resolve_existing(parent).join(name);
    if fs::symlink_metadata(&path)?.is_dir() {
        fs::remove_dir_all(&path)?;
    } else {
        fs::remove_file(&path)?;
    }
    done(0)
}

fn stat(path: &Path) -> Result<FsResponse> {
    let m = fs::metadata(path)?;
    let name = path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "/".into());
    let entry = FsEntry { name, size: m.len() as i64, dir: m.is_dir() };
    Ok(FsResponse { size: entry.size, entries: vec![entry], ..Default::default() })
}

/// The absolute, lexically cleaned form of a requested path.
fn clean(p: &str) -> PathBuf {
    let mut out = PathBuf::from("/");
    for c in Path::new(p).components() {
        match c {
            Component::Normal(s) => out.push(s),
            Component::ParentDir => {
                out.pop();
            }
            _ => {}
        }
    }
    out
}

fn resolve(p: &str) -> PathBuf {
    resolve_existing(&clean(p))
}

/// Follows symlinks as deep as the path exists. Writes need the real target:
/// renaming a new file over a link would replace the link.
fn resolve_existing(p: &Path) -> PathBuf {
    let mut existing = p.to_path_buf();
    let mut missing: Vec<OsString> = Vec::new();
    loop {
        if let Ok(mut real) = fs::canonicalize(&existing) {
            real.extend(missing.iter().rev());
            return real;
        }
        match existing.file_name() {
            Some(name) => missing.push(name.to_os_string()),
            None => return p.to_path_buf(),
        }
        existing.pop();
    }
}
