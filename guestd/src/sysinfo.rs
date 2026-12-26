use crate::messages::{GuestMetrics, PortEntry, PortsAnnounce};
use std::fs;
use std::path::Path;

fn read_first_number(path: &str, key: &str) -> Option<u64> {
    let content = fs::read_to_string(path).ok()?;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            let num: String = rest.chars().skip_while(|c| !c.is_ascii_digit()).take_while(|c| c.is_ascii_digit()).collect();
            return num.parse().ok();
        }
    }
    None
}

pub fn collect() -> GuestMetrics {
    let mem_total_kb = read_first_number("/proc/meminfo", "MemTotal:").unwrap_or(0);
    let mem_avail_kb = read_first_number("/proc/meminfo", "MemAvailable:").unwrap_or(0);
    let load1 = fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|f| f.split('.').next().and_then(|i| i.parse().ok())))
        .unwrap_or(0);
    let uptime_s = fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next().and_then(|f| f.split('.').next().and_then(|i| i.parse().ok())))
        .unwrap_or(0);
    let pids = fs::read_dir("/proc")
        .map(|rd| rd.flatten().filter(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit())).count() as u32)
        .unwrap_or(0);
    GuestMetrics { mem_total_kb, mem_avail_kb, load1, pids, uptime_s }
}

/// What is actually listening, merged with any ports a template declared in
/// `.ports.json`: a declared port's server can be slow to bind, and dropping it
/// would make its preview flap on every restart.
pub fn current_ports(root: &Path) -> PortsAnnounce {
    let mut ports = fs::read(root.join(".ports.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<PortsAnnounce>(&b).ok())
        .map(|p| p.ports)
        .unwrap_or_default();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let listening = parse_listening(&fs::read_to_string(path).unwrap_or_default());
        ports.extend(listening.into_iter().map(|port| PortEntry { port, proto: "tcp".into() }));
    }
    ports.sort_by_key(|p| p.port); // stable: a declared entry wins over a found one
    ports.dedup_by_key(|p| p.port);
    PortsAnnounce { ports }
}

/// Extracts the announceable ports from one /proc/net/tcp table: listening, and
/// not on loopback only, which the tenant chose to keep private. The Go agent's
/// parseListening must agree with it; both are tested against
/// internal/proto/testdata/listeners.json.
pub fn parse_listening(table: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for line in table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 || cols[3] != "0A" {
            continue;
        }
        let Some((addr, port)) = cols[1].split_once(':') else { continue };
        match u16::from_str_radix(port, 16) {
            Ok(p) if p != 0 && !is_loopback_hex(addr) => ports.push(p),
            _ => {}
        }
    }
    ports
}

/// 127.0.0.0/8, ::1, or 127.0.0.0/8 mapped into IPv6. /proc prints each 32-bit
/// word of the address in host order, so on our little-endian targets 127.0.0.1
/// is "0100007F" and the first octet comes last.
fn is_loopback_hex(addr: &str) -> bool {
    let addr = addr.to_uppercase();
    match addr.len() {
        8 => addr.ends_with("7F"),
        32 => {
            addr == "00000000000000000000000001000000"
                || (addr.starts_with("0000000000000000FFFF0000") && addr.ends_with("7F"))
        }
        _ => false,
    }
}
