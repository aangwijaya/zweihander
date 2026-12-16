//! `HostInfo`: hostname, OS, kernel and effective uid of the scanned host.

use std::path::Path;

use zwei_core::HostInfo;

use crate::ctx::{Ctx, ReadError};

const UNKNOWN: &str = "unknown";

/// Effective uid from the text of `/proc/self/status` (second field of `Uid:`).
pub fn parse_euid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .and_then(|v| v.parse().ok())
}

/// `PRETTY_NAME` from the text of `os-release`, without quotes.
pub fn parse_os_release(text: &str) -> Option<String> {
    text.lines().find_map(|l| {
        let v = l.trim().strip_prefix("PRETTY_NAME=")?;
        let v = v.trim();
        let v = v
            .strip_prefix('"')
            .and_then(|x| x.strip_suffix('"'))
            .or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
            .unwrap_or(v);
        Some(v.replace("\\\"", "\"")).filter(|s| !s.is_empty())
    })
}

fn first_line(ctx: &Ctx<'_>, path: &str) -> Option<String> {
    ctx.read_text(Path::new(path))
        .ok()
        .and_then(|t| t.lines().next().map(|l| l.trim().to_string()))
        .filter(|s| !s.is_empty())
}

/// Read [`HostInfo`] through `ctx`. Fields that cannot be read are `unknown`
/// (euid: `ctx.euid`).
pub fn host_info(ctx: &Ctx<'_>) -> HostInfo {
    let os = match ctx.read_text(Path::new("/etc/os-release")) {
        Ok(t) => Some(t),
        // `/etc/os-release` is usually a symlink, which `safe_read` refuses;
        // `/usr/lib/os-release` is the standard fallback (os-release(5)).
        Err(ReadError::Refused(_) | ReadError::NotFound) => {
            ctx.read_text(Path::new("/usr/lib/os-release")).ok()
        }
        Err(_) => None,
    }
    .and_then(|t| parse_os_release(&t));
    let euid = ctx
        .read_text(Path::new("/proc/self/status"))
        .ok()
        .and_then(|t| parse_euid(&t))
        .unwrap_or(ctx.euid);
    HostInfo {
        hostname: first_line(ctx, "/proc/sys/kernel/hostname").unwrap_or_else(|| UNKNOWN.into()),
        os: os.unwrap_or_else(|| UNKNOWN.into()),
        kernel: first_line(ctx, "/proc/sys/kernel/osrelease").unwrap_or_else(|| UNKNOWN.into()),
        euid,
    }
}
