//! Parser for `/proc/net/{tcp,tcp6,udp,udp6}` and process socket ownership
//! (M7.5).
//!
//! IPv4 addresses are printed by the kernel as hex in native byte order;
//! IPv6 addresses are four 32-bit words in native byte order. IPv4-mapped
//! IPv6 addresses (`::ffff:a.b.c.d`) are returned as IPv4.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Transport protocol of a `/proc/net/*` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    /// Lowercase name used in evidence and Rule keys.
    pub fn name(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }

    /// True for the state of a listening socket: TCP `0A`, UDP bound `07`.
    pub fn is_listening_state(self, state: u8) -> bool {
        match self {
            Protocol::Tcp => state == 0x0A,
            Protocol::Udp => state == 0x07,
        }
    }
}

/// One row of `/proc/net/{tcp,tcp6,udp,udp6}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcNetEntry {
    pub protocol: Protocol,
    /// True when the entry came from the `tcp6` or `udp6` table.
    pub ipv6: bool,
    pub local_addr: IpAddr,
    pub local_port: u16,
    pub remote_addr: IpAddr,
    pub remote_port: u16,
    /// Socket state byte from the `st` column (e.g. `0x0A` = TCP listen).
    pub state: u8,
    pub uid: u32,
    pub inode: u64,
}

impl ProcNetEntry {
    /// True when this socket is listening (TCP `0A`) or bound (UDP `07`).
    pub fn is_listening(&self) -> bool {
        self.protocol.is_listening_state(self.state)
    }

    /// Table name: `tcp`, `tcp6`, `udp` or `udp6`.
    pub fn table_name(&self) -> &'static str {
        match (self.protocol, self.ipv6) {
            (Protocol::Tcp, false) => "tcp",
            (Protocol::Tcp, true) => "tcp6",
            (Protocol::Udp, false) => "udp",
            (Protocol::Udp, true) => "udp6",
        }
    }
}

/// Process identity from `/proc/<pid>/status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    /// Effective uid (second `Uid:` field).
    pub uid: u32,
}

/// Parse `/proc/net/tcp`.
pub fn parse_tcp(text: &str) -> Vec<ProcNetEntry> {
    parse_proc_net(text, Protocol::Tcp, false)
}

/// Parse `/proc/net/tcp6`.
pub fn parse_tcp6(text: &str) -> Vec<ProcNetEntry> {
    parse_proc_net(text, Protocol::Tcp, true)
}

/// Parse `/proc/net/udp`.
pub fn parse_udp(text: &str) -> Vec<ProcNetEntry> {
    parse_proc_net(text, Protocol::Udp, false)
}

/// Parse `/proc/net/udp6`.
pub fn parse_udp6(text: &str) -> Vec<ProcNetEntry> {
    parse_proc_net(text, Protocol::Udp, true)
}

/// Parse a `/proc/net/*` table of one protocol and address family.
/// Header and malformed lines are skipped.
pub fn parse_proc_net(text: &str, protocol: Protocol, ipv6: bool) -> Vec<ProcNetEntry> {
    parse_proc_net_table(text, protocol, ipv6).entries
}

/// Result of parsing one `/proc/net/*` table.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProcNetTable {
    /// Rows that parsed.
    pub entries: Vec<ProcNetEntry>,
    /// Rows that could not be parsed.
    pub broken_rows: usize,
    /// True when the first non-blank line was a header.
    pub header_seen: bool,
}

impl ProcNetTable {
    /// True when the table had a header or a good row and no broken rows.
    pub fn is_complete(&self) -> bool {
        self.broken_rows == 0 && (self.header_seen || !self.entries.is_empty())
    }
}

/// Parse a `/proc/net/*` table with the unreadable row count and whether a
/// header was seen.
pub fn parse_proc_net_table(text: &str, protocol: Protocol, ipv6: bool) -> ProcNetTable {
    let mut table = ProcNetTable::default();
    let mut first_non_blank = true;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let first_word = line.split_whitespace().next().unwrap_or("");
        if first_word == "sl" {
            if first_non_blank {
                table.header_seen = true;
            } else {
                table.broken_rows += 1;
            }
            first_non_blank = false;
            continue;
        }
        first_non_blank = false;
        match parse_line(line, protocol, ipv6) {
            Some(entry) => table.entries.push(entry),
            None => table.broken_rows += 1,
        }
    }
    table
}

fn parse_line(line: &str, protocol: Protocol, ipv6: bool) -> Option<ProcNetEntry> {
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 10 {
        return None;
    }
    let sl = cols[0].strip_suffix(':')?;
    if sl.is_empty() || !sl.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (local_addr, local_port) = parse_endpoint(cols[1], ipv6)?;
    let (remote_addr, remote_port) = parse_endpoint(cols[2], ipv6)?;
    let state = u8::from_str_radix(cols[3], 16).ok()?;
    let uid = cols[7].parse().ok()?;
    let inode = cols[9].parse().ok()?;
    Some(ProcNetEntry {
        protocol,
        ipv6,
        local_addr,
        local_port,
        remote_addr,
        remote_port,
        state,
        uid,
        inode,
    })
}

fn parse_endpoint(token: &str, ipv6: bool) -> Option<(IpAddr, u16)> {
    let (addr_hex, port_hex) = token.split_once(':')?;
    let addr = parse_address(addr_hex, ipv6)?;
    if port_hex.is_empty() || port_hex.len() > 4 || !port_hex.is_ascii() {
        return None;
    }
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some((addr, port))
}

/// Decode a `/proc/net` address field into an [`IpAddr`].
pub fn parse_address(hex: &str, ipv6: bool) -> Option<IpAddr> {
    if !hex.is_ascii() {
        return None;
    }
    if ipv6 {
        if hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for (i, start) in [0usize, 8, 16, 24].into_iter().enumerate() {
            let word = u32::from_str_radix(&hex[start..start + 8], 16).ok()?;
            bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_ne_bytes());
        }
        let mapped = bytes[..10].iter().all(|&b| b == 0) && bytes[10] == 0xff && bytes[11] == 0xff;
        if mapped {
            return Some(IpAddr::V4(Ipv4Addr::new(
                bytes[12], bytes[13], bytes[14], bytes[15],
            )));
        }
        Some(IpAddr::V6(Ipv6Addr::from(bytes)))
    } else {
        if hex.len() != 8 {
            return None;
        }
        let word = u32::from_str_radix(hex, 16).ok()?;
        Some(IpAddr::V4(Ipv4Addr::from(word.to_ne_bytes())))
    }
}

/// Parse the `Name:` and effective `Uid:` fields of `/proc/<pid>/status`.
pub fn parse_status(pid: u32, text: &str) -> Option<ProcessInfo> {
    let mut name = None;
    let mut uid = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("Name:") {
            let value = value.trim();
            if !value.is_empty() {
                name = Some(value.to_string());
            }
        } else if let Some(value) = line.strip_prefix("Uid:") {
            let mut fields = value.split_whitespace();
            let _real = fields.next();
            if let Some(effective) = fields.next().and_then(|v| v.parse().ok()) {
                uid = Some(effective);
            }
        }
    }
    Some(ProcessInfo {
        pid,
        name: name?,
        uid: uid?,
    })
}

/// Parse the socket inode from a `/proc/<pid>/fd/<n>` link target such as
/// `socket:[1234]`.
pub fn parse_socket_link(target: &str) -> Option<u64> {
    target
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}
