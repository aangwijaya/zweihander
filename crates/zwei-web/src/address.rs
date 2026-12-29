//! Which addresses may be scanned. Pure: the caller resolves the name.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The answer for one host and its addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Every address is public: the host must prove that it is a Verified Target.
    Public,
    /// A local name or a written address, and every address is loopback or
    /// private: no proof is needed.
    Local,
    /// Never scanned.
    Refused(Refusal),
}

/// Why a host is [`Verdict::Refused`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    NoAddress,
    /// `0.0.0.0/8` or `::`.
    Unspecified,
    /// `169.254.0.0/16` or `fe80::/10`, so also the cloud metadata address.
    LinkLocal,
    Multicast,
    /// `100.64.0.0/10`.
    SharedAddressSpace,
    /// `240.0.0.0/4`, with the broadcast address, or `fec0::/10`.
    Reserved,
    /// An IPv6 address that a gateway translates to an IPv4 address that is not
    /// public.
    Translated,
    /// Any other name with a loopback or private address.
    InsideAddress,
    /// A local name or a written address, with both public and inside addresses.
    Mixed,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Refusal::NoAddress => "the host has no address",
            Refusal::Unspecified => "the address is the unspecified address",
            Refusal::LinkLocal => {
                "the address is link-local, the range of the cloud metadata service"
            }
            Refusal::Multicast => "the address is a multicast address",
            Refusal::SharedAddressSpace => "the address is in the shared range 100.64.0.0/10",
            Refusal::Reserved => "the address is reserved",
            Refusal::Translated => {
                "the IPv6 address leads through a gateway to an IPv4 address that is not public"
            }
            Refusal::InsideAddress => {
                "the name has a loopback or private address; only localhost, *.localhost, \
                 *.test and an address written in the URL may have one"
            }
            Refusal::Mixed => "the host has both public and private addresses",
        })
    }
}

/// Judge `host`, as written in the URL, with every address it resolved to. An
/// address written as the host counts as one of its addresses, so it can be
/// judged without a resolver.
pub fn judge(host: &str, addresses: &[IpAddr]) -> Verdict {
    let written = written_address(host);
    let (mut public, mut inside) = (false, false);
    for address in written.iter().chain(addresses) {
        match range(*address) {
            Range::Public => public = true,
            Range::Inside => inside = true,
            Range::Never(reason) => return Verdict::Refused(reason),
        }
    }
    let may_be_local = written.is_some() || is_local_name(host);
    match (public, inside) {
        (false, false) => Verdict::Refused(Refusal::NoAddress),
        (true, false) => Verdict::Public,
        (_, true) if !may_be_local => Verdict::Refused(Refusal::InsideAddress),
        (true, true) => Verdict::Refused(Refusal::Mixed),
        (false, true) => Verdict::Local,
    }
}

/// `localhost`, `*.localhost` or `*.test`: names reserved for local use.
pub fn is_local_name(host: &str) -> bool {
    let host = without_dot(host).to_ascii_lowercase();
    host == "localhost" || host.ends_with(".localhost") || host.ends_with(".test")
}

/// The address when `host` is one. Only the usual spelling counts: resolvers
/// also read `2130706433` as `127.0.0.1`, but that is a name here.
fn written_address(host: &str) -> Option<IpAddr> {
    let host = without_dot(host);
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    bare.parse().ok()
}

fn without_dot(host: &str) -> &str {
    host.strip_suffix('.').unwrap_or(host)
}

enum Range {
    Public,
    /// Loopback or private.
    Inside,
    Never(Refusal),
}

fn range(address: IpAddr) -> Range {
    let v6 = match address {
        IpAddr::V4(v4) => return range_v4(v4),
        IpAddr::V6(v6) => v6,
    };
    if v6.is_unspecified() {
        Range::Never(Refusal::Unspecified)
    } else if v6.is_loopback() {
        Range::Inside
    } else if let Some(v4) = v6.to_ipv4() {
        // IPv4-mapped and IPv4-compatible; `::` and `::1` are handled above.
        range_v4(v4)
    } else if let Some(v4) = translated(v6) {
        match range_v4(v4) {
            Range::Public => Range::Public,
            _ => Range::Never(Refusal::Translated),
        }
    } else if v6.is_unicast_link_local() {
        Range::Never(Refusal::LinkLocal)
    } else if v6.is_multicast() {
        Range::Never(Refusal::Multicast)
    } else if v6.is_unique_local() {
        Range::Inside
    } else if v6.segments()[0] & 0xFFC0 == 0xFEC0 {
        // Site-local, replaced by `fc00::/7`.
        Range::Never(Refusal::Reserved)
    } else {
        Range::Public
    }
}

/// The IPv4 address behind NAT64 (`64:ff9b::/96`, RFC 6052) and 6to4
/// (`2002::/16`, RFC 3056).
fn translated(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let (high, low) = match v6.segments() {
        [0x64, 0xFF9B, 0, 0, 0, 0, high, low] => (high, low),
        [0x2002, high, low, ..] => (high, low),
        _ => return None,
    };
    Some(Ipv4Addr::from(u32::from(high) << 16 | u32::from(low)))
}

fn range_v4(v4: Ipv4Addr) -> Range {
    let [a, b, ..] = v4.octets();
    if a == 0 {
        Range::Never(Refusal::Unspecified)
    } else if a >= 240 {
        Range::Never(Refusal::Reserved)
    } else if v4.is_link_local() {
        Range::Never(Refusal::LinkLocal)
    } else if v4.is_multicast() {
        Range::Never(Refusal::Multicast)
    } else if a == 100 && b & 0xC0 == 64 {
        Range::Never(Refusal::SharedAddressSpace)
    } else if v4.is_loopback() || v4.is_private() {
        Range::Inside
    } else {
        Range::Public
    }
}
