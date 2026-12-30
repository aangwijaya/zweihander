//! Scope: the `[scope]` section of `zwei.toml`.
//!
//! The file comes from the repo, which is untrusted. Every mistake in `[scope]`
//! is an error and nothing in it is ignored, because an ignored limit would let
//! the Web Scanner do more than the file says. Other sections belong to `zwei`
//! and are skipped. Being listed here does not allow a scan: see
//! [`crate::state`].

use std::fmt;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde::Deserialize;
use zwei_core::safe_read::{ReadOpts, SafeReadError, safe_read};
use zwei_core::text::escape_invisible;

use crate::files;

/// The file in the current folder.
pub const FILE_NAME: &str = "zwei.toml";
/// Largest `zwei.toml` read, the limit that `zwei` uses too.
pub const MAX_BYTES: u64 = zwei_code::context::MAX_BYTES;
/// Requests per second: the default and the highest value.
pub const MAX_RATE_LIMIT: u8 = 5;
/// Connections at the same time: the default and the highest value.
pub const MAX_CONCURRENCY: u8 = 4;

/// The `[scope]` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    pub contact: Option<String>,
    pub permission_ref: Option<String>,
    /// 1 to [`MAX_RATE_LIMIT`].
    pub rate_limit: u8,
    /// 1 to [`MAX_CONCURRENCY`].
    pub concurrency: u8,
    /// No origin is listed twice.
    pub targets: Vec<Target>,
}

/// One `[[scope.target]]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub origin: Origin,
    pub label: Label,
}

/// What kind of system a Target is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    Production,
    Staging,
}

impl Label {
    pub fn parse(text: &str) -> Option<Label> {
        match text {
            "production" => Some(Label::Production),
            "staging" => Some(Label::Staging),
            _ => None,
        }
    }
}

impl fmt::Display for Label {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Label::Production => "production",
            Label::Staging => "staging",
        })
    }
}

/// Scheme, host and port. Two spellings of the same origin are equal, and
/// `Display` writes it in one way, without the default port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    https: bool,
    host: Host,
    port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Host {
    /// A name or an IPv4 address, in lower case without a trailing dot.
    Name(String),
    V6 {
        address: Ipv6Addr,
        text: String,
    },
}

/// Why a URL is not an origin. The URL is not repeated: it may hold a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlError {
    Scheme,
    UserInfo,
    Query,
    Fragment,
    Path,
    Host,
    Port,
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            UrlError::Scheme => "the URL must start with http:// or https://",
            UrlError::UserInfo => "the URL must not hold a user name or password",
            UrlError::Query => "the URL must not hold a query",
            UrlError::Fragment => "the URL must not hold a fragment",
            UrlError::Path => "the URL must not hold a path, only the host and port",
            UrlError::Host => {
                "the URL has an invalid host; write a name in ASCII (xn--...), an IPv4 address \
                 as four decimal numbers, or an IPv6 address in brackets"
            }
            UrlError::Port => "the URL has an invalid port",
        })
    }
}

impl Origin {
    /// Read a URL that is only an origin: an empty path or `/`, and nothing
    /// after it.
    pub fn parse(url: &str) -> Result<Origin, UrlError> {
        let (scheme, rest) = url.split_once("://").ok_or(UrlError::Scheme)?;
        let https = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            _ => return Err(UrlError::Scheme),
        };
        for (sign, error) in [
            ('@', UrlError::UserInfo),
            ('#', UrlError::Fragment),
            ('?', UrlError::Query),
        ] {
            if rest.contains(sign) {
                return Err(error);
            }
        }
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        if !path.is_empty() {
            return Err(UrlError::Path);
        }

        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let (address, port) = rest.split_once(']').ok_or(UrlError::Host)?;
            let address: Ipv6Addr = address.parse().map_err(|_| UrlError::Host)?;
            let port = match port.strip_prefix(':') {
                Some(port) => Some(port),
                None if port.is_empty() => None,
                None => return Err(UrlError::Port),
            };
            let text = address.to_string();
            (Host::V6 { address, text }, port)
        } else {
            match authority.split_once(':') {
                // An IPv6 address without brackets.
                Some((_, port)) if port.contains(':') => return Err(UrlError::Port),
                Some((name, port)) => (parse_name(name)?, Some(port)),
                None => (parse_name(authority)?, None),
            }
        };
        let port = match port {
            Some(port) => parse_port(port).ok_or(UrlError::Port)?,
            None => default_port(https),
        };
        Ok(Origin { https, host, port })
    }

    pub fn is_https(&self) -> bool {
        self.https
    }

    /// The host, an IPv6 address without its brackets.
    pub fn host(&self) -> &str {
        match &self.host {
            Host::Name(name) => name,
            Host::V6 { text, .. } => text,
        }
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The host, with the port when it is not the default one.
    pub fn authority(&self) -> String {
        let url = self.to_string();
        url.split_once("://")
            .map_or(url.as_str(), |(_, authority)| authority)
            .to_string()
    }

    /// `http` on port 80 of the same host, for `https` on port 443.
    pub(crate) fn plain_http(&self) -> Option<Origin> {
        (self.https && self.port == 443).then(|| Origin {
            https: false,
            host: self.host.clone(),
            port: 80,
        })
    }

    /// The address when the host is one.
    pub fn address(&self) -> Option<IpAddr> {
        match &self.host {
            Host::Name(name) => name.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
            Host::V6 { address, .. } => Some(IpAddr::V6(*address)),
        }
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.https { "https://" } else { "http://" })?;
        match &self.host {
            Host::Name(name) => f.write_str(name)?,
            Host::V6 { text, .. } => write!(f, "[{text}]")?,
        }
        if self.port != default_port(self.https) {
            write!(f, ":{}", self.port)?;
        }
        Ok(())
    }
}

fn default_port(https: bool) -> u16 {
    if https { 443 } else { 80 }
}

fn parse_port(text: &str) -> Option<u16> {
    // `parse` alone also accepts `+80`.
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok().filter(|port| *port != 0)
}

fn parse_name(name: &str) -> Result<Host, UrlError> {
    let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
    let valid_label = |label: &str| {
        (1..=63).contains(&label.len())
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if name.len() > 253 || !name.split('.').all(valid_label) {
        return Err(UrlError::Host);
    }
    // No top-level domain is a number, but resolvers read `2130706433`, `127.1`
    // and `0x7f000001` as 127.0.0.1.
    let last = name.rsplit('.').next().unwrap_or_default();
    let number = last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x");
    if number && name.parse::<Ipv4Addr>().is_err() {
        return Err(UrlError::Host);
    }
    Ok(Host::Name(name))
}

/// Why `zwei.toml` was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeError {
    Read(SafeReadError),
    NotUtf8,
    /// Not TOML, an unknown key, or a value of the wrong type.
    Parse(String),
    /// `window` comes after M9.
    Window,
    /// `rate_limit` or `concurrency` outside 1 to `max`.
    Limit {
        key: &'static str,
        max: u8,
    },
    /// `contact` or `permission_ref` with a control or invisible character.
    Text(&'static str),
    /// The URL of the target with this number, counted from 1.
    Url(usize, UrlError),
    Label(String),
    Duplicate(Origin),
    /// No file, no `[scope]`, or no `[[scope.target]]`.
    NoTarget,
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScopeError::Read(e) => write!(f, "{FILE_NAME} refused: {e}"),
            ScopeError::NotUtf8 => write!(f, "{FILE_NAME}: not UTF-8"),
            ScopeError::Parse(message) => write!(f, "{FILE_NAME}: {message}"),
            ScopeError::Window => write!(
                f,
                "{FILE_NAME}: `window` is not supported yet; remove it from [scope]"
            ),
            ScopeError::Limit { key, max } => {
                write!(f, "{FILE_NAME}: `{key}` must be from 1 to {max}")
            }
            ScopeError::Text(key) => {
                write!(f, "{FILE_NAME}: `{key}` must be one line of plain text")
            }
            ScopeError::Url(number, e) => write!(f, "{FILE_NAME}: target {number}: {e}"),
            ScopeError::Label(label) => write!(
                f,
                "{FILE_NAME}: unknown label `{}`; use production or staging",
                escape_invisible(label)
            ),
            ScopeError::Duplicate(origin) => {
                write!(f, "{FILE_NAME}: {origin} is listed more than once")
            }
            ScopeError::NoTarget => write!(
                f,
                "{FILE_NAME}: no [[scope.target]] in this folder; add one with \
                 `zwei-web init <URL>`"
            ),
        }
    }
}

impl std::error::Error for ScopeError {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScope {
    contact: Option<String>,
    permission_ref: Option<String>,
    rate_limit: Option<i64>,
    concurrency: Option<i64>,
    #[serde(default)]
    target: Vec<RawTarget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTarget {
    url: String,
    label: String,
}

/// Read the Scope from `zwei.toml` in `folder`. At least one target is needed.
pub fn load(folder: &Path, euid: Option<u32>) -> Result<Scope, ScopeError> {
    let bytes = read(folder, euid)?.ok_or(ScopeError::NoTarget)?;
    parse(&bytes)
}

/// Read the Scope from the content of `zwei.toml`. At least one target is
/// needed.
pub fn parse(bytes: &[u8]) -> Result<Scope, ScopeError> {
    parse_section(bytes)?
        .filter(|scope| !scope.targets.is_empty())
        .ok_or(ScopeError::NoTarget)
}

/// The content of `zwei.toml` in `folder`, or `None` when there is no file.
pub(crate) fn read(folder: &Path, euid: Option<u32>) -> Result<Option<Vec<u8>>, ScopeError> {
    let opts = ReadOpts {
        owner: files::owner(folder, euid),
        max_bytes: MAX_BYTES,
    };
    match safe_read(&folder.join(FILE_NAME), &opts) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(SafeReadError::Io(ErrorKind::NotFound)) => Ok(None),
        Err(e) => Err(ScopeError::Read(e)),
    }
}

/// Like [`parse`], but a section without a target is allowed, and a file
/// without the section is `None`.
pub(crate) fn parse_section(bytes: &[u8]) -> Result<Option<Scope>, ScopeError> {
    if bytes.len() as u64 > MAX_BYTES {
        return Err(ScopeError::Read(SafeReadError::TooLarge));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ScopeError::NotUtf8)?;
    // Only the message: the full error repeats lines of the file.
    let mut file: toml::Table = text.parse().map_err(|e: toml::de::Error| {
        ScopeError::Parse(format!("invalid TOML: {}", escape_invisible(e.message())))
    })?;
    let Some(section) = file.remove("scope") else {
        return Ok(None);
    };
    if section.get("window").is_some() {
        return Err(ScopeError::Window);
    }
    let raw: RawScope = section.try_into().map_err(|e: toml::de::Error| {
        ScopeError::Parse(format!("[scope]: {}", escape_invisible(e.message())))
    })?;

    let mut targets: Vec<Target> = Vec::with_capacity(raw.target.len());
    for (index, target) in raw.target.into_iter().enumerate() {
        let origin = Origin::parse(&target.url).map_err(|e| ScopeError::Url(index + 1, e))?;
        let label = Label::parse(&target.label).ok_or(ScopeError::Label(target.label))?;
        // Two entries could disagree about the label.
        if targets.iter().any(|t| t.origin == origin) {
            return Err(ScopeError::Duplicate(origin));
        }
        targets.push(Target { origin, label });
    }
    Ok(Some(Scope {
        contact: one_line("contact", raw.contact)?,
        permission_ref: one_line("permission_ref", raw.permission_ref)?,
        rate_limit: limit("rate_limit", raw.rate_limit, MAX_RATE_LIMIT)?,
        concurrency: limit("concurrency", raw.concurrency, MAX_CONCURRENCY)?,
        targets,
    }))
}

fn limit(key: &'static str, value: Option<i64>, max: u8) -> Result<u8, ScopeError> {
    match value {
        None => Ok(max),
        Some(value) => u8::try_from(value)
            .ok()
            .filter(|v| (1..=max).contains(v))
            .ok_or(ScopeError::Limit { key, max }),
    }
}

/// `contact` is sent in a request header, so a line break must not get through.
fn one_line(key: &'static str, value: Option<String>) -> Result<Option<String>, ScopeError> {
    match value {
        Some(text) if text.contains('\t') || escape_invisible(&text) != text => {
            Err(ScopeError::Text(key))
        }
        other => Ok(other),
    }
}
