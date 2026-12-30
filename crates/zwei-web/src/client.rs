//! The one HTTP client of the Web Scanner. Every request goes through
//! [`Session`], which holds the limits, the audit log and the addresses. The
//! limits are constants; `zwei.toml` can only lower two of them.
//!
//! [`TokenClient`] can fetch the token file and nothing else. Only its
//! [`TokenClient::verify`] makes a [`Client`], so a check cannot send a request
//! to a target that is neither a Verified Target nor local.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use rustls::crypto::aws_lc_rs;
use ureq::config::Config;
use ureq::http::header::{ACCEPT_ENCODING, CONTENT_ENCODING, HeaderValue, ORIGIN, USER_AGENT};
use ureq::http::{Method, Request, Uri};
use ureq::tls::TlsConfig;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use zwei_core::verify::VERIFY_PATH;

use crate::address::{self, Refusal, Verdict};
use crate::audit::{AuditLog, Outcome};
use crate::scope::{MAX_CONCURRENCY, MAX_RATE_LIMIT, Origin, Scope};
use crate::state::{Secret, State, StateError};

/// Requests per target in one run, the token file included.
pub const MAX_REQUESTS: u32 = 300;
/// For one request, from the connection to the last byte of the answer.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// Most bytes read of an answer.
pub const MAX_BODY: usize = 1024 * 1024;
/// Most bytes read of a JavaScript file.
pub const MAX_SCRIPT: usize = 5 * 1024 * 1024;
/// This many `429` answers stop the run.
const MAX_TOO_MANY: u32 = 5;
/// From this many answers on, too many errors stop the run.
const MIN_ANSWERS: u32 = 20;
/// Addresses kept for one host, the most that `ureq` takes.
const MAX_ADDRESSES: usize = 16;

type Lookup = dyn Fn(&str) -> io::Result<Vec<IpAddr>> + Send + Sync;

/// How names are looked up and where connections go.
#[derive(Clone)]
pub struct Network {
    lookup: Arc<Lookup>,
    /// `None` for the real network.
    ways: Option<HashMap<SocketAddr, SocketAddr>>,
}

impl Network {
    /// The resolver of the system, and direct connections.
    pub fn system() -> Network {
        Network {
            lookup: Arc::new(system_lookup),
            ways: None,
        }
    }

    /// For tests: `lookup` answers instead of DNS, and a connection to a key of
    /// `ways` goes to its value. Any other address that is not loopback cannot
    /// be reached. No option or variable of the program leads here.
    pub fn for_test(
        lookup: impl Fn(&str) -> io::Result<Vec<IpAddr>> + Send + Sync + 'static,
        ways: HashMap<SocketAddr, SocketAddr>,
    ) -> Network {
        Network {
            lookup: Arc::new(lookup),
            ways: Some(ways),
        }
    }

    fn way(&self, address: SocketAddr) -> Option<SocketAddr> {
        match &self.ways {
            None => Some(address),
            Some(ways) => ways
                .get(&address)
                .copied()
                .or(Some(address).filter(|a| a.ip().is_loopback())),
        }
    }
}

/// A lookup cannot be cancelled, so it runs in a thread that is left behind
/// when it takes too long.
fn system_lookup(host: &str) -> io::Result<Vec<IpAddr>> {
    let (sender, receiver) = mpsc::channel();
    let host = host.to_string();
    thread::Builder::new().spawn(move || {
        let found = (host.as_str(), 0)
            .to_socket_addrs()
            .map(|all| all.map(|a| a.ip()).collect());
        let _ = sender.send(found);
    })?;
    receiver
        .recv_timeout(TIMEOUT)
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

/// Gives `ureq` the addresses that were judged when the session was opened, and
/// never looks up a name.
struct Pinned {
    hosts: HashMap<String, Vec<IpAddr>>,
    network: Network,
}

impl fmt::Debug for Pinned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Pinned").field(&self.hosts).finish()
    }
}

impl Resolver for Pinned {
    fn resolve(
        &self,
        uri: &Uri,
        _: &Config,
        _: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let host = uri.host().unwrap_or_default();
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let default = if uri.scheme_str() == Some("https") {
            443
        } else {
            80
        };
        let port = uri.port_u16().unwrap_or(default);
        let mut found = self.empty();
        for ip in self.hosts.get(host).into_iter().flatten() {
            if let Some(way) = self.network.way(SocketAddr::new(*ip, port)) {
                found.push(way);
            }
        }
        if found.is_empty() {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(found)
    }
}

/// Why no session was opened. Nothing was sent.
#[derive(Debug)]
pub enum SessionError {
    State(StateError),
    /// `contact` cannot be part of a header.
    Contact,
    Lookup(Origin, io::ErrorKind),
    Refused(Origin, Refusal),
    /// The TLS settings or the client could not be made.
    Setup,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SessionError::State(e) => e.fmt(f),
            SessionError::Contact => f.write_str("`contact` must be one line of plain text"),
            SessionError::Lookup(origin, e) => {
                write!(f, "{origin}: cannot look up the address of the host: {e}")
            }
            SessionError::Refused(origin, reason) => {
                write!(f, "{origin} is never scanned: {reason}")
            }
            SessionError::Setup => f.write_str("cannot set up the HTTP client"),
        }
    }
}

impl std::error::Error for SessionError {}

/// Why nothing more is sent in this run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// Five answers were `429`.
    TooManyRequests,
    /// More than 20% of at least 20 answers were 5xx or network errors.
    TooManyErrors,
    /// A line of the audit log could not be written.
    Audit,
}

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Stop::TooManyRequests => "the scan stopped after 5 answers with status 429",
            Stop::TooManyErrors => {
                "the scan stopped because more than 20% of the answers were server or network \
                 errors"
            }
            Stop::Audit => "the scan stopped because the audit log could not be written",
        })
    }
}

/// Why a request has no answer. Holds nothing that the server sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestError {
    /// Not sent.
    Stopped(Stop),
    /// Not sent: the target had its [`MAX_REQUESTS`].
    RequestCap,
    /// Not sent: the path does not start with `/`, or holds a character that a
    /// URL may not hold.
    BadPath,
    /// Not sent: the target is not `https` on port 443.
    NoPlainHttp,
    /// No complete answer within [`TIMEOUT`].
    Timeout,
    Network(&'static str),
}

impl fmt::Display for RequestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RequestError::Stopped(stop) => stop.fmt(f),
            RequestError::RequestCap => {
                write!(f, "the limit of {MAX_REQUESTS} requests per target is used")
            }
            RequestError::BadPath => f.write_str("the path is not valid in a URL"),
            RequestError::NoPlainHttp => {
                f.write_str("only an https target on port 443 is asked on port 80")
            }
            RequestError::Timeout => {
                write!(f, "no complete answer within {} seconds", TIMEOUT.as_secs())
            }
            RequestError::Network(what) => f.write_str(what),
        }
    }
}

impl std::error::Error for RequestError {}

/// What a server answered. It may hold secrets: mask before it goes anywhere.
#[derive(Clone, PartialEq, Eq)]
pub struct Answer {
    /// Without the query.
    pub url: String,
    pub status: u16,
    /// Names in lower case, in the order they were sent.
    pub headers: Vec<(String, String)>,
    pub body: Body,
    /// For a 3xx with a `Location`. It was not followed.
    pub redirect: Option<Redirect>,
}

impl Answer {
    /// Every value of the header `name`.
    pub fn header<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Only the parts that cannot hold a secret.
impl fmt::Debug for Answer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Answer")
            .field("url", &self.url)
            .field("status", &self.status)
            .field("redirect", &self.redirect)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Read {
        bytes: Vec<u8>,
        /// There was more than the limit.
        cut: bool,
    },
    /// Compressed, although the request asked for `identity`.
    Unreadable,
}

/// Where a redirect leads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Redirect {
    SameOrigin,
    OtherOrigin(Origin),
    /// The `Location` is not a URL that all browsers read in the same way.
    Unclear,
}

/// The limits, the audit log and the addresses that all targets of one run
/// share.
pub struct Session {
    agent: ureq::Agent,
    user_agent: HeaderValue,
    audit: AuditLog,
    /// Between two requests.
    interval: Duration,
    concurrency: u8,
    counts: Mutex<Counts>,
    /// Notified when a request ends.
    ended: Condvar,
}

struct Counts {
    next: Instant,
    active: u8,
    /// Per target, in the order of the Scope.
    sent: Vec<u32>,
    /// Also counts requests without an answer.
    answers: u32,
    errors: u32,
    too_many: u32,
    stop: Option<Stop>,
    /// The last request that was held back by a stop or the cap.
    held_back: Option<RequestError>,
    redirects: Vec<(String, Origin)>,
}

impl Session {
    /// Look up and judge every host of `scope`, once. Every target needs an
    /// entry in `state`. No request is sent.
    pub fn open(
        scope: &Scope,
        state: &State,
        audit: AuditLog,
        network: &Network,
    ) -> Result<Vec<TokenClient>, SessionError> {
        let secrets = state.secrets_for(scope).map_err(SessionError::State)?;
        let user_agent = user_agent(scope.contact.as_deref())?;
        let mut hosts: HashMap<String, Vec<IpAddr>> = HashMap::new();
        let mut local = Vec::with_capacity(scope.targets.len());
        for target in &scope.targets {
            let origin = &target.origin;
            if !hosts.contains_key(origin.host()) {
                let mut found = match origin.address() {
                    Some(address) => vec![address],
                    None => (network.lookup)(origin.host())
                        .map_err(|e| SessionError::Lookup(origin.clone(), e.kind()))?,
                };
                found.truncate(MAX_ADDRESSES);
                hosts.insert(origin.host().to_string(), found);
            }
            match address::judge(origin.host(), &hosts[origin.host()]) {
                Verdict::Refused(reason) => {
                    return Err(SessionError::Refused(origin.clone(), reason));
                }
                verdict => local.push(verdict == Verdict::Local),
            }
        }

        let pinned = Pinned {
            hosts,
            network: network.clone(),
        };
        // `Scope` is a plain struct, so its numbers are not trusted here.
        let rate = scope.rate_limit.clamp(1, MAX_RATE_LIMIT);
        let session = Arc::new(Session {
            agent: ureq::Agent::with_parts(config(), DefaultConnector::default(), pinned),
            user_agent,
            audit,
            interval: Duration::from_secs(1) / u32::from(rate),
            concurrency: scope.concurrency.clamp(1, MAX_CONCURRENCY),
            counts: Mutex::new(Counts {
                next: Instant::now(),
                active: 0,
                sent: vec![0; scope.targets.len()],
                answers: 0,
                errors: 0,
                too_many: 0,
                stop: None,
                held_back: None,
                redirects: Vec::new(),
            }),
            ended: Condvar::new(),
        });
        let targets = scope.targets.iter().zip(secrets).zip(local).enumerate();
        Ok(targets
            .map(|(index, ((target, secret), local))| TokenClient {
                line: Sender {
                    session: Arc::clone(&session),
                    index,
                    origin: target.origin.clone(),
                    local,
                },
                secret,
            })
            .collect())
    }

    fn counts(&self) -> MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Wait until a request to the target `index` may be sent. Returns its
    /// number and the permit, which counts as one connection until it is
    /// dropped.
    fn admit(&self, index: usize) -> Result<(u32, Permit<'_>), RequestError> {
        let mut counts = self.counts();
        loop {
            if let Some(error) = counts.held_back(index) {
                counts.held_back = Some(error.clone());
                return Err(error);
            }
            let wait = counts.next.saturating_duration_since(Instant::now());
            if counts.active >= self.concurrency {
                counts = self
                    .ended
                    .wait(counts)
                    .unwrap_or_else(PoisonError::into_inner);
            } else if !wait.is_zero() {
                // Also wakes up when another request ends: it may stop the run.
                counts = self
                    .ended
                    .wait_timeout(counts, wait)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            } else {
                counts.next = Instant::now() + self.interval;
                counts.active += 1;
                counts.sent[index] += 1;
                let number = counts.sent.iter().sum();
                return Ok((number, Permit(self)));
            }
        }
    }

    fn stop(&self, reason: Stop) -> RequestError {
        let mut counts = self.counts();
        let reason = *counts.stop.get_or_insert(reason);
        let error = RequestError::Stopped(reason);
        counts.held_back = Some(error.clone());
        error
    }
}

impl Counts {
    /// Why the target `index` gets no request now.
    fn held_back(&self, index: usize) -> Option<RequestError> {
        match self.stop {
            Some(stop) => Some(RequestError::Stopped(stop)),
            None => (self.sent[index] >= MAX_REQUESTS).then_some(RequestError::RequestCap),
        }
    }

    /// The status is also known when the answer was not `complete`.
    fn count(&mut self, status: Option<u16>, complete: bool) {
        self.answers += 1;
        self.too_many += u32::from(status == Some(429));
        self.errors += u32::from(!complete || status.is_none_or(|s| s >= 500));
        let reason = if self.too_many >= MAX_TOO_MANY {
            Stop::TooManyRequests
        } else if self.answers >= MIN_ANSWERS && self.errors * 5 > self.answers {
            Stop::TooManyErrors
        } else {
            return;
        };
        self.stop.get_or_insert(reason);
    }
}

struct Permit<'a>(&'a Session);

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        self.0.counts().active -= 1;
        self.0.ended.notify_all();
    }
}

fn config() -> Config {
    let tls = TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(aws_lc_rs::default_provider()))
        // Nothing secret is sent, and the TLS Rules report a bad certificate.
        .disable_verification(true)
        .build();
    ureq::Agent::config_builder()
        // By default ureq takes a proxy from the environment, which would then
        // connect to an address that was not judged.
        .proxy(None)
        .timeout_global(Some(TIMEOUT))
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        // An idle connection would count as one of the four, and a server that
        // closes it at the wrong moment would look like a network error.
        .max_idle_connections(0)
        .tls_config(tls)
        .build()
}

fn user_agent(contact: Option<&str>) -> Result<HeaderValue, SessionError> {
    let mut text = concat!("zweihander/", env!("CARGO_PKG_VERSION")).to_string();
    if let Some(contact) = contact.map(str::trim).filter(|c| !c.is_empty()) {
        if contact.chars().any(char::is_control) {
            return Err(SessionError::Contact);
        }
        text.push_str(&format!(" (+{contact})"));
    }
    HeaderValue::from_bytes(text.as_bytes()).map_err(|_| SessionError::Contact)
}

/// Sends requests to one target. Private: a check gets a [`Client`].
struct Sender {
    session: Arc<Session>,
    index: usize,
    origin: Origin,
    local: bool,
}

impl Sender {
    /// `base` is the origin of the target, or its port 80. `from` is the value
    /// of the `Origin` header.
    fn send(
        &self,
        method: Method,
        base: &Origin,
        path: &str,
        from: Option<&str>,
        start: Option<usize>,
    ) -> Result<Answer, RequestError> {
        let valid = |b: u8| b.is_ascii_graphic() && b != b'#';
        if !path.starts_with('/') || !path.bytes().all(valid) {
            return Err(RequestError::BadPath);
        }
        let mut request = Request::builder()
            .method(method.clone())
            .uri(format!("{base}{path}"))
            .header(USER_AGENT, self.session.user_agent.clone())
            .header(ACCEPT_ENCODING, "identity");
        if let Some(from) = from {
            request = request.header(ORIGIN, from);
        }
        let request = request.body(()).map_err(|_| RequestError::BadPath)?;
        let without_query = path.split('?').next().unwrap_or_default();
        let url = format!("{base}{without_query}");

        let session = &*self.session;
        let (number, _permit) = session.admit(self.index)?;
        let audit = &session.audit;
        if audit.request(number, method.as_str(), &url).is_err() {
            return Err(session.stop(Stop::Audit));
        }
        let (status, answer) = exchange(&session.agent, request, base, &url, start);
        let mut counts = session.counts();
        counts.count(status, answer.is_ok());
        if let Ok(Answer {
            redirect: Some(Redirect::OtherOrigin(to)),
            ..
        }) = &answer
        {
            let redirect = (url.clone(), to.clone());
            if !counts.redirects.contains(&redirect) {
                counts.redirects.push(redirect);
            }
        }
        drop(counts);
        let outcome = Outcome {
            status,
            error: answer.as_ref().err().map(ToString::to_string),
        };
        if audit
            .answer(number, method.as_str(), &url, &outcome)
            .is_err()
        {
            session.stop(Stop::Audit);
        }
        answer
    }
}

/// Send `request` and read the answer. The status is also known when the body
/// could not be read.
fn exchange(
    agent: &ureq::Agent,
    request: Request<()>,
    base: &Origin,
    url: &str,
    start: Option<usize>,
) -> (Option<u16>, Result<Answer, RequestError>) {
    let is_script_path = {
        let path = request.uri().path().to_ascii_lowercase();
        path.ends_with(".js") || path.ends_with(".mjs")
    };
    let mut response = match agent.run(request) {
        Ok(response) => response,
        Err(e) => return (None, Err(request_error(&e))),
    };
    let status = response.status().as_u16();
    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(name, value)| {
            let value = String::from_utf8_lossy(value.as_bytes());
            (name.as_str().to_string(), value.into_owned())
        })
        .collect();
    let mut answer = Answer {
        url: url.to_string(),
        status,
        headers,
        body: Body::Unreadable,
        redirect: None,
    };
    if (300..400).contains(&status) {
        let redirect = answer.header("location").next().map(|to| leads(base, to));
        answer.redirect = redirect;
    }

    let is_plain = |coding: &str| {
        coding
            .split(',')
            .map(str::trim)
            .all(|c| c.is_empty() || c.eq_ignore_ascii_case("identity"))
    };
    if answer.header(CONTENT_ENCODING.as_str()).all(is_plain) {
        let is_script = is_script_path
            || answer.header("content-type").any(|kind| {
                let kind = kind.to_ascii_lowercase();
                kind.contains("javascript") || kind.contains("ecmascript")
            });
        let allowed = if is_script { MAX_SCRIPT } else { MAX_BODY };
        let limit = start.map_or(allowed, |limit| limit.min(allowed));
        let mut bytes = Vec::new();
        // One byte more shows that there is more.
        let mut reader = response.body_mut().as_reader().take(limit as u64 + 1);
        if let Err(e) = reader.read_to_end(&mut bytes) {
            return (Some(status), Err(request_error(&ureq::Error::from(e))));
        }
        let cut = bytes.len() > limit;
        bytes.truncate(limit);
        answer.body = Body::Read { bytes, cut };
    }
    (Some(status), Ok(answer))
}

/// Where a `Location` of `base` leads.
fn leads(base: &Origin, location: &str) -> Redirect {
    let location = location.trim();
    // Browsers read a backslash as a slash and drop control characters.
    if location.contains(|c: char| c == '\\' || c.is_control()) {
        return Redirect::Unclear;
    }
    let end = |text: &str| text.find(['/', '?', '#']).unwrap_or(text.len());
    let absolute = if location.starts_with("//") {
        let scheme = if base.is_https() { "https" } else { "http" };
        format!("{scheme}:{location}")
    } else if location[..end(location)].contains(':') {
        location.to_string()
    } else {
        return Redirect::SameOrigin;
    };
    let origin = absolute.split_once("://").and_then(|(scheme, rest)| {
        let authority = &rest[..end(rest)];
        Origin::parse(&format!("{scheme}://{authority}")).ok()
    });
    match origin {
        Some(origin) if origin == *base => Redirect::SameOrigin,
        Some(origin) => Redirect::OtherOrigin(origin),
        None => Redirect::Unclear,
    }
}

/// Fixed words only: the messages of `ureq` can repeat what the server sent.
fn request_error(error: &ureq::Error) -> RequestError {
    let what = match error {
        ureq::Error::Timeout(_) => return RequestError::Timeout,
        ureq::Error::Io(e) => match e.kind() {
            io::ErrorKind::TimedOut => return RequestError::Timeout,
            io::ErrorKind::ConnectionRefused => "the connection was refused",
            io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof => "the connection was closed before the answer ended",
            _ if e.get_ref().is_some_and(|e| e.is::<rustls::Error>()) => "the TLS handshake failed",
            _ => "the connection failed",
        },
        ureq::Error::Tls(_) | ureq::Error::Rustls(_) => "the TLS handshake failed",
        ureq::Error::HostNotFound | ureq::Error::ConnectionFailed => "the connection failed",
        _ => "the answer is not valid HTTP",
    };
    RequestError::Network(what)
}

/// Why a public target is not a Verified Target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    Request(RequestError),
    /// Not 200.
    Status(u16),
    /// The file is not a plain list of tokens that holds the right one.
    Content,
}

impl fmt::Display for TokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TokenError::Request(e) => e.fmt(f),
            TokenError::Status(status @ 300..400) => write!(
                f,
                "the file answered with a redirect ({status}), which is not followed"
            ),
            TokenError::Status(status) => write!(f, "the file answered with status {status}"),
            TokenError::Content => f.write_str("the file does not hold the line, or holds more"),
        }
    }
}

impl std::error::Error for TokenError {}

/// Can fetch the token file of one target, and nothing else.
pub struct TokenClient {
    line: Sender,
    secret: Secret,
}

impl TokenClient {
    pub fn origin(&self) -> &Origin {
        &self.line.origin
    }

    /// The target is on this computer or in a private network, and needs no
    /// token.
    pub fn is_local(&self) -> bool {
        self.line.local
    }

    /// The line that the token file must hold.
    pub fn expected(&self) -> String {
        self.secret.verify_line(&self.line.origin)
    }

    /// The client for the checks, when the target proves that the user controls
    /// it or is local.
    pub fn verify(&self) -> Result<Client, TokenError> {
        let sender = &self.line;
        if !sender.local {
            let answer = sender
                .send(Method::GET, &sender.origin, VERIFY_PATH, None, None)
                .map_err(TokenError::Request)?;
            if answer.status != 200 {
                return Err(TokenError::Status(answer.status));
            }
            match &answer.body {
                Body::Read { bytes, cut: false } if holds_token(bytes, &self.expected()) => {}
                _ => return Err(TokenError::Content),
            }
        }
        Ok(Client(Sender {
            session: Arc::clone(&sender.session),
            index: sender.index,
            origin: sender.origin.clone(),
            local: sender.local,
        }))
    }
}

/// The file holds `expected`, and every other line is a token too: a page that
/// repeats what a visitor wrote is no proof. Several people may scan one site,
/// each with a token of their own.
fn holds_token(bytes: &[u8], expected: &str) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let is_token = |line: &str| {
        line.strip_prefix("zwei-verify-v1=")
            .is_some_and(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    lines.iter().all(|l| is_token(l)) && lines.contains(&expected)
}

/// Sends requests to one target that is a Verified Target or local. Only
/// [`TokenClient::verify`] makes one. It can be used from several threads.
pub struct Client(Sender);

impl Client {
    pub fn origin(&self) -> &Origin {
        &self.0.origin
    }

    pub fn is_local(&self) -> bool {
        self.0.local
    }

    /// `path` starts with `/` and may hold a query.
    pub fn get(&self, path: &str) -> Result<Answer, RequestError> {
        self.0.send(Method::GET, &self.0.origin, path, None, None)
    }

    /// Like [`Client::get`], but stops after `limit` bytes and marks the body
    /// as cut.
    pub fn get_start(&self, path: &str, limit: usize) -> Result<Answer, RequestError> {
        self.0
            .send(Method::GET, &self.0.origin, path, None, Some(limit))
    }

    pub fn head(&self, path: &str) -> Result<Answer, RequestError> {
        self.0.send(Method::HEAD, &self.0.origin, path, None, None)
    }

    /// `GET` with an `Origin` header, for the CORS check.
    pub fn get_from(&self, path: &str, origin: &str) -> Result<Answer, RequestError> {
        self.0
            .send(Method::GET, &self.0.origin, path, Some(origin), None)
    }

    /// `GET http://<same host>/` on port 80, only for an `https` target on port
    /// 443: does it redirect to https?
    pub fn get_plain_http(&self) -> Result<Answer, RequestError> {
        let base = self
            .0
            .origin
            .plain_http()
            .ok_or(RequestError::NoPlainHttp)?;
        self.0.send(Method::GET, &base, "/", None, None)
    }

    /// Why nothing more is sent to any target.
    pub fn stopped(&self) -> Option<Stop> {
        self.0.session.counts().stop
    }

    /// The redirects of this run that led to another origin, as the URL without
    /// its query and the origin.
    pub fn redirects(&self) -> Vec<(String, Origin)> {
        self.0.session.counts().redirects.clone()
    }

    /// Why this target gets no more requests.
    pub(crate) fn blocked(&self) -> Option<RequestError> {
        self.0.session.counts().held_back(self.0.index)
    }

    /// Whether a request to any target was held back since the last call.
    pub(crate) fn take_held_back(&self) -> Option<RequestError> {
        self.0.session.counts().held_back.take()
    }
}
