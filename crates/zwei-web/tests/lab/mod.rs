//! The test lab: a small HTTP and HTTPS server on `127.0.0.1` that records
//! every request, and a folder with a `zwei.toml` and a state folder. No test
//! reaches another computer.

// Each test file uses its own part of the lab.
#![allow(dead_code)]

use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustls::crypto::aws_lc_rs;
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use serde_json::Value;
use zwei_core::verify::VERIFY_PATH;
use zwei_web::audit::AuditLog;
use zwei_web::client::{Client, Network, Session, TokenClient};
use zwei_web::scope::{self, Origin, Scope};
use zwei_web::state::State;
use zwei_web::{Env, cli};

/// One request as the server read it.
#[derive(Debug, Clone)]
pub struct Record {
    pub at: Instant,
    pub method: String,
    /// Path and query.
    pub target: String,
    pub headers: Vec<(String, String)>,
}

impl Record {
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut found = self
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name));
        let value = found.next().map(|(_, value)| value.as_str());
        assert!(found.next().is_none(), "{name} was sent twice");
        value
    }
}

/// What the server sends back.
#[derive(Debug, Clone)]
pub struct Reply {
    bytes: Vec<u8>,
    head: usize,
    wait: Duration,
    /// After this many bytes, one byte at a time with this pause.
    drip: Option<(usize, Duration)>,
    /// After `bytes`, repeat the chunk until this many body bytes were sent.
    fill: Option<(Vec<u8>, usize)>,
}

impl Reply {
    pub fn new(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Reply {
        let mut head = format!("HTTP/1.1 {status} Test\r\nConnection: close\r\n");
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        Reply {
            head: head.len(),
            bytes: [head.as_bytes(), body].concat(),
            wait: Duration::ZERO,
            drip: None,
            fill: None,
        }
    }

    pub fn ok(body: &str) -> Reply {
        Reply::new(200, &[], body.as_bytes())
    }

    /// A body of `total_body` bytes that is never held in memory: `prefix` and
    /// then `chunk` repeated until the body is complete.
    pub fn large(
        status: u16,
        headers: &[(&str, &str)],
        prefix: &[u8],
        chunk: &[u8],
        total_body: usize,
    ) -> Reply {
        assert!(!chunk.is_empty(), "chunk must not be empty");
        assert!(prefix.len() <= total_body, "prefix is longer than the body");
        let mut head = format!("HTTP/1.1 {status} Test\r\nConnection: close\r\n");
        for (name, value) in headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        head.push_str(&format!("Content-Length: {total_body}\r\n\r\n"));
        Reply {
            head: head.len(),
            bytes: [head.as_bytes(), prefix].concat(),
            wait: Duration::ZERO,
            drip: None,
            fill: Some((chunk.to_vec(), total_body)),
        }
    }

    /// Close the connection without an answer.
    pub fn nothing() -> Reply {
        Reply {
            bytes: Vec::new(),
            head: 0,
            wait: Duration::ZERO,
            drip: None,
            fill: None,
        }
    }

    pub fn after(mut self, wait: Duration) -> Reply {
        self.wait = wait;
        self
    }

    pub fn drip_all(mut self, pause: Duration) -> Reply {
        self.drip = Some((0, pause));
        self
    }

    pub fn drip_body(mut self, pause: Duration) -> Reply {
        self.drip = Some((self.head, pause));
        self
    }

    /// The first `at_once` body bytes, then one byte at a time.
    pub fn drip_after(mut self, at_once: usize, pause: Duration) -> Reply {
        self.drip = Some((self.head + at_once, pause));
        self
    }

    fn body_len(&self) -> usize {
        match &self.fill {
            Some((_, total)) => *total,
            None => self.bytes.len().saturating_sub(self.head),
        }
    }
}

/// How much of one answer body the server managed to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BodySent {
    pub target: String,
    pub method: String,
    pub body_len: usize,
    pub sent: usize,
}

impl BodySent {
    pub fn read_to_end(&self) -> bool {
        self.sent >= self.body_len
    }
}

type Handler = dyn Fn(&Record) -> Reply + Send + Sync;

#[derive(Default)]
struct Seen {
    records: Mutex<Vec<Record>>,
    bodies: Mutex<Vec<BodySent>>,
    connections: AtomicUsize,
    now: AtomicUsize,
    most: AtomicUsize,
}

pub struct Lab {
    pub addr: SocketAddr,
    seen: Arc<Seen>,
}

impl Lab {
    pub fn http(handler: impl Fn(&Record) -> Reply + Send + Sync + 'static) -> Lab {
        Lab::serve(None, Arc::new(handler))
    }

    /// HTTPS with a new self-signed certificate for `name`.
    pub fn https(name: &str, handler: impl Fn(&Record) -> Reply + Send + Sync + 'static) -> Lab {
        let made = rcgen::generate_simple_self_signed([name.to_string()]).expect("certificate");
        let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key.into())
            .expect("server certificate");
        Lab::serve(Some(Arc::new(config)), Arc::new(handler))
    }

    fn serve(tls: Option<Arc<ServerConfig>>, handler: Arc<Handler>) -> Lab {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind 127.0.0.1");
        let addr = listener.local_addr().expect("local address");
        let seen = Arc::new(Seen::default());
        let shared = Arc::clone(&seen);
        thread::spawn(move || {
            for socket in listener.incoming().flatten() {
                shared.connections.fetch_add(1, SeqCst);
                let (tls, handler, seen) = (tls.clone(), handler.clone(), shared.clone());
                thread::spawn(move || {
                    // The client may hang up at any time.
                    let _ = match tls {
                        None => answer(socket, &*handler, &seen).map(|_| ()),
                        Some(config) => answer_tls(socket, config, &*handler, &seen),
                    };
                });
            }
        });
        Lab { addr, seen }
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub fn records(&self) -> Vec<Record> {
        self.seen.records.lock().expect("records").clone()
    }

    /// `GET /path?query` for every request, in order.
    pub fn requests(&self) -> Vec<String> {
        let line = |r: Record| format!("{} {}", r.method, r.target);
        self.records().into_iter().map(line).collect()
    }

    pub fn connections(&self) -> usize {
        self.seen.connections.load(SeqCst)
    }

    /// What the server wrote of each answer body.
    pub fn bodies(&self) -> Vec<BodySent> {
        self.seen.bodies.lock().expect("bodies").clone()
    }

    /// The most requests that waited for their answer at the same time.
    pub fn most_at_once(&self) -> usize {
        self.seen.most.load(SeqCst)
    }
}

fn answer_tls(
    socket: TcpStream,
    config: Arc<ServerConfig>,
    handler: &Handler,
    seen: &Seen,
) -> io::Result<()> {
    let connection = ServerConnection::new(config).map_err(io::Error::other)?;
    let mut stream = answer(StreamOwned::new(connection, socket), handler, seen)?;
    stream.conn.send_close_notify();
    stream.flush()
}

fn answer<S: Read + Write>(stream: S, handler: &Handler, seen: &Seen) -> io::Result<S> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(reader.into_inner());
    }
    let mut first = line.split_whitespace().map(str::to_string);
    let (method, target) = (first.next(), first.next());
    let mut headers = Vec::new();
    loop {
        line.clear();
        reader.read_line(&mut line)?;
        let Some((name, value)) = line.trim_end().split_once(": ") else {
            break;
        };
        headers.push((name.to_string(), value.to_string()));
    }
    let record = Record {
        at: Instant::now(),
        method: method.unwrap_or_default(),
        target: target.unwrap_or_default(),
        headers,
    };
    seen.records.lock().expect("records").push(record.clone());
    seen.most
        .fetch_max(seen.now.fetch_add(1, SeqCst) + 1, SeqCst);
    let mut reply = handler(&record);
    thread::sleep(reply.wait);
    // Before the answer: the client may send the next request right after it.
    seen.now.fetch_sub(1, SeqCst);
    if record.method == "HEAD" {
        reply.bytes.truncate(reply.head);
    }

    let mut stream = reader.into_inner();
    let body_len = reply.body_len();
    let (sent, result) = write_reply(&mut stream, &reply);
    seen.bodies.lock().expect("bodies").push(BodySent {
        target: record.target.clone(),
        method: record.method.clone(),
        body_len,
        sent,
    });
    result?;
    Ok(stream)
}

fn write_reply<S: Write>(stream: &mut S, reply: &Reply) -> (usize, io::Result<()>) {
    let mut total = 0usize;
    let result = write_reply_inner(stream, reply, &mut total);
    let body = total.saturating_sub(reply.head).min(reply.body_len());
    (body, result)
}

fn write_reply_inner<S: Write>(stream: &mut S, reply: &Reply, total: &mut usize) -> io::Result<()> {
    if let Some((chunk, total_body)) = &reply.fill {
        write_counted(stream, &reply.bytes, total)?;
        stream.flush()?;
        let mut body = total.saturating_sub(reply.head);
        while body < *total_body {
            let take = (*total_body - body).min(chunk.len());
            write_counted(stream, &chunk[..take], total)?;
            body = total.saturating_sub(reply.head);
            stream.flush()?;
        }
        return Ok(());
    }
    let (at_once, pause) = reply.drip.unwrap_or((reply.bytes.len(), Duration::ZERO));
    write_counted(stream, &reply.bytes[..at_once], total)?;
    stream.flush()?;
    for byte in &reply.bytes[at_once..] {
        thread::sleep(pause);
        write_counted(stream, &[*byte], total)?;
        stream.flush()?;
    }
    Ok(())
}

fn write_counted<S: Write>(stream: &mut S, mut data: &[u8], total: &mut usize) -> io::Result<()> {
    while !data.is_empty() {
        match stream.write(data) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => {
                *total += n;
                data = &data[n..];
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// A network in which each host has a public address of its own, and
/// connections to the listed ports end at a lab. Nothing else can be reached.
pub fn network(routes: &[(&str, u16, &Lab)]) -> Network {
    let mut names: HashMap<String, IpAddr> = HashMap::new();
    let mut ways = HashMap::new();
    for (host, port, lab) in routes {
        let last = 10 + u8::try_from(names.len()).expect("few hosts");
        let address = *names
            .entry(host.to_string())
            .or_insert(IpAddr::from([203, 0, 113, last]));
        ways.insert(SocketAddr::new(address, *port), lab.addr);
    }
    Network::for_test(
        move |host| {
            let address = names.get(host).ok_or(io::ErrorKind::NotFound)?;
            Ok(vec![*address])
        },
        ways,
    )
}

/// `<tmp>/repo` with a `zwei.toml`, and `<tmp>/home` with the state.
pub struct World(PathBuf);

impl World {
    /// Run `zwei-web init` for each URL.
    pub fn new(name: &str, urls: &[&str]) -> World {
        let dir = std::env::temp_dir().join(format!("zwei-web-lab-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("repo/.git")).expect("create the repo");
        fs::create_dir_all(dir.join("home")).expect("create the home");
        let world = World(dir.canonicalize().expect("canonical"));
        for url in urls {
            let ran = world.run(&["init", url], &network(&[]));
            assert_eq!(ran.code, 0, "{url}: {}", ran.stderr);
        }
        world
    }

    pub fn env(&self) -> Env {
        Env {
            cwd: self.0.join("repo"),
            home: Some(self.0.join("home")),
            xdg_state_home: None,
            euid: Some(fs::metadata(&self.0).expect("metadata").uid()),
        }
    }

    pub fn toml_path(&self) -> PathBuf {
        self.0.join("repo/zwei.toml")
    }

    /// Add keys to `[scope]`.
    pub fn with_keys(self, keys: &str) -> World {
        let text = fs::read_to_string(self.toml_path()).expect("zwei.toml");
        let text = text.replacen("[scope]\n", &format!("[scope]\n{keys}\n"), 1);
        fs::write(self.toml_path(), text).expect("write zwei.toml");
        self
    }

    pub fn state(&self) -> State {
        State::locate(&self.env()).expect("state")
    }

    pub fn scope(&self) -> Scope {
        scope::load(&self.env().cwd, self.env().euid).expect("scope")
    }

    /// The line that `url` has to publish.
    pub fn line(&self, url: &str) -> String {
        let origin = Origin::parse(url).expect("origin");
        let secret = self.state().secret(&origin).expect("read the state");
        secret.expect("an entry").verify_line(&origin)
    }

    pub fn open(&self, scope: &Scope, network: &Network) -> Vec<TokenClient> {
        let state = self.state();
        let audit = AuditLog::create(&state).expect("audit log");
        Session::open(scope, &state, audit, network).expect("session")
    }

    /// The clients of all targets, which must all be proved or local.
    pub fn clients(&self, network: &Network) -> Vec<Client> {
        let targets = self.open(&self.scope(), network);
        targets
            .iter()
            .map(|target| target.verify().expect("verified"))
            .collect()
    }

    pub fn run(&self, args: &[&str], network: &Network) -> Ran {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = cli::run_with(&args, &self.env(), network, &mut stdout, &mut stderr);
        Ran {
            code,
            stdout: String::from_utf8(stdout).expect("UTF-8"),
            stderr: String::from_utf8(stderr).expect("UTF-8"),
        }
    }

    pub fn audit_folder(&self) -> PathBuf {
        self.state().folder().join("audit")
    }

    pub fn audit_files(&self) -> Vec<PathBuf> {
        let Ok(entries) = fs::read_dir(self.audit_folder()) else {
            return Vec::new();
        };
        let mut files: Vec<PathBuf> = entries.map(|e| e.expect("entry").path()).collect();
        files.sort();
        files
    }

    /// Every line of every audit log.
    pub fn audit_lines(&self) -> Vec<Value> {
        let mut lines = Vec::new();
        for file in self.audit_files() {
            let text = fs::read_to_string(file).expect("audit log");
            lines.extend(
                text.lines()
                    .map(|l| serde_json::from_str::<Value>(l).expect("a JSON line")),
            );
        }
        lines
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub struct Ran {
    pub code: u8,
    pub stdout: String,
    pub stderr: String,
}

/// The one client of a new world whose only target is `lab`, a local target.
pub fn local(name: &str, lab: &Lab) -> (World, Client) {
    local_with(name, lab, "")
}

pub fn local_with(name: &str, lab: &Lab, keys: &str) -> (World, Client) {
    let world = World::new(name, &[&lab.url()]).with_keys(keys);
    let client = world.clients(&Network::system()).remove(0);
    (world, client)
}

pub fn get_token() -> String {
    format!("GET {VERIFY_PATH}")
}
