//! The limits of the one HTTP client, proved from what the lab received.

mod lab;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::thread;
use std::time::{Duration, Instant};

use lab::{Lab, Record, Reply, World, get_token, local, local_with, network};
use zwei_core::verify::VERIFY_PATH;
use zwei_web::audit::AuditLog;
use zwei_web::client::{
    Body, Client, Network, Redirect, RequestError, Session, SessionError, Stop,
};

const MIB: usize = 1024 * 1024;
const PUBLIC: &str = "https://example.com";

/// More than `rate` requests never arrive within a second. The clocks of two
/// threads are compared, so a fifth of a second is allowed.
fn assert_rate(records: &[Record], rate: usize) {
    assert!(records.len() > rate, "too few requests to judge");
    for group in records.windows(rate + 1) {
        let time = group[rate].at - group[0].at;
        assert!(
            time >= Duration::from_millis(800),
            "{} requests in {time:?}",
            rate + 1
        );
    }
}

fn get_from_threads(clients: &[&Client], each: usize) {
    thread::scope(|scope| {
        for client in clients {
            scope.spawn(move || {
                for _ in 0..each {
                    client.get("/").expect("an answer");
                }
            });
        }
    });
}

#[test]
fn at_most_five_requests_per_second_over_all_targets() {
    let lab = Arc::new(Lab::http(|_| Reply::ok("page")));
    let same_lab = lab.url().replace("127.0.0.1", "localhost");
    let world = World::new("rate", &[&lab.url(), &same_lab]);
    let clients = world.clients(&Network::system());
    get_from_threads(&[&clients[0], &clients[1], &clients[0], &clients[1]], 3);
    assert_eq!(lab.records().len(), 12);
    assert_rate(&lab.records(), 5);
}

#[test]
fn zwei_toml_can_lower_the_rate_and_the_concurrency() {
    let lab = Lab::http(|_| Reply::ok("page").after(Duration::from_millis(700)));
    let (_world, client) = local_with("lower", &lab, "rate_limit = 2\nconcurrency = 1");
    get_from_threads(&[&client; 4], 1);
    assert_rate(&lab.records(), 2);
    assert_eq!(lab.most_at_once(), 1);
}

#[test]
fn at_most_four_requests_at_a_time() {
    let lab = Lab::http(|_| Reply::ok("page").after(Duration::from_millis(1500)));
    let (_world, client) = local("concurrency", &lab);
    get_from_threads(&[&client; 8], 1);
    assert_eq!(lab.records().len(), 8);
    assert_eq!(lab.most_at_once(), 4);
}

/// `Scope` is a plain struct, so a value that `zwei.toml` may not hold can
/// still get here. Slow answers show the concurrency; they would hide the rate,
/// so that one is judged from fast answers.
#[test]
fn a_scope_made_in_code_cannot_raise_the_limits() {
    let slow = Lab::http(|_| Reply::ok("page").after(Duration::from_millis(1500)));
    let fast = Lab::http(|_| Reply::ok("page"));
    for (name, lab) in [("raise-slow", &slow), ("raise-fast", &fast)] {
        let world = World::new(name, &[&lab.url()]);
        let mut scope = world.scope();
        (scope.rate_limit, scope.concurrency) = (255, 255);
        let client = world.open(&scope, &Network::system())[0]
            .verify()
            .expect("local");
        get_from_threads(&[&client; 7], 1);
    }
    assert_eq!(slow.most_at_once(), 4);
    assert_rate(&fast.records(), 5);
}

/// A header may hold a tab, so only the check of the session refuses it.
#[test]
fn a_scope_made_in_code_cannot_put_a_control_character_in_a_header() {
    let lab = Lab::http(|_| Reply::ok("page"));
    let world = World::new("raw-contact", &[&lab.url()]);
    let mut scope = world.scope();
    for contact in ["a\tb", "a\r\nX-Extra: b", "a\u{7f}b"] {
        scope.contact = Some(contact.to_string());
        let state = world.state();
        let audit = AuditLog::create(&state).expect("audit log");
        let error = Session::open(&scope, &state, audit, &Network::system()).err();
        assert!(
            matches!(error, Some(SessionError::Contact)),
            "{contact:?}: {error:?}"
        );
    }
    assert_eq!(lab.connections(), 0);
}

#[test]
fn five_429_answers_stop_every_target() {
    let limited = Lab::http(|_| Reply::new(429, &[], b""));
    let other = Lab::http(|_| Reply::ok("page"));
    let world = World::new("stop-429", &[&limited.url(), &other.url()]);
    let clients = world.clients(&Network::system());
    for _ in 0..5 {
        assert_eq!(clients[0].get("/").expect("an answer").status, 429);
    }
    for client in &clients {
        let error = client.get("/").expect_err("stopped");
        assert_eq!(error, RequestError::Stopped(Stop::TooManyRequests));
    }
    assert_eq!(limited.records().len(), 5);
    assert_eq!(other.connections(), 0);
}

/// 4 of 20 is 20%, which is allowed; 5 of 21 is more. An answer of 500 and a
/// connection without an answer count the same.
#[test]
fn more_than_a_fifth_of_errors_stop_the_scan() {
    let count = AtomicUsize::new(0);
    let lab = Lab::http(move |_| match count.fetch_add(1, SeqCst) {
        0 | 2 => Reply::new(500, &[], b""),
        1 | 3 | 20 => Reply::nothing(),
        _ => Reply::ok("page"),
    });
    let (_world, client) = local("stop-5xx", &lab);
    for number in 0..21 {
        let answer = client.get("/");
        assert!(
            !matches!(answer, Err(RequestError::Stopped(_))),
            "stopped before request {number}"
        );
    }
    let error = client.get("/").expect_err("stopped");
    assert_eq!(error, RequestError::Stopped(Stop::TooManyErrors));
    assert_eq!(lab.records().len(), 21);
}

/// The 20th answer is the first one that can stop the scan.
#[test]
fn errors_stop_the_scan_from_the_twentieth_answer() {
    let count = AtomicUsize::new(0);
    let lab = Lab::http(move |_| match count.fetch_add(1, SeqCst) {
        0..5 => Reply::new(500, &[], b""),
        _ => Reply::ok("page"),
    });
    let (_world, client) = local("stop-at-20", &lab);
    for _ in 0..20 {
        client.get("/").expect("an answer");
    }
    let error = client.get("/").expect_err("stopped");
    assert_eq!(error, RequestError::Stopped(Stop::TooManyErrors));
    assert_eq!(lab.records().len(), 20);
}

/// Takes a minute: the rate limit cannot be turned off, not even here.
#[test]
fn at_most_300_requests_per_target() {
    let lab = Lab::http(|_| Reply::ok("page"));
    let other = Lab::http(|_| Reply::ok("page"));
    let world = World::new("cap", &[&lab.url(), &other.url()]);
    let clients = world.clients(&Network::system());
    for _ in 0..300 {
        clients[0].get("/").expect("an answer");
    }
    let error = clients[0].get("/").expect_err("the cap");
    assert_eq!(error, RequestError::RequestCap);
    assert_eq!(lab.connections(), 300);
    assert_rate(&lab.records(), 5);
    clients[1].get("/").expect("another target has its own cap");
    assert_eq!(other.records().len(), 1);
}

fn read(body: Body) -> (usize, bool) {
    match body {
        Body::Read { bytes, cut } => (bytes.len(), cut),
        Body::Unreadable => panic!("unreadable"),
    }
}

#[test]
fn a_body_is_cut_at_1_mib_and_a_javascript_file_at_5_mib() {
    let lab = Lab::http(|r| match r.target.as_str() {
        "/exact" => Reply::new(200, &[], &vec![b'x'; MIB]),
        "/page" => Reply::new(200, &[], &vec![b'x'; MIB + 1]),
        "/app.js?v=1" => Reply::new(200, &[], &vec![b'x'; 5 * MIB]),
        _ => {
            let kind = ("Content-Type", "text/javascript; charset=utf-8");
            Reply::new(200, &[kind], &vec![b'x'; 6 * MIB])
        }
    });
    let (_world, client) = local("size", &lab);
    let get = |path: &str| read(client.get(path).expect("an answer").body);
    assert_eq!(get("/exact"), (MIB, false));
    assert_eq!(get("/page"), (MIB, true));
    assert_eq!(get("/app.js?v=1"), (5 * MIB, false));
    assert_eq!(get("/script"), (5 * MIB, true));
}

#[test]
fn get_start_stops_after_the_limit_and_marks_the_body_cut() {
    let lab = Lab::http(|r| match r.target.as_str() {
        "/big" => Reply::large(200, &[], b"prefix", b"0123456789", 200 * MIB),
        "/small" => Reply::new(200, &[], b"hello"),
        _ => Reply::new(404, &[], b"not found"),
    });
    let (world, client) = local("get-start", &lab);
    let big = client.get_start("/big", 100).expect("an answer");
    let Body::Read { bytes, cut } = big.body else {
        panic!("the body was not read");
    };
    assert_eq!(bytes.len(), 100);
    assert!(cut);
    assert!(bytes.starts_with(b"prefix"));
    let small = client.get_start("/small", 100).expect("an answer");
    let Body::Read { bytes, cut } = small.body else {
        panic!("the body was not read");
    };
    assert_eq!(bytes.as_slice(), b"hello");
    assert!(!cut);
    let body = lab
        .bodies()
        .into_iter()
        .find(|b| b.target == "/big")
        .expect("the lab recorded the large answer");
    assert_eq!(body.body_len, 200 * MIB);
    assert!(!body.read_to_end(), "sent {} bytes", body.sent);
    let urls: Vec<String> = world
        .audit_lines()
        .iter()
        .filter(|line| line["event"] == "request")
        .map(|line| line["url"].as_str().expect("url").to_string())
        .collect();
    assert_eq!(urls.len(), 2);
    assert!(urls.iter().any(|url| url.ends_with("/big")));
    assert!(urls.iter().any(|url| url.ends_with("/small")));
    assert_eq!(world.audit_lines().len(), 4);
}

#[test]
fn get_start_keeps_the_body_limits() {
    let lab = Lab::http(|_| Reply::new(200, &[], &vec![b'x'; MIB + 1]));
    let (_world, client) = local("get-start-limit", &lab);
    let body = client.get_start("/", MIB + 1000).expect("an answer").body;
    assert_eq!(read(body), (MIB, true));
}

#[test]
fn a_server_that_sends_one_byte_at_a_time_is_left_after_ten_seconds() {
    let pause = Duration::from_millis(100);
    let lab = Lab::http(move |r| {
        let reply = Reply::ok(&"x".repeat(1000));
        match r.target.as_str() {
            "/head" => reply.drip_all(pause),
            _ => reply.drip_body(pause),
        }
    });
    let (_world, client) = local("timeout", &lab);
    thread::scope(|scope| {
        for path in ["/head", "/body"] {
            let client = &client;
            scope.spawn(move || {
                let start = Instant::now();
                let error = client.get(path).expect_err("a timeout");
                assert_eq!(error, RequestError::Timeout, "{path}");
                let time = start.elapsed().as_secs_f32();
                assert!((9.5..13.0).contains(&time), "{path}: {time} s");
            });
        }
    });
}

#[test]
fn a_compressed_answer_is_unreadable_and_was_not_asked_for() {
    let lab = Lab::http(|r| {
        let encoding = r.target.trim_start_matches('/').to_string();
        Reply::new(200, &[("Content-Encoding", &encoding)], b"not really gzip")
    });
    let (_world, client) = local("compressed", &lab);
    assert_eq!(client.get("/gzip").expect("answer").body, Body::Unreadable);
    let plain = client.get("/identity").expect("answer").body;
    assert_eq!(read(plain), (15, false));
    for record in lab.records() {
        assert_eq!(record.header("accept-encoding"), Some("identity"));
    }
}

#[test]
fn a_redirect_is_shown_and_not_followed() {
    let lab = Lab::http(|r| {
        let to = match r.target.as_str() {
            "/other" => "https://Elsewhere.example/a?b=c",
            "/scheme" => "//elsewhere.example:8443/a",
            "/same" => "/next",
            _ => "/\\elsewhere.example",
        };
        Reply::new(302, &[("Location", to)], b"")
    });
    let (_world, client) = local("redirect", &lab);
    let get = |path: &str| {
        let answer = client.get(path).expect("an answer");
        assert_eq!(answer.status, 302);
        answer.redirect.expect("a redirect")
    };
    let other = |redirect: Redirect| match redirect {
        Redirect::OtherOrigin(origin) => origin.to_string(),
        found => panic!("{found:?}"),
    };
    assert_eq!(other(get("/other")), "https://elsewhere.example");
    assert_eq!(other(get("/scheme")), "http://elsewhere.example:8443");
    assert_eq!(get("/same"), Redirect::SameOrigin);
    assert_eq!(get("/odd"), Redirect::Unclear);
    assert_eq!(
        lab.requests(),
        ["GET /other", "GET /scheme", "GET /same", "GET /odd"]
    );
}

#[test]
fn a_redirect_to_another_origin_is_recorded_once_and_without_the_query() {
    let lab = Lab::http(|r| {
        let to = match r.target.as_str() {
            "/same" => "/next",
            _ => "https://elsewhere.example/a?b=c",
        };
        Reply::new(302, &[("Location", to)], b"")
    });
    let (_world, client) = local("redirect-record", &lab);
    for path in ["/same", "/a?key=1", "/a?key=2", "/b"] {
        client.get(path).expect("an answer");
    }
    let found: Vec<(String, String)> = client
        .redirects()
        .into_iter()
        .map(|(from, to)| (from, to.to_string()))
        .collect();
    let to = "https://elsewhere.example".to_string();
    let from = |path: &str| format!("{}{path}", lab.url());
    assert_eq!(found, [(from("/a"), to.clone()), (from("/b"), to)]);
}

#[test]
fn a_request_says_who_sends_it_and_nothing_else() {
    let lab = Lab::http(|_| Reply::ok("page"));
    let version = env!("CARGO_PKG_VERSION");
    let (_a, client) = local("agent", &lab);
    client.head("/a?b=c").expect("an answer");
    let (_b, client) = local_with("contact", &lab, "contact = \"security@example.com\"");
    client
        .get_from("/", "https://zwei-probe.invalid")
        .expect("an answer");

    let records = lab.records();
    assert_eq!(lab.requests(), ["HEAD /a?b=c", "GET /"]);
    let agent = |record: &Record| record.header("user-agent").map(str::to_string);
    assert_eq!(agent(&records[0]), Some(format!("zweihander/{version}")));
    assert_eq!(
        agent(&records[1]),
        Some(format!("zweihander/{version} (+security@example.com)"))
    );
    assert_eq!(records[0].header("origin"), None);
    assert_eq!(
        records[1].header("origin"),
        Some("https://zwei-probe.invalid")
    );
    for (name, _) in records.iter().flat_map(|r| &r.headers) {
        let known = ["host", "user-agent", "accept", "accept-encoding", "origin"];
        assert!(known.contains(&name.to_lowercase().as_str()), "{name}");
    }
}

#[test]
fn a_path_cannot_lead_to_another_place() {
    let lab = Lab::http(|_| Reply::ok("page"));
    let (_world, client) = local("path", &lab);
    for path in ["", "a", "@example.com/", ":1/", "/a b", "/a\r\nX: y", "?a"] {
        let error = client.get(path).expect_err("refused");
        assert_eq!(error, RequestError::BadPath, "{path:?}");
    }
    assert_eq!(lab.connections(), 0);
}

fn public_site(world: &World) -> impl Fn(&Record) -> Reply + Send + Sync + 'static {
    let line = world.line(PUBLIC);
    move |r| match r.target.as_str() {
        VERIFY_PATH => Reply::ok(&line),
        _ => Reply::ok("page"),
    }
}

/// The certificate is self-signed and for another name.
#[test]
fn a_bad_certificate_does_not_stop_the_scan() {
    let world = World::new("certificate", &[PUBLIC]);
    let lab = Lab::https("other.example", public_site(&world));
    let client = world
        .clients(&network(&[("example.com", 443, &lab)]))
        .remove(0);
    assert_eq!(client.get("/").expect("an answer").status, 200);
    assert_eq!(lab.requests(), [get_token(), "GET /".to_string()]);
}

#[test]
fn only_an_https_target_on_port_443_may_be_asked_on_port_80() {
    let world = World::new("port-80", &[PUBLIC]);
    let https = Lab::https("example.com", public_site(&world));
    let http = Lab::http(|_| Reply::new(301, &[("Location", "https://example.com/")], b""));
    let routes = [("example.com", 443, &https), ("example.com", 80, &http)];
    let client = world.clients(&network(&routes)).remove(0);
    let answer = client.get_plain_http().expect("an answer");
    assert_eq!(answer.url, "http://example.com/");
    let Some(Redirect::OtherOrigin(to)) = answer.redirect else {
        panic!("{:?}", answer.redirect);
    };
    assert_eq!(to.to_string(), PUBLIC);
    assert_eq!(http.requests(), ["GET /"]);
    assert_eq!(http.records()[0].header("host"), Some("example.com"));

    // https on another port, and http on port 443. Port 80 could be reached.
    let (tls, plain) = ("https://example.com:8443", "http://example.com:443");
    let world = World::new("no-port-80", &[tls, plain]);
    let (tls_line, plain_line) = (world.line(tls), world.line(plain));
    let tls_lab = Lab::https("example.com", move |_| Reply::ok(&tls_line));
    let plain_lab = Lab::http(move |_| Reply::ok(&plain_line));
    let routes = [
        ("example.com", 8443, &tls_lab),
        ("example.com", 443, &plain_lab),
        ("example.com", 80, &http),
    ];
    for client in world.clients(&network(&routes)) {
        let error = client.get_plain_http().expect_err("refused");
        assert_eq!(error, RequestError::NoPlainHttp, "{}", client.origin());
    }
    assert_eq!(http.connections(), 1);
}

#[test]
fn a_name_is_looked_up_once_and_its_address_is_kept() {
    let world = World::new("pin", &[PUBLIC, "http://example.com"]);
    let line = world.line("http://example.com");
    let first = Lab::https("example.com", public_site(&world));
    let first_http = Lab::http(move |_| Reply::ok(&line));
    let second = Lab::http(|_| Reply::ok("page"));
    let lookups = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&lookups);
    let address = |last: u8, port| SocketAddr::new(IpAddr::from([203, 0, 113, last]), port);
    let ways = HashMap::from([
        (address(1, 443), first.addr),
        (address(1, 80), first_http.addr),
        (address(2, 443), second.addr),
        (address(2, 80), second.addr),
    ]);
    let rebinding = Network::for_test(
        move |_| {
            let last = if counter.fetch_add(1, SeqCst) == 0 {
                1
            } else {
                2
            };
            Ok(vec![IpAddr::from([203, 0, 113, last])])
        },
        ways,
    );
    let clients = world.clients(&rebinding);
    clients[0].get("/a").expect("an answer");
    clients[1].get("/b").expect("an answer");
    assert_eq!(lookups.load(SeqCst), 1);
    assert_eq!(first.requests(), [get_token(), "GET /a".to_string()]);
    assert_eq!(first_http.requests(), [get_token(), "GET /b".to_string()]);
    assert_eq!(second.connections(), 0);
}

const PROXY_CHILD: &str = "proxy_child";

/// Runs [`proxy_child`] in a process of its own with the proxy variables set.
#[test]
fn proxy_variables_are_ignored() {
    let proxy = Lab::http(|_| Reply::ok("from the proxy"));
    let mut child = Command::new(std::env::current_exe().expect("this program"));
    child.args(["--exact", PROXY_CHILD, "--ignored", "--nocapture"]);
    for name in ["ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY"] {
        child.env(name, proxy.url());
        child.env(name.to_lowercase(), proxy.url());
    }
    child.env_remove("NO_PROXY").env_remove("no_proxy");
    let out = child.output().expect("run the child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{stdout}");
    assert!(stdout.contains("1 passed"), "{stdout}");
    assert_eq!(proxy.connections(), 0);
}

#[test]
#[ignore = "run by proxy_variables_are_ignored"]
fn proxy_child() {
    assert!(std::env::var_os("HTTP_PROXY").is_some());
    let world = World::new("proxy", &[PUBLIC, "http://example.com"]);
    let line = world.line("http://example.com");
    let https = Lab::https("example.com", public_site(&world));
    let http = Lab::http(move |_| Reply::ok(&line));
    let routes = [("example.com", 443, &https), ("example.com", 80, &http)];
    for client in world.clients(&network(&routes)) {
        client.get("/").expect("an answer");
    }
    assert_eq!(https.requests(), [get_token(), "GET /".to_string()]);
    assert_eq!(http.requests(), [get_token(), "GET /".to_string()]);
}

#[test]
fn an_error_says_nothing_that_the_server_sent() {
    let lab = Lab::http(|_| Reply::new(200, &[("Transfer-Encoding", "SECRETEXAMPLE")], b""));
    let (_world, client) = local("error-text", &lab);
    let error = client.get("/?key=SECRETEXAMPLE").expect_err("a bad answer");
    assert!(matches!(error, RequestError::Network(_)), "{error:?}");
    assert!(!format!("{error} {error:?}").contains("SECRETEXAMPLE"));
}

/// The environment is read in one place, for the folders only.
#[test]
fn no_environment_variable_changes_a_limit() -> io::Result<()> {
    let mut found = Vec::new();
    let mut folders = vec![concat!(env!("CARGO_MANIFEST_DIR"), "/src").into()];
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir::<std::path::PathBuf>(folder)? {
            let path = entry?.path();
            if path.is_dir() {
                folders.push(path);
                continue;
            }
            let text = std::fs::read_to_string(&path)?;
            for part in text.split("env::var").skip(1) {
                found.push(part.split('"').nth(1).unwrap_or_default().to_string());
            }
        }
    }
    found.sort();
    assert_eq!(found, ["HOME", "XDG_STATE_HOME"]);
    Ok(())
}
