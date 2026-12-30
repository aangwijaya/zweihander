//! `zwei-web verify` and the check at the start of `zwei-web scan`: without the
//! right token a public target gets no request but the one for the token file.

mod lab;

use lab::{Lab, Reply, World, get_token, network};
use zwei_core::verify::VERIFY_PATH;
use zwei_core::{ScanEvent, Target};
use zwei_web::client::Network;
use zwei_web::{Env, cli};

const PUBLIC: &str = "https://example.com";
const SCAN: [&str; 3] = ["scan", "--format", "jsonl"];

/// `verify` and `scan` against a public site that answers with `reply` on
/// every path. Returns what `verify` printed.
fn refused(name: &str, reply: impl Fn(&World) -> Reply) -> String {
    let world = World::new(name, &[PUBLIC]);
    let reply = reply(&world);
    let lab = Lab::https("example.com", move |_| reply.clone());
    // Port 80 leads to the same lab, so a request there would be seen too.
    let network = network(&[("example.com", 443, &lab), ("example.com", 80, &lab)]);

    let verify = world.run(&["verify"], &network);
    assert_eq!(verify.code, 2, "{name}: {}", verify.stdout);
    assert_eq!(lab.requests(), [get_token()], "{name}");
    let line = world.line(PUBLIC);
    assert!(verify.stdout.contains(&line), "{name}: {}", verify.stdout);
    assert!(verify.stdout.contains("not verified"), "{name}");

    let scan = world.run(&SCAN, &network);
    assert_eq!(scan.code, 2, "{name}");
    assert_eq!(scan.stdout, "", "{name}: stdout carries data only");
    assert!(scan.stderr.contains(&line), "{name}: {}", scan.stderr);
    assert_eq!(lab.requests(), [get_token(), get_token()], "{name}");
    assert_eq!(lab.connections(), 2, "{name}");
    verify.stdout
}

#[test]
fn a_public_target_without_the_right_token_gets_one_request() {
    let text = refused("missing", |_| Reply::new(404, &[], b"not here"));
    assert!(text.contains("404"), "{text}");
    refused("wrong", |_| {
        Reply::ok(&format!("zwei-verify-v1={}\n", "0".repeat(64)))
    });
    refused("empty", |_| Reply::ok(""));
    refused("error-page", |world| {
        Reply::new(500, &[], world.line(PUBLIC).as_bytes())
    });
    refused("compressed", |world| {
        let gzip = ("Content-Encoding", "gzip");
        Reply::new(200, &[gzip], world.line(PUBLIC).as_bytes())
    });
    refused("no-answer", |_| Reply::nothing());
}

#[test]
fn the_line_of_another_origin_is_refused() {
    refused("other-origin", |_| {
        let other = World::new("other-origin-2", &["https://example.org"]);
        Reply::ok(&other.line("https://example.org"))
    });
    // The same secret, but another origin: the line of the same host over http.
    refused("other-scheme", |world| {
        let state = world.state();
        let parse = |url| zwei_web::scope::Origin::parse(url).expect("origin");
        let secret = state.secret(&parse(PUBLIC)).expect("state").expect("entry");
        Reply::ok(&secret.verify_line(&parse("http://example.com")))
    });
}

#[test]
fn a_redirect_on_the_token_path_is_refused() {
    let text = refused("redirect", |world| {
        let to = ("Location", "https://example.com/token.txt");
        Reply::new(302, &[to], world.line(PUBLIC).as_bytes())
    });
    assert!(text.contains("302"), "{text}");
}

/// A site that repeats what someone else wrote, such as a wiki, must not count
/// as a proof.
#[test]
fn a_page_that_contains_the_line_is_refused() {
    refused("html", |world| {
        let page = format!("<html><body>\n{}\n</body></html>", world.line(PUBLIC));
        Reply::new(200, &[("Content-Type", "text/html")], page.as_bytes())
    });
    refused("json", |world| {
        Reply::ok(&format!("{{\"echo\":\"{}\"}}", world.line(PUBLIC)))
    });
}

fn events(stdout: &str) -> Vec<ScanEvent> {
    stdout
        .lines()
        .map(|line| serde_json::from_str(line).expect("a ScanEvent"))
        .collect()
}

#[test]
fn the_right_token_allows_the_scan() {
    let world = World::new("right", &[PUBLIC]);
    // Two people may scan the same site, each with a secret of their own.
    let text = format!(
        "zwei-verify-v1={}\r\n{}\r\n\r\n",
        "a".repeat(64),
        world.line(PUBLIC)
    );
    let lab = Lab::https("example.com", move |r| match r.target.as_str() {
        VERIFY_PATH => Reply::ok(&text),
        _ => Reply::ok("page"),
    });
    let network = network(&[("example.com", 443, &lab)]);

    let verify = world.run(&["verify"], &network);
    assert_eq!((verify.code, verify.stderr.as_str()), (0, ""));
    assert_eq!(verify.stdout, "https://example.com: verified\n");

    let scan = world.run(&SCAN, &network);
    assert_eq!((scan.code, scan.stderr.as_str()), (0, ""));
    let events = events(&scan.stdout);
    let Some(ScanEvent::Started {
        target,
        zwei_version,
        ..
    }) = events.first()
    else {
        panic!("{}", scan.stdout);
    };
    let expected = Target::Web {
        targets: vec![PUBLIC.to_string()],
        mode: "passive".to_string(),
    };
    assert_eq!(*target, expected);
    assert_eq!(zwei_version, env!("CARGO_PKG_VERSION"));
    assert!(matches!(events.last(), Some(ScanEvent::Finished { .. })));
    // `scan` checks the token again.
    assert_eq!(lab.requests()[..2], [get_token(), get_token()]);
}

#[test]
fn one_target_without_a_token_stops_the_scan_of_all() {
    let good = "https://good.example";
    let world = World::new("one-bad", &[good, PUBLIC]);
    let line = world.line(good);
    let good_lab = Lab::https("good.example", move |_| Reply::ok(&line));
    let bad_lab = Lab::https("example.com", |_| Reply::ok("page"));
    let network = network(&[
        ("good.example", 443, &good_lab),
        ("example.com", 443, &bad_lab),
    ]);
    let scan = world.run(&SCAN, &network);
    assert_eq!((scan.code, scan.stdout.as_str()), (2, ""));
    assert_eq!(good_lab.requests(), [get_token()]);
    assert_eq!(bad_lab.requests(), [get_token()]);
    let verify = world.run(&["verify"], &network);
    assert_eq!(verify.code, 2);
    assert!(
        verify
            .stdout
            .starts_with("https://good.example: verified\nhttps://example.com: not verified"),
        "{}",
        verify.stdout
    );
}

#[test]
fn a_local_target_needs_a_state_entry_but_no_token() {
    let lab = Lab::http(|_| Reply::new(404, &[], b""));
    let world = World::new("local", &[&lab.url()]);
    let verify = world.run(&["verify"], &Network::system());
    assert_eq!(verify.code, 0, "{}", verify.stderr);
    assert!(verify.stdout.contains("local"), "{}", verify.stdout);
    let scan = world.run(&SCAN, &Network::system());
    assert_eq!(scan.code, 0, "{}", scan.stderr);
    assert!(!lab.requests().contains(&get_token()));

    // The same `zwei.toml` on the computer of someone who did not run `init`.
    let elsewhere = World::new("local-2", &[]);
    std::fs::copy(world.toml_path(), elsewhere.toml_path()).expect("copy");
    let before = lab.connections();
    for args in [&["verify"][..], &SCAN] {
        let ran = elsewhere.run(args, &Network::system());
        assert_eq!((ran.code, ran.stdout.as_str()), (2, ""));
        assert!(ran.stderr.contains("zwei-web init"), "{}", ran.stderr);
    }
    assert_eq!(lab.connections(), before);
}

#[test]
fn a_host_that_must_not_be_scanned_gets_no_request() {
    let lab = Lab::http(|_| Reply::ok("page"));
    let world = World::new("inside", &["http://example.com"]);
    for address in ["127.0.0.1", "169.254.169.254", "10.0.0.1"] {
        let ip: std::net::IpAddr = address.parse().expect("address");
        let ways = [(std::net::SocketAddr::new(ip, 80), lab.addr)].into();
        let network = Network::for_test(move |_| Ok(vec![ip]), ways);
        let ran = world.run(&SCAN, &network);
        assert_eq!((ran.code, ran.stdout.as_str()), (2, ""), "{address}");
        assert!(ran.stderr.contains("http://example.com"), "{}", ran.stderr);
    }
    // A name that does not exist.
    let ran = world.run(&SCAN, &network(&[]));
    assert_eq!((ran.code, ran.stdout.as_str()), (2, ""));
    assert_eq!(lab.connections(), 0);
}

#[test]
fn no_option_or_key_changes_a_limit() {
    let lab = Lab::http(|_| Reply::ok("page"));
    let world = World::new("options", &[&lab.url()]);
    let bad: [&[&str]; 7] = [
        &["scan"],
        &["scan", "--format", "json"],
        &["scan", "--format", "jsonl", "--rate-limit", "100"],
        &["scan", "--format", "jsonl", "--no-audit"],
        &["scan", "--format", "jsonl", "--insecure"],
        &["verify", "--concurrency=50"],
        &["verify", "https://example.com"],
    ];
    for args in bad {
        let ran = world.run(args, &Network::system());
        assert_eq!((ran.code, ran.stdout.as_str()), (2, ""), "{args:?}");
    }
    let text = std::fs::read_to_string(world.toml_path()).expect("zwei.toml");
    for key in [
        "rate_limit = 6",
        "rate_limit = 0",
        "concurrency = 5",
        "timeout = 60",
        "max_requests = 1000",
        "audit = false",
        "proxy = \"http://127.0.0.1:1\"",
        "contact = \"a\\r\\nX-Injected: 1\"",
        "contact = \"a\\u0007\"",
    ] {
        let with_key = text.replacen("[scope]\n", &format!("[scope]\n{key}\n"), 1);
        std::fs::write(world.toml_path(), with_key).expect("write");
        let ran = world.run(&SCAN, &Network::system());
        assert_eq!((ran.code, ran.stdout.as_str()), (2, ""), "{key}");
    }
    assert_eq!(lab.connections(), 0);
}

#[test]
fn root_is_refused_before_anything_is_written_or_sent() {
    let lab = Lab::http(|_| Reply::ok("page"));
    let world = World::new("as-root", &[&lab.url()]);
    let env = Env {
        euid: Some(0),
        ..world.env()
    };
    for args in [&["verify"][..], &SCAN] {
        let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let code = cli::run_with(&args, &env, &Network::system(), &mut stdout, &mut stderr);
        let stderr = String::from_utf8(stderr).expect("UTF-8");
        assert_eq!((code, stdout.len()), (2, 0), "{stderr}");
        assert!(stderr.contains("refusing to run as root"), "{stderr}");
    }
    assert_eq!(lab.connections(), 0);
    assert!(world.audit_files().is_empty());
}
