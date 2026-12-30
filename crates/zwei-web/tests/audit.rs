//! The audit log holds every request, and without it nothing is sent.

mod lab;

use std::fs::{self, File, Permissions};
use std::os::unix::fs::PermissionsExt;

use lab::{Lab, Reply, World, local, network};
use zwei_core::verify::VERIFY_PATH;
use zwei_web::audit::AuditLog;
use zwei_web::client::{Network, RequestError, Session, Stop};

const PUBLIC: &str = "https://example.com";

#[test]
fn every_request_of_the_lab_is_in_the_log() {
    let world = World::new("log", &[PUBLIC]);
    let line = world.line(PUBLIC);
    let lab = Lab::https("example.com", move |r| match r.target.as_str() {
        VERIFY_PATH => Reply::ok(&line),
        "/none" => Reply::nothing(),
        _ => Reply::new(404, &[("X-Header", "HEADEREXAMPLE")], b"BODYEXAMPLE"),
    });
    let client = world
        .clients(&network(&[("example.com", 443, &lab)]))
        .remove(0);
    client.get("/a?token=QUERYEXAMPLE").expect("an answer");
    client.head("/b").expect("an answer");
    client.get_from("/c", "null").expect("an answer");
    client.get("/none").expect_err("no answer");

    let lines = world.audit_lines();
    let sent: Vec<String> = lines
        .iter()
        .filter(|l| l["event"] == "request")
        .map(|l| {
            let url = l["url"].as_str().expect("url");
            let path = url.strip_prefix(PUBLIC).expect("the origin");
            format!("{} {path}", l["method"].as_str().expect("method"))
        })
        .collect();
    let received: Vec<String> = lab
        .requests()
        .iter()
        .map(|r| r.split('?').next().expect("path").to_string())
        .collect();
    assert_eq!(sent, received);
    assert_eq!(sent.len(), 5);

    // One line before each request and one after it, with the status.
    let after: Vec<_> = lines.iter().skip(1).step_by(2).collect();
    assert_eq!(lines.len(), 10);
    assert!(after.iter().all(|l| l["event"] == "answer"));
    let status: Vec<Option<u64>> = after.iter().map(|l| l["status"].as_u64()).collect();
    assert_eq!(status, [Some(200), Some(404), Some(404), Some(404), None]);
    for pair in lines.chunks(2) {
        for key in ["id", "method", "url"] {
            assert_eq!(pair[0][key], pair[1][key]);
        }
        let time = pair[0]["time"].as_str().expect("time");
        assert!(time.starts_with("20") && time.ends_with('Z'), "{time}");
    }

    let files = world.audit_files();
    let text = fs::read_to_string(&files[0]).expect("audit log");
    assert!(!text.contains("EXAMPLE"), "{text}");
    assert!(!text.contains("zwei-verify-v1"), "{text}");
    let mode = |path| fs::metadata(path).expect("metadata").permissions().mode() & 0o7777;
    assert_eq!(files.len(), 1);
    assert_eq!(mode(&files[0]), 0o600);
    assert_eq!(mode(&world.audit_folder()), 0o700);
}

#[test]
fn each_run_writes_a_file_of_its_own() {
    let lab = Lab::http(|_| Reply::ok("page"));
    let world = World::new("files", &[&lab.url()]);
    for count in 1..=3 {
        world.clients(&Network::system())[0].get("/").expect("page");
        assert_eq!(world.audit_files().len(), count);
    }
    assert_eq!(world.audit_lines().len(), 6);
}

#[test]
fn a_read_only_folder_stops_the_scan_before_the_first_request() {
    let world = World::new("read-only", &[PUBLIC]);
    let lab = Lab::https("example.com", |_| Reply::ok("page"));
    let network = network(&[("example.com", 443, &lab)]);
    let folder = world.audit_folder();
    fs::create_dir(&folder).expect("create the folder");
    fs::set_permissions(&folder, Permissions::from_mode(0o500)).expect("chmod");
    for args in [&["verify"][..], &["scan", "--format", "jsonl"]] {
        let ran = world.run(args, &network);
        assert_eq!((ran.code, ran.stdout.as_str()), (3, ""), "{args:?}");
        assert!(ran.stderr.contains("audit"), "{}", ran.stderr);
    }
    assert_eq!(lab.connections(), 0);
}

#[test]
fn a_symlink_instead_of_the_folder_is_refused() {
    let world = World::new("symlink", &[PUBLIC]);
    let target = world.env().cwd.join("logs");
    fs::create_dir(&target).expect("create the folder");
    std::os::unix::fs::symlink(&target, world.audit_folder()).expect("symlink");
    let ran = world.run(&["verify"], &network(&[]));
    assert_eq!((ran.code, ran.stdout.as_str()), (2, ""));
    assert_eq!(fs::read_dir(&target).expect("folder").count(), 0);
}

/// The log is opened, but a line cannot be written, as on a full disk.
#[test]
fn a_line_that_cannot_be_written_holds_the_request_back() {
    let lab = Lab::http(|_| Reply::ok("page"));
    let world = World::new("unwritable", &[&lab.url()]);
    let read_only = File::open(world.toml_path()).expect("open");
    let audit = AuditLog::to_file(read_only);
    let targets = Session::open(&world.scope(), &world.state(), audit, &Network::system());
    let client = targets.expect("session")[0].verify().expect("local");
    for _ in 0..2 {
        let error = client.get("/").expect_err("held back");
        assert_eq!(error, RequestError::Stopped(Stop::Audit));
    }
    assert_eq!(lab.connections(), 0);
}

#[test]
fn a_request_that_is_not_sent_is_not_in_the_log() {
    let lab = Lab::http(|_| Reply::new(429, &[], b""));
    let (world, client) = local("not-sent", &lab);
    for _ in 0..8 {
        let _ = client.get("/");
    }
    assert_eq!(lab.records().len(), 5);
    assert_eq!(world.audit_lines().len(), 10);
}
