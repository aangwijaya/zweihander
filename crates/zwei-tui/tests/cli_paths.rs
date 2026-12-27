//! M7P.3 acceptance: Attack Paths in reports and `zwei paths`.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use zwei_core::fingerprint::Matched;
use zwei_core::{
    Area, AttackPath, AttackStep, Category, Confidence, Exposure, Finding, HostInfo, Location,
    REPORT_VERSION, Report, ScanEvent, Severity, Target,
};
use zwei_tui::context::RUNS_THIS_REPO_ASSUMPTION;
use zwei_tui::host::{Machine, Trust};
use zwei_tui::paths::FINDING_OF_HOST_ASSUMPTION;

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("zwei-cli-paths-{}-{name}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        TempDir(fs::canonicalize(&dir).expect("canonical temp dir"))
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, rel: &str, content: &str) {
        let path = self.0.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(path, content).expect("write fixture file");
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn git_repo(name: &str) -> TempDir {
    let dir = TempDir::new(name);
    dir.write(".git/HEAD", "0123456789abcdef0123456789abcdef01234567\n");
    dir
}

fn home() -> TempDir {
    TempDir::new("home")
}

fn to_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

fn zwei(args: &[&str], cwd: &Path, home: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zwei"))
        .args(args)
        .current_dir(cwd)
        .env("HOME", home)
        .stdin(Stdio::null())
        .output()
        .expect("run zwei")
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).expect("stdout is utf-8")
}

fn parse_report(bytes: &[u8]) -> Report {
    serde_json::from_slice(bytes).expect("report JSON")
}

fn write_report(path: &Path, report: &Report) {
    let json = serde_json::to_string_pretty(report).expect("serialize report");
    fs::write(path, json).expect("write report");
}

fn host_target(hostname: &str) -> Target {
    Target::Host(HostInfo {
        hostname: hostname.into(),
        os: "Linux".into(),
        kernel: "6.1-FAKE".into(),
        euid: 1000,
    })
}

fn host_report(hostname: &str, findings: Vec<Finding>) -> Report {
    Report {
        version: REPORT_VERSION,
        zwei_version: "test".into(),
        targets: vec![host_target(hostname)],
        started_at: 0,
        finished_at: 1,
        findings,
        attack_paths: vec![],
        baseline_hidden: None,
        applied_context: vec![],
        suppressed: vec![],
    }
}

fn exposed_port(service: &str) -> Finding {
    Finding::new(
        "network.exposed_services",
        Area::Host,
        Category::Network,
        Severity::High,
        Exposure::Internet,
        "PostgreSQL listens on all interfaces",
    )
    .subject(None, "tcp 0.0.0.0:5432")
    .service(service)
    .cwe("CWE-1327")
    .fail()
}

fn docker_api() -> Finding {
    Finding::new(
        "network.exposed_services",
        Area::Host,
        Category::Network,
        Severity::Critical,
        Exposure::Internet,
        "Docker API listens without TLS",
    )
    .subject(None, "tcp 0.0.0.0:2375")
    .service("docker_api")
    .cwe("CWE-1327")
    .fail()
}

fn fake_db_secret() -> String {
    ["FAKE", "pass", "word123"].concat()
}

fn db_url_config() -> String {
    let scheme = ["post", "gres"].concat();
    let sep = [":", "/", "/"].concat();
    let secret = fake_db_secret();
    let host = "db.example.com:5432";
    format!("export const databaseUrl = \"{scheme}{sep}app:{secret}@{host}/shop\";\n")
}

fn repo_with_db_url_and_port(name: &str) -> TempDir {
    let repo = git_repo(name);
    repo.write("src/config.js", &db_url_config());
    repo.write(
        "docker-compose.yml",
        "services:\n  postgres:\n    image: postgres:16\n    ports:\n      - \"5432:5432\"\n",
    );
    repo
}

fn repo_with_password_and_port(name: &str) -> TempDir {
    let repo = git_repo(name);
    let env_key = ["POSTGRES", "_", "PASS", "WORD"].concat();
    let compose = format!(
        "services:\n  db:\n    image: postgres:16\n    environment:\n      {env_key}: example # {}\n    ports:\n      - \"5432:5432\"\n",
        ["FA", "KE"].concat()
    );
    repo.write("docker-compose.yml", &compose);
    repo
}

fn has_hex64(s: &str) -> bool {
    let mut run = 0;
    for c in s.chars() {
        if c.is_ascii_hexdigit() {
            run += 1;
            if run >= 64 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

#[test]
fn postgres_repo_gives_db_path_in_text_json_and_markdown_both_languages() {
    let repo = repo_with_db_url_and_port("postgres");
    let h = home();
    let secret = fake_db_secret();
    for lang in ["en", "id"] {
        let title = if lang == "en" {
            "Database login in repo opens the database"
        } else {
            "Akses login database di repo membuka isi database"
        };
        let heading = if lang == "en" {
            "Attack paths"
        } else {
            "Jalur serangan"
        };
        for format in ["text", "json", "md"] {
            let out = zwei(
                &[
                    "code",
                    to_str(repo.path()),
                    "--format",
                    format,
                    "--lang",
                    lang,
                    "--allow-root",
                ],
                repo.path(),
                h.path(),
            );
            assert_eq!(
                out.status.code(),
                Some(0),
                "{format}/{lang}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let body = stdout(&out);
            assert!(
                !body.contains(&secret),
                "{format}/{lang} leaked secret:\n{body}"
            );
            match format {
                "json" => {
                    let report = parse_report(&out.stdout);
                    let path = report
                        .attack_paths
                        .iter()
                        .find(|p| p.id == "db_password_to_data:postgres")
                        .unwrap_or_else(|| {
                            panic!("{lang} JSON lacks db path: {:#?}", report.attack_paths)
                        });
                    assert_eq!(path.title, title, "{lang}");
                }
                "text" | "md" => {
                    assert!(
                        body.contains("db_password_to_data:postgres"),
                        "{lang}/{format}:\n{body}"
                    );
                    assert!(body.contains(title), "{lang}/{format}:\n{body}");
                    assert!(body.contains(heading), "{lang}/{format}:\n{body}");
                }
                _ => unreachable!(),
            }
            if format == "md" {
                assert!(!has_hex64(&body), "fingerprint in Markdown:\n{body}");
            }
        }
    }
}

#[test]
fn code_and_host_reports_join_with_and_without_runs_this_repo() {
    let repo = git_repo("code_host");
    repo.write("src/config.js", &db_url_config());
    let h = home();
    let work = TempDir::new("code_host_work");
    let code_json = work.path().join("code.json");
    let out = zwei(
        &[
            "code",
            to_str(repo.path()),
            "--format",
            "json",
            "-o",
            to_str(&code_json),
            "--allow-root",
        ],
        repo.path(),
        h.path(),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let host_json = work.path().join("host.json");
    write_report(
        &host_json,
        &host_report("web-01", vec![exposed_port("postgres")]),
    );

    let out = zwei(
        &[
            "paths",
            to_str(&code_json),
            to_str(&host_json),
            "--format",
            "json",
        ],
        work.path(),
        h.path(),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = parse_report(&out.stdout);
    let path = report
        .attack_paths
        .iter()
        .find(|p| p.id == "db_password_to_data:postgres:web-01")
        .unwrap_or_else(|| panic!("no db path: {:#?}", report.attack_paths));
    assert_eq!(path.assumptions, [RUNS_THIS_REPO_ASSUMPTION]);
    assert!(
        report.applied_context.is_empty(),
        "{:?}",
        report.applied_context
    );

    let text = stdout(&zwei(
        &[
            "paths",
            to_str(&code_json),
            to_str(&host_json),
            "--format",
            "text",
        ],
        work.path(),
        h.path(),
    ));
    assert!(text.contains(RUNS_THIS_REPO_ASSUMPTION), "{text}");
    assert!(
        text.contains("db_password_to_data:postgres:web-01"),
        "{text}"
    );

    work.write(
        "zwei.toml",
        "[context.host.\"web-01\"]\nruns_this_repo = true\n",
    );
    let out = zwei(
        &[
            "paths",
            to_str(&code_json),
            to_str(&host_json),
            "--format",
            "json",
        ],
        work.path(),
        h.path(),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = parse_report(&out.stdout);
    let path = report
        .attack_paths
        .iter()
        .find(|p| p.id == "db_password_to_data:postgres:web-01")
        .expect("db path with runs_this_repo = true");
    assert!(path.assumptions.is_empty(), "{:?}", path.assumptions);
    let line = "host.\"web-01\".runs_this_repo = true (zwei.toml)";
    assert_eq!(
        report
            .applied_context
            .iter()
            .filter(|l| l.as_str() == line)
            .count(),
        1,
        "{:?}",
        report.applied_context
    );
    let text = stdout(&zwei(
        &[
            "paths",
            to_str(&code_json),
            to_str(&host_json),
            "--format",
            "text",
        ],
        work.path(),
        h.path(),
    ));
    assert!(!text.contains(RUNS_THIS_REPO_ASSUMPTION), "{text}");
}

fn docker_api_on(address: &str) -> Finding {
    Finding::new(
        "network.exposed_services",
        Area::Host,
        Category::Network,
        Severity::Critical,
        Exposure::Internet,
        "Docker API listens without TLS",
    )
    .subject(None, address)
    .evidence(&format!(
        "tcp {address} (Docker API): exposed; inode=1 pid=2"
    ))
    .service("docker_api")
    .cwe("CWE-1327")
    .fail()
}

/// `zwei paths` on `reports`, as `format`.
fn paths_of(name: &str, reports: &[Report], format: &str) -> String {
    let work = TempDir::new(name);
    let files: Vec<String> = (0..reports.len())
        .map(|i| to_str(&work.path().join(format!("{i}.json"))).to_string())
        .collect();
    for (file, report) in files.iter().zip(reports) {
        write_report(Path::new(file), report);
    }
    let mut args = vec!["paths", "--format", format];
    args.extend(files.iter().map(String::as_str));
    let out = zwei(&args, work.path(), home().path());
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    stdout(&out)
}

/// Two databases with one password in one file share a Fingerprint. Each path
/// names the line of its own database.
#[test]
fn a_path_names_the_finding_of_its_own_service() {
    let repo = git_repo("shared_fingerprint");
    let key = |name: &str| [name, "_PASS", "WORD"].concat();
    repo.write(
        "docker-compose.yml",
        &format!(
            "services:\n  db:\n    ports:\n      - \"27017:27017\"\n      - \"5432:5432\"\n    environment:\n      {}: example # FAKE\n      {}: example # FAKE\n",
            key("POSTGRES"),
            key("MONGO_INITDB_ROOT"),
        ),
    );
    let h = home();
    for (format, heading, postgres, mongo) in [
        (
            "text",
            "db_password_to_data:",
            "at docker-compose.yml:7 ",
            "at docker-compose.yml:8 ",
        ),
        (
            "md",
            "`db_password_to_data:",
            "`docker-compose.yml:7:",
            "`docker-compose.yml:8:",
        ),
    ] {
        let out = zwei(
            &["code", ".", "--allow-root", "--format", format],
            repo.path(),
            h.path(),
        );
        let text = stdout(&out);
        let of = |service: &str| {
            text.split_once(&format!("{heading}{service}"))
                .and_then(|(_, rest)| rest.split("T1133").next())
                .unwrap_or_else(|| panic!("no {service} path: {text}"))
                .to_string()
        };
        let (pg, mg) = (of("postgres"), of("mongodb"));
        assert!(pg.contains(postgres) && !pg.contains(mongo), "{pg}");
        assert!(mg.contains(mongo) && !mg.contains(postgres), "{mg}");
    }
}

#[test]
fn a_host_finding_is_shown_with_its_address() {
    let host = [host_report("web-01", vec![docker_api_on("0.0.0.0:2375")])];
    let text = paths_of("host_place_text", &host, "text");
    assert!(
        text.contains("without TLS at tcp 0.0.0.0:2375 (Docker API): exposed\n"),
        "{text}"
    );
    let md = paths_of("host_place_md", &host, "md");
    assert!(
        md.contains("without TLS — `tcp 0.0.0.0:2375 (Docker API): exposed`"),
        "{md}"
    );
}

#[test]
fn five_paths_and_five_findings_are_shown_and_the_rest_is_counted() {
    let hosts: Vec<Report> = (1..=7)
        .map(|n| host_report(&format!("web-{n:02}"), vec![docker_api_on("0.0.0.0:2375")]))
        .collect();
    for format in ["text", "md"] {
        let out = paths_of("many_paths", &hosts, format);
        assert!(out.contains("docker_api_to_root:web-05"), "{out}");
        assert!(!out.contains("docker_api_to_root:web-06"), "{out}");
        assert!(out.contains("\nand 2 more\n"), "{out}");
    }

    let ports = (1..=8)
        .map(|n| docker_api_on(&format!("10.0.0.{n}:2375")))
        .collect();
    let one = [host_report("web-01", ports)];
    let text = paths_of("many_findings", &one, "text");
    assert_eq!(text.matches("supporting Finding: ").count(), 5, "{text}");
    assert!(text.contains("       and 3 more\n"), "{text}");
    let md = paths_of("many_findings", &one, "md");
    assert!(md.contains("    - and 3 more\n"), "{md}");
}

#[test]
fn questions_follow_the_paths_only_when_there_are_some() {
    let mut both = host_report("web-01", vec![docker_api_on("0.0.0.0:2375")]);
    both.targets.push(host_target("web-02"));
    for (format, heading) in [
        ("text", "\nQuestions for the owner:\n"),
        ("md", "\n## Questions for the owner\n"),
    ] {
        let out = paths_of("questions", std::slice::from_ref(&both), format);
        let (_, questions) = out.split_once(heading).expect("questions section");
        assert!(questions.contains(FINDING_OF_HOST_ASSUMPTION), "{out}");
        assert!(questions.contains("2 depend on it"), "{out}");
        let none = paths_of("no_questions", &[host_report("web-01", vec![])], format);
        assert!(!none.contains("Questions for the owner"), "{none}");
        assert!(!none.contains("Attack paths"), "{none}");
    }
}

/// Two saved Reports of one Host can both record the same answer.
#[test]
fn an_answer_that_two_reports_record_is_listed_once() {
    let line = zwei_tui::context::applied_runs_this_repo("web-01", true);
    let mut first = host_report("web-01", vec![docker_api_on("0.0.0.0:2375")]);
    first.applied_context = vec!["repo_visibility = private (zwei.toml)".into(), line.clone()];
    let mut second = host_report("web-01", vec![exposed_port("postgres")]);
    second.applied_context = vec![line.clone()];
    let joined = parse_report(paths_of("answer_twice", &[first, second], "json").as_bytes());
    assert_eq!(
        joined.applied_context,
        ["repo_visibility = private (zwei.toml)".to_string(), line]
    );
}

#[test]
fn two_host_reports_join_and_merged_report_gets_the_host_assumption() {
    let h = home();
    let work = TempDir::new("two_hosts");
    let a = work.path().join("a.json");
    let b = work.path().join("b.json");
    write_report(&a, &host_report("web-01", vec![docker_api()]));
    write_report(&b, &host_report("web-02", vec![]));

    let out = zwei(
        &["paths", to_str(&a), to_str(&b), "--format", "json"],
        work.path(),
        h.path(),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let joined = parse_report(&out.stdout);
    let ids: Vec<&str> = joined.attack_paths.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, ["docker_api_to_root:web-01"]);
    assert!(joined.attack_paths[0].assumptions.is_empty());
    assert_eq!(joined.targets.len(), 2);

    let merged = work.path().join("merged.json");
    fs::write(&merged, serde_json::to_string_pretty(&joined).unwrap()).unwrap();
    let out = zwei(
        &["paths", to_str(&merged), "--format", "json"],
        work.path(),
        h.path(),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = parse_report(&out.stdout);
    let mut ids: Vec<&str> = report.attack_paths.iter().map(|p| p.id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(
        ids,
        ["docker_api_to_root:web-01", "docker_api_to_root:web-02"]
    );
    for path in &report.attack_paths {
        assert_eq!(path.assumptions, [FINDING_OF_HOST_ASSUMPTION]);
    }
    let text = stdout(&zwei(
        &["paths", to_str(&merged), "--format", "text"],
        work.path(),
        h.path(),
    ));
    assert!(text.contains(FINDING_OF_HOST_ASSUMPTION), "{text}");
}

#[test]
fn sarif_and_fail_on_are_the_same_with_and_without_paths() {
    let repo = repo_with_db_url_and_port("sarif");
    let h = home();
    let work = TempDir::new("sarif_work");
    let out = zwei(
        &[
            "code",
            to_str(repo.path()),
            "--format",
            "json",
            "--allow-root",
        ],
        repo.path(),
        h.path(),
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let report = parse_report(&out.stdout);
    assert!(!report.attack_paths.is_empty());

    let with_paths = work.path().join("with.json");
    write_report(&with_paths, &report);
    let mut without = report.clone();
    without.attack_paths.clear();
    let without_paths = work.path().join("without.json");
    write_report(&without_paths, &without);

    let a = zwei(
        &["--report", to_str(&with_paths), "--format", "sarif"],
        work.path(),
        h.path(),
    );
    let b = zwei(
        &["--report", to_str(&without_paths), "--format", "sarif"],
        work.path(),
        h.path(),
    );
    assert_eq!(a.status.code(), Some(0), "{a:?}");
    assert_eq!(b.status.code(), Some(0), "{b:?}");
    assert_eq!(a.stdout, b.stdout, "SARIF bytes changed with paths");

    for level in ["critical", "high", "medium", "low", "info"] {
        let with = zwei(
            &[
                "--report",
                to_str(&with_paths),
                "--fail-on",
                level,
                "--format",
                "json",
            ],
            work.path(),
            h.path(),
        );
        let without = zwei(
            &[
                "--report",
                to_str(&without_paths),
                "--fail-on",
                level,
                "--format",
                "json",
            ],
            work.path(),
            h.path(),
        );
        assert_eq!(
            with.status.code(),
            without.status.code(),
            "--fail-on {level} changed with paths"
        );
    }
}

#[test]
fn markdown_has_no_fingerprint_no_output_has_the_secret_and_control_chars_are_escaped() {
    let repo = repo_with_db_url_and_port("escape");
    let h = home();
    let out = zwei(
        &[
            "code",
            to_str(repo.path()),
            "--format",
            "json",
            "--allow-root",
        ],
        repo.path(),
        h.path(),
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let report = parse_report(&out.stdout);

    let md = stdout(&zwei(
        &[
            "code",
            to_str(repo.path()),
            "--format",
            "md",
            "--allow-root",
        ],
        repo.path(),
        h.path(),
    ));
    for finding in &report.findings {
        assert!(
            !md.contains(&finding.fingerprint),
            "fingerprint in Markdown:\n{md}"
        );
    }
    assert!(!has_hex64(&md), "hex64 in Markdown:\n{md}");
    for format in ["text", "json", "md"] {
        let body = stdout(&zwei(
            &[
                "code",
                to_str(repo.path()),
                "--format",
                format,
                "--allow-root",
            ],
            repo.path(),
            h.path(),
        ));
        assert!(!body.contains(&fake_db_secret()), "{format} leaked secret");
    }

    let finding = Finding::new(
        "secrets.evil",
        Area::Code,
        Category::Secrets,
        Severity::High,
        Exposure::Internet,
        "Evil\n# FAKE\u{1b}[31m<img src=x>",
    )
    .place(Location {
        file: "src/evil\u{1b}[31m.ts\n# FAKE".into(),
        line: 1,
        column: 2,
        snippet: vec![],
    })
    .matched(Matched::Plain("evil"))
    .assume("assumed\n# FAKE\u{202e}")
    .fail();
    let path = AttackPath {
        id: "evil_path:db".into(),
        entry: Exposure::Internet,
        target_asset: "db".into(),
        title: "Evil path\n# FAKE\u{1b}[31m<img src=y>".into(),
        attacker: "attacker\n# FAKE".into(),
        missing_control: "control\u{1b}[31m".into(),
        impact: "impact\n# FAKE".into(),
        steps: vec![AttackStep {
            fingerprints: vec![finding.fingerprint.clone()],
            gains: "g\n# FAKE".into(),
            technique: "T\u{1b}[31m".into(),
            text: "step\n# FAKE\u{1b}[31m".into(),
        }],
        score: 50,
        confidence: Confidence::High,
        break_here: "break\n# FAKE\u{1b}[31m".into(),
        assumptions: vec!["path assumption\n# FAKE\u{202e}".into()],
        needs_manual_pentest: false,
    };
    let mut hostile = Report {
        version: REPORT_VERSION,
        zwei_version: "test".into(),
        targets: vec![Target::Codebase {
            path: ".".into(),
            git_commit: None,
            files_scanned: 1,
            coverage: zwei_core::Coverage::default(),
        }],
        started_at: 0,
        finished_at: 1,
        findings: vec![finding],
        attack_paths: vec![path],
        baseline_hidden: None,
        applied_context: vec![],
        suppressed: vec![],
    };
    hostile.version = REPORT_VERSION;
    let hostile_file = h.path().join("hostile.json");
    write_report(&hostile_file, &hostile);

    for format in ["text", "md"] {
        let out = zwei(
            &["--report", to_str(&hostile_file), "--format", format],
            repo.path(),
            h.path(),
        );
        assert_eq!(out.status.code(), Some(0), "{format}: {out:?}");
        let body = stdout(&out);
        assert!(!body.contains('\u{1b}'), "{format}: raw ESC:\n{body}");
        assert!(!body.contains('\u{202e}'), "{format}: raw bidi:\n{body}");
        assert!(
            !body.lines().any(|l| l.starts_with("# FAKE")),
            "{format}: heading injection:\n{body}"
        );
        assert!(body.contains("\\u{1B}"), "{format}: ESC not shown:\n{body}");
        assert!(
            body.contains("Evil path") && body.contains("attacker"),
            "{format}: path missing:\n{body}"
        );
    }
}

#[test]
fn baseline_keeps_a_path_with_a_new_finding_and_removes_it_when_all_are_old() {
    let repo = repo_with_password_and_port("baseline");
    let h = home();
    let work = TempDir::new("baseline_work");
    let out = zwei(
        &[
            "code",
            to_str(repo.path()),
            "--format",
            "json",
            "--allow-root",
        ],
        repo.path(),
        h.path(),
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let full = parse_report(&out.stdout);
    let ids: Vec<&str> = full.attack_paths.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        ["db_password_to_data:postgres"],
        "{:#?}",
        full.attack_paths
    );
    let hidden = full
        .findings
        .iter()
        .find(|f| f.rule_id == "config.default_credentials")
        .expect("default credentials finding");
    let new = full
        .findings
        .iter()
        .find(|f| f.rule_id == "config.compose_db_port_public")
        .expect("compose port finding");

    let mut one = full.clone();
    one.findings
        .retain(|f| f.rule_id == "config.default_credentials");
    assert_eq!(one.findings.as_slice(), std::slice::from_ref(hidden));
    let base_one = work.path().join("one.json");
    write_report(&base_one, &one);
    let base_all = work.path().join("all.json");
    write_report(&base_all, &full);
    let full_file = work.path().join("full.json");
    write_report(&full_file, &full);

    let out = zwei(
        &[
            "code",
            to_str(repo.path()),
            "--baseline",
            to_str(&base_one),
            "--format",
            "json",
            "--allow-root",
        ],
        repo.path(),
        h.path(),
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let kept = parse_report(&out.stdout);
    let ids: Vec<&str> = kept.attack_paths.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, ["db_password_to_data:postgres"]);
    assert!(
        kept.findings.iter().any(|f| f == new),
        "new port Finding is still reported: {:#?}",
        kept.findings
    );
    assert!(
        !kept.findings.iter().any(|f| f == hidden),
        "baseline hid the old credentials Finding: {:#?}",
        kept.findings
    );

    let text = stdout(&zwei(
        &[
            "code",
            to_str(repo.path()),
            "--baseline",
            to_str(&base_one),
            "--format",
            "text",
            "--allow-root",
        ],
        repo.path(),
        h.path(),
    ));
    assert!(text.contains("Attack paths"), "{text}");
    assert!(text.contains("db_password_to_data:postgres"), "{text}");
    assert!(text.contains("hidden by baseline"), "{text}");
    assert!(!text.contains(&hidden.fingerprint), "{text}");

    let md = stdout(&zwei(
        &[
            "code",
            to_str(repo.path()),
            "--baseline",
            to_str(&base_one),
            "--format",
            "md",
            "--allow-root",
        ],
        repo.path(),
        h.path(),
    ));
    assert!(md.contains("## Attack paths"), "{md}");
    assert!(md.contains("hidden by baseline"), "{md}");
    assert!(!md.contains(&hidden.fingerprint), "{md}");

    let out = zwei(
        &[
            "code",
            to_str(repo.path()),
            "--baseline",
            to_str(&base_all),
            "--format",
            "json",
            "--allow-root",
        ],
        repo.path(),
        h.path(),
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let empty = parse_report(&out.stdout);
    assert!(empty.attack_paths.is_empty(), "{:#?}", empty.attack_paths);
    let text = stdout(&zwei(
        &[
            "code",
            to_str(repo.path()),
            "--baseline",
            to_str(&base_all),
            "--format",
            "text",
            "--allow-root",
        ],
        repo.path(),
        h.path(),
    ));
    assert!(!text.contains("Attack paths"), "{text}");
    let md = stdout(&zwei(
        &[
            "code",
            to_str(repo.path()),
            "--baseline",
            to_str(&base_all),
            "--format",
            "md",
            "--allow-root",
        ],
        repo.path(),
        h.path(),
    ));
    assert!(!md.contains("## Attack paths"), "{md}");

    // `zwei paths` applies the same baseline rule to rebuilt paths.
    let out = zwei(
        &[
            "paths",
            to_str(&full_file),
            "--baseline",
            to_str(&base_one),
            "--format",
            "json",
        ],
        work.path(),
        h.path(),
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let kept = parse_report(&out.stdout);
    assert_eq!(
        kept.attack_paths
            .iter()
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>(),
        ["db_password_to_data:postgres"]
    );
    let out = zwei(
        &[
            "paths",
            to_str(&full_file),
            "--baseline",
            to_str(&base_all),
            "--format",
            "json",
        ],
        work.path(),
        h.path(),
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(parse_report(&out.stdout).attack_paths.is_empty());
}

#[test]
fn paths_errors_and_same_report_twice_counts_once() {
    let h = home();
    let work = TempDir::new("paths_misc");
    let report = repo_with_db_url_and_port("paths_misc_repo");
    let out = zwei(
        &[
            "code",
            to_str(report.path()),
            "--format",
            "json",
            "--allow-root",
        ],
        report.path(),
        h.path(),
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let file = work.path().join("r.json");
    write_report(&file, &parse_report(&out.stdout));

    let once = zwei(
        &["paths", to_str(&file), "--format", "json"],
        work.path(),
        h.path(),
    );
    let twice = zwei(
        &["paths", to_str(&file), to_str(&file), "--format", "json"],
        work.path(),
        h.path(),
    );
    assert_eq!(
        once.stdout, twice.stdout,
        "same Report twice changed output"
    );
    let r = parse_report(&twice.stdout);
    assert_eq!(r.targets.len(), 1, "{:#?}", r.targets);

    let missing = work.path().join("missing.json");
    let out = zwei(
        &["paths", to_str(&missing), "--format", "json"],
        work.path(),
        h.path(),
    );
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty());

    let newer = work.path().join("newer.json");
    let mut value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
    value["version"] = serde_json::json!(REPORT_VERSION + 1);
    fs::write(&newer, serde_json::to_string(&value).unwrap()).unwrap();
    let out = zwei(
        &["paths", to_str(&newer), "--format", "json"],
        work.path(),
        h.path(),
    );
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty());

    let out = zwei(&["paths"], work.path(), h.path());
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let out = zwei(
        &["paths", to_str(&file), "--format", "sarif"],
        work.path(),
        h.path(),
    );
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

// ---- real `zwei` run with Code and Host -------------------------------------

const CHILD_ROOT: &str = "ZWEI_CLI_PATHS_ROOT";
const CHILD_ARGS: &str = "ZWEI_CLI_PATHS_ARGS";

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

/// The child process of [`runs_this_repo_is_recorded_once_in_a_real_run`].
#[test]
fn child() {
    let Ok(root) = std::env::var(CHILD_ROOT) else {
        return;
    };
    let root = PathBuf::from(root);
    let args: Vec<String> = std::env::var(CHILD_ARGS)
        .expect("args env")
        .split('\n')
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    let me = fs::metadata(&root).expect("root metadata").uid();
    let is_root = move |uid: u32| uid == me;
    let scanner = root.join("sbin/zwei-host");
    let sudo = root.join("sudo");
    let machine = Machine {
        platform: "linux",
        scanner: Some(&scanner),
        trust: Trust {
            is_root: &is_root,
            top: &root,
        },
        sudo: &sudo,
    };
    std::process::exit(i32::from(zwei_tui::run_on(&args, &machine)));
}

fn host_jsonl(hostname: &str, findings: Vec<Finding>) -> String {
    let mut lines = Vec::new();
    let started = ScanEvent::Started {
        target: host_target(hostname),
        total_rules: 1,
        started_at: 1_765_000_000,
        zwei_version: "test".into(),
    };
    lines.push(serde_json::to_string(&started).unwrap());
    for finding in findings {
        let event = ScanEvent::Finding { finding };
        lines.push(serde_json::to_string(&event).unwrap());
    }
    let finished = ScanEvent::Finished {
        finished_at: 1_765_000_001,
    };
    lines.push(serde_json::to_string(&finished).unwrap());
    lines.join("\n") + "\n"
}

#[test]
fn runs_this_repo_is_recorded_once_in_a_real_run_and_after_zwei_paths() {
    let root = TempDir::new("real_run");
    fs::create_dir_all(root.path().join("sbin")).unwrap();
    let home = root.path().join("home");
    let repo = root.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    chmod(root.path(), 0o755);
    chmod(&root.path().join("sbin"), 0o755);
    fs::write(
        repo.join(".git/HEAD"),
        "0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    fs::write(repo.join("src/config.js"), db_url_config()).unwrap();
    fs::write(
        repo.join("zwei.toml"),
        "[context.host.\"web-01\"]\nruns_this_repo = true\n",
    )
    .unwrap();
    let jsonl = root.path().join("scan.jsonl");
    fs::write(&jsonl, host_jsonl("web-01", vec![exposed_port("postgres")])).unwrap();
    let scanner = root.path().join("sbin/zwei-host");
    fs::write(
        &scanner,
        format!("#!/bin/sh\nexec /bin/cat '{}'\n", jsonl.display()),
    )
    .unwrap();
    chmod(&scanner, 0o755);
    let sudo = root.path().join("sudo");
    fs::write(&sudo, "#!/bin/sh\nexit 0\n").unwrap();
    chmod(&sudo, 0o755);

    let report_file = root.path().join("report.json");
    let args = [
        "--format",
        "json",
        "-o",
        to_str(&report_file),
        "--allow-root",
    ]
    .join("\n");
    let out = Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", "child", "--nocapture", "--test-threads=1"])
        .env(CHILD_ROOT, root.path())
        .env(CHILD_ARGS, &args)
        .env("HOME", &home)
        .current_dir(&repo)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run child");
    assert_eq!(
        out.status.code(),
        Some(0),
        "child failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = parse_report(&fs::read(&report_file).expect("report written"));
    let line = zwei_tui::context::applied_runs_this_repo("web-01", true);
    assert_eq!(
        report
            .applied_context
            .iter()
            .filter(|l| *l == &line)
            .count(),
        1,
        "{:?}",
        report.applied_context
    );
    let path = report
        .attack_paths
        .iter()
        .find(|p| p.id == "db_password_to_data:postgres:web-01")
        .unwrap_or_else(|| panic!("no host db path: {:#?}", report.attack_paths));
    assert!(path.assumptions.is_empty(), "{:?}", path.assumptions);

    let out = zwei(
        &["paths", to_str(&report_file), "--format", "json"],
        &repo,
        &home,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "zwei paths failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let again = parse_report(&out.stdout);
    assert_eq!(
        again.applied_context.iter().filter(|l| *l == &line).count(),
        1,
        "{:?}",
        again.applied_context
    );
    let path = again
        .attack_paths
        .iter()
        .find(|p| p.id == "db_password_to_data:postgres:web-01")
        .expect("path after zwei paths");
    assert!(path.assumptions.is_empty(), "{:?}", path.assumptions);
}
