//! Exposed files: only content proves a path; soft 404s and pages about files
//! are not findings, and no content or secret reaches the output.

mod lab;

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use lab::{Lab, Record, Reply, World, local};
use zwei_core::{Category, Finding, Lang, ScanEvent, Severity, Status};
use zwei_web::checks;
use zwei_web::client::Network;
use zwei_web::scan::{Ctx, Rule, scan};

const SAFE_PAGE: &[u8] = b"<!DOCTYPE html>\n<html><body><h1>Welcome</h1></body></html>\n";

const HEAD_REF: &[u8] = include_bytes!("fixtures/exposed/git/head_ref.txt");
const HEAD_SHA1: &[u8] = include_bytes!("fixtures/exposed/git/head_sha1.txt");
const HEAD_SHA256: &[u8] = include_bytes!("fixtures/exposed/git/head_sha256.txt");
const HEAD_41HEX: &[u8] = include_bytes!("fixtures/exposed/git/head_41hex.txt");
const GIT_CONFIG: &[u8] = include_bytes!("fixtures/exposed/git/config.txt");
const GIT_SAFE: &[u8] = include_bytes!("fixtures/exposed/git/safe.txt");

const SVN_ENTRIES: &[u8] = include_bytes!("fixtures/exposed/svn/entries.txt");
const SVN_WCDB: &[u8] = include_bytes!("fixtures/exposed/svn/wc.db");
const SVN_SAFE: &[u8] = include_bytes!("fixtures/exposed/svn/safe.txt");

const ENV_BASE: &[u8] = include_bytes!("fixtures/exposed/env/base.env");
const ENV_HIGH_ONLY: &[u8] = include_bytes!("fixtures/exposed/env/high_only.env");
const ENV_CRLF: &[u8] = include_bytes!("fixtures/exposed/env/crlf.env");
const ENV_BOM: &[u8] = include_bytes!("fixtures/exposed/env/bom.env");
const ENV_COMMENTS: &[u8] = include_bytes!("fixtures/exposed/env/comments.env");
const ENV_EXPORT: &[u8] = include_bytes!("fixtures/exposed/env/export.env");
const ENV_EMPTY_SECRET: &[u8] = include_bytes!("fixtures/exposed/env/empty_secret.env");
const ENV_MANY_KEYS: &[u8] = include_bytes!("fixtures/exposed/env/many_keys.env");
const ENV_HTML: &[u8] = include_bytes!("fixtures/exposed/env/html.env");
const ENV_HTML_FIRST: &[u8] = include_bytes!("fixtures/exposed/env/html_first_line.env");
const ENV_ABOUT: &[u8] = include_bytes!("fixtures/exposed/env/about.txt");
const ENV_SAFE: &[u8] = include_bytes!("fixtures/exposed/env/safe.html");
const ENV_SERVICE_POSTGRES: &[u8] = include_bytes!("fixtures/exposed/env/service_postgres.env");
const ENV_SERVICE_MYSQL: &[u8] = include_bytes!("fixtures/exposed/env/service_mysql.env");
const ENV_SERVICE_MONGO: &[u8] = include_bytes!("fixtures/exposed/env/service_mongo.env");
const ENV_SERVICE_REDIS: &[u8] = include_bytes!("fixtures/exposed/env/service_redis.env");

const AWS_CREDENTIALS: &[u8] = include_bytes!("fixtures/exposed/credentials/aws.txt");
const NPMRC: &[u8] = include_bytes!("fixtures/exposed/credentials/npmrc.txt");
const HTPASSWD_APR1: &[u8] = include_bytes!("fixtures/exposed/credentials/htpasswd_apr1.txt");
const HTPASSWD_BCRYPT: &[u8] = include_bytes!("fixtures/exposed/credentials/htpasswd_bcrypt.txt");
const HTPASSWD_SHA: &[u8] = include_bytes!("fixtures/exposed/credentials/htpasswd_sha.txt");
const ID_RSA: &[u8] = include_bytes!("fixtures/exposed/credentials/id_rsa.txt");
const WP_CONFIG: &[u8] = include_bytes!("fixtures/exposed/credentials/wp_config.txt");
const CREDENTIALS_SAFE: &[u8] = include_bytes!("fixtures/exposed/credentials/safe.txt");

const ZIP_BACKUP: &[u8] = include_bytes!("fixtures/exposed/backup/zip.bin");
const GZIP_BACKUP: &[u8] = include_bytes!("fixtures/exposed/backup/gzip.bin");
const BACKUP_SAFE: &[u8] = include_bytes!("fixtures/exposed/backup/safe.bin");

const DUMP_CREATE: &[u8] = include_bytes!("fixtures/exposed/dump/create.sql");
const DUMP_INSERT: &[u8] = include_bytes!("fixtures/exposed/dump/insert.sql");
const DUMP_MYSQLDUMP: &[u8] = include_bytes!("fixtures/exposed/dump/mysqldump.sql");
const DUMP_PGDUMP: &[u8] = include_bytes!("fixtures/exposed/dump/pg_dump.sql");
const DUMP_SAFE: &[u8] = include_bytes!("fixtures/exposed/dump/safe.sql");

const HEAPDUMP: &[u8] = include_bytes!("fixtures/exposed/heapdump/java_profile.bin");
const HEAPDUMP_SAFE: &[u8] = include_bytes!("fixtures/exposed/heapdump/safe.bin");

const ACTUATOR_ENV: &[u8] = include_bytes!("fixtures/exposed/debug/actuator_env.json");
const PHPINFO: &[u8] = include_bytes!("fixtures/exposed/debug/phpinfo.html");
const SERVER_STATUS: &[u8] = include_bytes!("fixtures/exposed/debug/server_status.txt");
const DEBUG_SAFE: &[u8] = include_bytes!("fixtures/exposed/debug/safe.txt");

const DS_STORE: &[u8] = include_bytes!("fixtures/exposed/ds_store/vulnerable.bin");
const DS_STORE_SAFE: &[u8] = include_bytes!("fixtures/exposed/ds_store/safe.bin");

const MCP_SERVERS: &[u8] = include_bytes!("fixtures/exposed/agent/mcp_servers.json");
const MCP_SERVERS_SECRET: &[u8] = include_bytes!("fixtures/exposed/agent/mcp_servers_secret.json");
const SETTINGS_PERMISSIONS: &[u8] =
    include_bytes!("fixtures/exposed/agent/settings_permissions.json");
const SETTINGS_HOOKS: &[u8] = include_bytes!("fixtures/exposed/agent/settings_hooks.json");
const SETTINGS_ENV: &[u8] = include_bytes!("fixtures/exposed/agent/settings_env.json");
const HEADERS_SECRET: &[u8] = include_bytes!("fixtures/exposed/agent/headers_secret.json");
const AGENT_MANY_KEYS: &[u8] = include_bytes!("fixtures/exposed/agent/many_keys.json");
const AGENT_SAFE: &[u8] = include_bytes!("fixtures/exposed/agent/safe.json");

/// Every fake value in the fixtures, with `FAKE` or `EXAMPLE` in it.
const FAKE_VALUES: &[&str] = &[
    "FAKEPASSWORD",
    "FAKE-SECRET-VALUE-0001",
    "FAKE-CRLF-SECRET",
    "FAKE-BOM-SECRET",
    "FAKE-COMMENTS-SECRET",
    "FAKE-EXPORT-SECRET",
    "FAKE-MANY-SECRET",
    "FAKE-HTML",
    "FAKE-HTML-FIRST",
    "FAKEABOUT",
    "FAKE-SERVICE-POSTGRES",
    "FAKE-SERVICE-MYSQL",
    "FAKE-SERVICE-MONGO",
    "FAKE-SERVICE-REDIS",
    "EXAMPLEAWSKEYIDFAKE123456",
    "EXAMPLEAWSECRETKEYFAKE1234567890",
    "EXAMPLE-NPM-TOKEN-FAKE-123",
    "exampleuser:$apr1$FAKE$examplefakehash",
    "exampleuser:$2y$10$FAKEEXAMPLEHASHVALUE",
    "exampleuser:{SHA}FAKEEXAMPLESHABASE64",
    "EXAMPLEPRIVATEKEYDATAFAKE",
    "FAKE-WP-DB-PASSWORD",
    "EXAMPLE-ZIP-BODY-FAKE",
    "FAKE-GZIP-BODY-EXAMPLE",
    "FAKE-SQL-CREATE",
    "FAKE-SQL-INSERT",
    "FAKE-SQL-DUMP1",
    "FAKE-SQL-PGDUMP",
    "FAKE-HEAP-DUMP",
    "FAKE-ACTUATOR-PASSWORD",
    "FAKE-PHPINFO-VALUE",
    "FAKE-SERVER-STATUS-VALUE",
    "FAKE-DSSTORE",
    "ghp_EXAMPLE1234567890FAKE",
    "FAKE-API-KEY-VALUE",
    "FAKE-HEADER-TOKEN",
];

struct PathCase {
    rule: &'static str,
    path: &'static str,
    vulnerable: &'static [u8],
    safe: &'static [u8],
    proof: &'static str,
    severity: Severity,
    cwe: &'static str,
    service: Option<&'static str>,
}

const CASES: &[PathCase] = &[
    PathCase {
        rule: "exposed.git",
        path: "/.git/HEAD",
        vulnerable: HEAD_REF,
        safe: GIT_SAFE,
        proof: "git HEAD file",
        severity: Severity::Critical,
        cwe: "CWE-527",
        service: None,
    },
    PathCase {
        rule: "exposed.git",
        path: "/.git/config",
        vulnerable: GIT_CONFIG,
        safe: GIT_SAFE,
        proof: "git config file",
        severity: Severity::Critical,
        cwe: "CWE-527",
        service: None,
    },
    PathCase {
        rule: "exposed.svn",
        path: "/.svn/entries",
        vulnerable: SVN_ENTRIES,
        safe: SVN_SAFE,
        proof: "svn entries file",
        severity: Severity::High,
        cwe: "CWE-527",
        service: None,
    },
    PathCase {
        rule: "exposed.svn",
        path: "/.svn/wc.db",
        vulnerable: SVN_WCDB,
        safe: SVN_SAFE,
        proof: "svn sqlite database",
        severity: Severity::High,
        cwe: "CWE-527",
        service: None,
    },
    PathCase {
        rule: "exposed.env",
        path: "/.env",
        vulnerable: ENV_BASE,
        safe: ENV_SAFE,
        proof: "env file",
        severity: Severity::Critical,
        cwe: "CWE-538",
        service: Some("postgres"),
    },
    PathCase {
        rule: "exposed.env",
        path: "/.env.local",
        vulnerable: ENV_BASE,
        safe: ENV_SAFE,
        proof: "env file",
        severity: Severity::Critical,
        cwe: "CWE-538",
        service: Some("postgres"),
    },
    PathCase {
        rule: "exposed.env",
        path: "/.env.production",
        vulnerable: ENV_BASE,
        safe: ENV_SAFE,
        proof: "env file",
        severity: Severity::Critical,
        cwe: "CWE-538",
        service: Some("postgres"),
    },
    PathCase {
        rule: "exposed.env",
        path: "/.env.backup",
        vulnerable: ENV_BASE,
        safe: ENV_SAFE,
        proof: "env file",
        severity: Severity::Critical,
        cwe: "CWE-538",
        service: Some("postgres"),
    },
    PathCase {
        rule: "exposed.env",
        path: "/.env.bak",
        vulnerable: ENV_BASE,
        safe: ENV_SAFE,
        proof: "env file",
        severity: Severity::Critical,
        cwe: "CWE-538",
        service: Some("postgres"),
    },
    PathCase {
        rule: "exposed.credentials_file",
        path: "/.aws/credentials",
        vulnerable: AWS_CREDENTIALS,
        safe: CREDENTIALS_SAFE,
        proof: "aws_access_key_id",
        severity: Severity::Critical,
        cwe: "CWE-538",
        service: None,
    },
    PathCase {
        rule: "exposed.credentials_file",
        path: "/.npmrc",
        vulnerable: NPMRC,
        safe: CREDENTIALS_SAFE,
        proof: "_authToken",
        severity: Severity::Critical,
        cwe: "CWE-538",
        service: None,
    },
    PathCase {
        rule: "exposed.credentials_file",
        path: "/.htpasswd",
        vulnerable: HTPASSWD_APR1,
        safe: CREDENTIALS_SAFE,
        proof: "htpasswd hash",
        severity: Severity::Critical,
        cwe: "CWE-538",
        service: None,
    },
    PathCase {
        rule: "exposed.credentials_file",
        path: "/id_rsa",
        vulnerable: ID_RSA,
        safe: CREDENTIALS_SAFE,
        proof: "private key header",
        severity: Severity::Critical,
        cwe: "CWE-538",
        service: None,
    },
    PathCase {
        rule: "exposed.credentials_file",
        path: "/wp-config.php.bak",
        vulnerable: WP_CONFIG,
        safe: CREDENTIALS_SAFE,
        proof: "DB_PASSWORD",
        severity: Severity::Critical,
        cwe: "CWE-538",
        service: None,
    },
    PathCase {
        rule: "exposed.backup",
        path: "/backup.zip",
        vulnerable: ZIP_BACKUP,
        safe: BACKUP_SAFE,
        proof: "zip archive",
        severity: Severity::High,
        cwe: "CWE-530",
        service: None,
    },
    PathCase {
        rule: "exposed.backup",
        path: "/site.zip",
        vulnerable: ZIP_BACKUP,
        safe: BACKUP_SAFE,
        proof: "zip archive",
        severity: Severity::High,
        cwe: "CWE-530",
        service: None,
    },
    PathCase {
        rule: "exposed.backup",
        path: "/www.zip",
        vulnerable: ZIP_BACKUP,
        safe: BACKUP_SAFE,
        proof: "zip archive",
        severity: Severity::High,
        cwe: "CWE-530",
        service: None,
    },
    PathCase {
        rule: "exposed.backup",
        path: "/backup.tar.gz",
        vulnerable: GZIP_BACKUP,
        safe: BACKUP_SAFE,
        proof: "gzip archive",
        severity: Severity::High,
        cwe: "CWE-530",
        service: None,
    },
    PathCase {
        rule: "exposed.database_dump",
        path: "/db.sql",
        vulnerable: DUMP_CREATE,
        safe: DUMP_SAFE,
        proof: "CREATE TABLE",
        severity: Severity::Critical,
        cwe: "CWE-530",
        service: None,
    },
    PathCase {
        rule: "exposed.database_dump",
        path: "/dump.sql",
        vulnerable: DUMP_INSERT,
        safe: DUMP_SAFE,
        proof: "INSERT INTO",
        severity: Severity::Critical,
        cwe: "CWE-530",
        service: None,
    },
    PathCase {
        rule: "exposed.database_dump",
        path: "/backup.sql",
        vulnerable: DUMP_MYSQLDUMP,
        safe: DUMP_SAFE,
        proof: "mysqldump header",
        severity: Severity::Critical,
        cwe: "CWE-530",
        service: None,
    },
    PathCase {
        rule: "exposed.database_dump",
        path: "/database.sql",
        vulnerable: DUMP_PGDUMP,
        safe: DUMP_SAFE,
        proof: "pg_dump header",
        severity: Severity::Critical,
        cwe: "CWE-530",
        service: None,
    },
    PathCase {
        rule: "exposed.heapdump",
        path: "/actuator/heapdump",
        vulnerable: HEAPDUMP,
        safe: HEAPDUMP_SAFE,
        proof: "JAVA PROFILE header",
        severity: Severity::Critical,
        cwe: "CWE-215",
        service: None,
    },
    PathCase {
        rule: "exposed.debug_page",
        path: "/actuator/env",
        vulnerable: ACTUATOR_ENV,
        safe: DEBUG_SAFE,
        proof: "propertySources",
        severity: Severity::High,
        cwe: "CWE-215",
        service: None,
    },
    PathCase {
        rule: "exposed.debug_page",
        path: "/phpinfo.php",
        vulnerable: PHPINFO,
        safe: DEBUG_SAFE,
        proof: "phpinfo()",
        severity: Severity::Medium,
        cwe: "CWE-215",
        service: None,
    },
    PathCase {
        rule: "exposed.debug_page",
        path: "/info.php",
        vulnerable: PHPINFO,
        safe: DEBUG_SAFE,
        proof: "phpinfo()",
        severity: Severity::Medium,
        cwe: "CWE-215",
        service: None,
    },
    PathCase {
        rule: "exposed.debug_page",
        path: "/server-status",
        vulnerable: SERVER_STATUS,
        safe: DEBUG_SAFE,
        proof: "Apache Server Status for",
        severity: Severity::Medium,
        cwe: "CWE-215",
        service: None,
    },
    PathCase {
        rule: "exposed.ds_store",
        path: "/.DS_Store",
        vulnerable: DS_STORE,
        safe: DS_STORE_SAFE,
        proof: "DS_Store header",
        severity: Severity::Medium,
        cwe: "CWE-538",
        service: None,
    },
    PathCase {
        rule: "exposed.coding_agent_config",
        path: "/.mcp.json",
        vulnerable: MCP_SERVERS,
        safe: AGENT_SAFE,
        proof: "mcpServers",
        severity: Severity::High,
        cwe: "CWE-538",
        service: None,
    },
    PathCase {
        rule: "exposed.coding_agent_config",
        path: "/.cursor/mcp.json",
        vulnerable: MCP_SERVERS_SECRET,
        safe: AGENT_SAFE,
        proof: "mcpServers",
        severity: Severity::Critical,
        cwe: "CWE-538",
        service: None,
    },
    PathCase {
        rule: "exposed.coding_agent_config",
        path: "/.claude/settings.json",
        vulnerable: SETTINGS_PERMISSIONS,
        safe: AGENT_SAFE,
        proof: "permissions",
        severity: Severity::High,
        cwe: "CWE-538",
        service: None,
    },
];

fn exposed_ids() -> BTreeSet<&'static str> {
    CASES.iter().map(|c| c.rule).collect()
}

fn serve(map: HashMap<&'static str, Vec<u8>>) -> impl Fn(&Record) -> Reply + Send + Sync + 'static {
    move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match map.get(path) {
            Some(body) => Reply::new(200, &[], body),
            None => Reply::new(404, &[], b"not found"),
        }
    }
}

fn only(id: &str) -> Vec<Rule> {
    let rules: Vec<Rule> = checks::all()
        .into_iter()
        .filter(|rule| rule.def.id == id)
        .collect();
    assert_eq!(rules.len(), 1, "rule {id}");
    rules
}

fn scan_findings(rules: &[Rule], lab: &Lab, name: &str) -> Vec<Finding> {
    let (_world, client) = local(name, lab);
    let clients = [client];
    let ctx = Ctx {
        clients: &clients,
        lang: Lang::En,
    };
    let mut found = Vec::new();
    scan(&ctx, rules, |event| {
        if let ScanEvent::Finding { finding } = event {
            found.push(finding.clone());
        }
        Ok(())
    })
    .expect("scan");
    found
}

fn finding_for_path<'a>(findings: &'a [Finding], rule: &str, path: &str) -> Vec<&'a Finding> {
    let marker = format!("path: {path}");
    findings
        .iter()
        .filter(|f| {
            f.rule_id == rule
                && (f.evidence.iter().any(|e| e == &marker)
                    || (f.status == Status::Skipped
                        && f.evidence.iter().any(|e| e.contains(&format!("{path}:")))))
        })
        .collect()
}

fn key_names(finding: &Finding) -> Vec<&str> {
    let line = finding
        .evidence
        .iter()
        .find(|e| e.starts_with("keys: "))
        .expect("keys evidence");
    line.strip_prefix("keys: ")
        .expect("keys")
        .split(", ")
        .collect()
}

fn assert_no_fake_secrets(text: &str, what: &str) {
    assert!(!text.contains("FAKE"), "{what} leaked a fake secret");
    assert!(!text.contains("EXAMPLE"), "{what} leaked an example secret");
}

fn augmented(path: &str, body: &[u8]) -> Vec<u8> {
    let is_json = path == "/actuator/env"
        || matches!(
            path,
            "/.mcp.json" | "/.cursor/mcp.json" | "/.claude/settings.json"
        );
    if is_json {
        let mut value: serde_json::Value = serde_json::from_slice(body).expect("JSON fixture");
        let markers = serde_json::Value::Array(
            FAKE_VALUES
                .iter()
                .map(|s| serde_json::Value::String((*s).to_string()))
                .collect(),
        );
        value
            .as_object_mut()
            .expect("JSON object")
            .insert("fixtureSecrets".to_string(), markers);
        return serde_json::to_vec(&value).expect("JSON");
    }
    let mut out = body.to_vec();
    let prefix = if path.starts_with("/.env") { "# " } else { "" };
    for secret in FAKE_VALUES {
        out.push(b'\n');
        out.extend_from_slice(prefix.as_bytes());
        out.extend_from_slice(secret.as_bytes());
    }
    out
}

#[test]
fn all_vulnerable_paths_are_found_without_content() {
    let map: HashMap<&'static str, Vec<u8>> = CASES
        .iter()
        .map(|case| (case.path, augmented(case.path, case.vulnerable)))
        .collect();
    let lab = Lab::http(serve(map));
    let world = World::new("exposed-vulnerable", &[&lab.url()]);
    let ran = world.run(&["scan", "--format", "jsonl"], &Network::system());
    assert_eq!(ran.code, 0, "stderr: {}", ran.stderr);
    let findings: Vec<Finding> = ran
        .stdout
        .lines()
        .map(|line| serde_json::from_str::<ScanEvent>(line).expect("a ScanEvent"))
        .filter_map(|event| match event {
            ScanEvent::Finding { finding } => Some(finding),
            _ => None,
        })
        .collect();
    assert_eq!(findings.len(), CASES.len());
    assert!(findings.iter().all(|f| f.status == Status::Fail));
    for case in CASES {
        let marker = format!("path: {}", case.path);
        let matches: Vec<&Finding> = findings
            .iter()
            .filter(|f| f.rule_id == case.rule && f.evidence.iter().any(|e| e == &marker))
            .collect();
        assert_eq!(matches.len(), 1, "{} {}", case.rule, case.path);
        let finding = matches[0];
        assert_eq!(finding.category, Category::ExposedFiles);
        assert_eq!(finding.severity, case.severity, "{}", case.path);
        assert_eq!(finding.cwe, [case.cwe]);
        assert!(finding.evidence.iter().any(|e| e == "status: 200"));
        assert!(
            finding
                .evidence
                .iter()
                .any(|e| e == &format!("proof: {}", case.proof)),
            "{}: {:?}",
            case.path,
            finding.evidence
        );
        assert_eq!(finding.service.as_deref(), case.service, "{}", case.path);
        assert!(
            finding.http.is_none()
                || finding
                    .http
                    .as_ref()
                    .is_some_and(|h| h.body_excerpt.is_empty())
        );
    }
    let audit_text: String = world
        .audit_files()
        .iter()
        .map(|path| fs::read_to_string(path).expect("audit log"))
        .collect();
    let findings_json = serde_json::to_string(&findings).expect("JSON");
    for (what, text) in [
        ("stdout", &ran.stdout),
        ("stderr", &ran.stderr),
        ("audit", &audit_text),
        ("findings", &findings_json),
    ] {
        assert_no_fake_secrets(text, what);
        assert!(!text.contains("exampleuser"), "{what} leaked a user name");
        assert!(!text.contains("PRIVATE KEY"), "{what} leaked a key");
    }
}

#[test]
fn all_safe_paths_pass_with_one_pass_per_rule() {
    let map: HashMap<&'static str, Vec<u8>> = CASES
        .iter()
        .map(|case| (case.path, case.safe.to_vec()))
        .collect();
    let lab = Lab::http(serve(map));
    let findings = scan_findings(&checks::all(), &lab, "exposed-safe");
    assert!(
        findings.iter().all(|f| f.status == Status::Pass),
        "safe paths: {:?}",
        findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.status, f.evidence.first()))
            .collect::<Vec<_>>()
    );
    assert_eq!(findings.len(), exposed_ids().len());
    let rules: BTreeSet<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert_eq!(rules, exposed_ids());
}

#[test]
fn a_start_page_answered_for_every_path_is_not_a_finding() {
    let lab = Lab::http(|_| Reply::new(200, &[], SAFE_PAGE));
    let findings = scan_findings(&checks::all(), &lab, "soft404-start");
    assert!(findings.iter().all(|f| f.status == Status::Pass));
    assert_eq!(findings.len(), exposed_ids().len());
}

#[test]
fn a_same_body_with_proof_like_text_is_still_not_a_finding() {
    let lab = Lab::http(|_| Reply::new(200, &[], HEAD_REF));
    let findings = scan_findings(&checks::all(), &lab, "soft404-proof");
    assert!(findings.iter().all(|f| f.status == Status::Pass));
    assert_eq!(findings.len(), exposed_ids().len());
}

#[test]
fn a_different_body_each_time_is_not_a_finding() {
    let count = AtomicUsize::new(0);
    let lab = Lab::http(move |_| {
        let number = count.fetch_add(1, SeqCst);
        let body = format!("<!DOCTYPE html><p>page {number}</p>");
        Reply::new(200, &[], body.as_bytes())
    });
    let findings = scan_findings(&checks::all(), &lab, "soft404-different");
    assert!(findings.iter().all(|f| f.status == Status::Pass));
    assert_eq!(findings.len(), exposed_ids().len());
}

#[test]
fn a_different_random_body_does_not_hide_a_real_proof() {
    let count = AtomicUsize::new(0);
    let lab = Lab::http(move |record| {
        let number = count.fetch_add(1, SeqCst);
        let path = record.target.split('?').next().unwrap_or_default();
        if path == "/.env" {
            Reply::new(200, &[], ENV_BASE)
        } else {
            Reply::new(404, &[], format!("not {number}").as_bytes())
        }
    });
    let findings = scan_findings(&only("exposed.env"), &lab, "env-real-proof");
    let matches = finding_for_path(&findings, "exposed.env", "/.env");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].status, Status::Fail);
}

#[test]
fn env_text_and_html_pages_are_not_findings() {
    for (index, body) in [ENV_ABOUT, ENV_HTML, ENV_HTML_FIRST]
        .into_iter()
        .enumerate()
    {
        let map = HashMap::from([("/.env", body.to_vec())]);
        let lab = Lab::http(serve(map));
        let findings = scan_findings(&only("exposed.env"), &lab, &format!("env-page-{index}"));
        assert!(
            findings.iter().all(|f| f.status == Status::Pass),
            "fixture {index}: {:?}",
            findings
                .iter()
                .map(|f| (f.status, &f.evidence))
                .collect::<Vec<_>>()
        );
        assert_eq!(findings.len(), 1);
    }
}

#[test]
fn env_crlf_bom_comments_export_and_empty_value_are_handled() {
    let map = HashMap::from([
        ("/.env", ENV_CRLF.to_vec()),
        ("/.env.local", ENV_BOM.to_vec()),
        ("/.env.production", ENV_COMMENTS.to_vec()),
        ("/.env.backup", ENV_EXPORT.to_vec()),
        ("/.env.bak", ENV_EMPTY_SECRET.to_vec()),
    ]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(&only("exposed.env"), &lab, "env-tricky");
    assert_eq!(findings.len(), 5);
    let expected = [
        ("/.env", Severity::Critical),
        ("/.env.local", Severity::Critical),
        ("/.env.production", Severity::Critical),
        ("/.env.backup", Severity::Critical),
        ("/.env.bak", Severity::High),
    ];
    for (path, severity) in expected {
        let matches = finding_for_path(&findings, "exposed.env", path);
        assert_eq!(matches.len(), 1, "{path}");
        let finding = matches[0];
        assert_eq!(finding.status, Status::Fail);
        assert_eq!(finding.severity, severity, "{path}");
        assert!(finding.evidence.iter().any(|e| e == "proof: env file"));
        assert!(finding.service.is_none(), "{path}: {:?}", finding.service);
        let keys = key_names(finding);
        assert!(keys.contains(&"SECRET_KEY"), "{path}: {keys:?}");
    }
    assert_no_fake_secrets(&serde_json::to_string(&findings).expect("JSON"), "findings");
}

#[test]
fn env_many_keys_stops_at_twenty_names() {
    let map = HashMap::from([("/.env", ENV_MANY_KEYS.to_vec())]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(&only("exposed.env"), &lab, "env-many");
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding.status, Status::Fail);
    let keys = key_names(finding);
    assert!(keys.len() <= 20, "{} key names", keys.len());
    assert!(!keys.contains(&"K25"), "{keys:?}");
    assert!(keys.contains(&"SECRET_KEY"), "{keys:?}");
    assert_no_fake_secrets(&serde_json::to_string(&findings).expect("JSON"), "findings");
}

#[test]
fn env_service_comes_from_url_scheme_or_key_prefix() {
    let map = HashMap::from([
        ("/.env", ENV_SERVICE_POSTGRES.to_vec()),
        ("/.env.local", ENV_SERVICE_MYSQL.to_vec()),
        ("/.env.production", ENV_SERVICE_MONGO.to_vec()),
        ("/.env.backup", ENV_SERVICE_REDIS.to_vec()),
        ("/.env.bak", ENV_HIGH_ONLY.to_vec()),
    ]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(&only("exposed.env"), &lab, "env-service");
    assert_eq!(findings.len(), 5);
    let expected = [
        ("/.env", Some("postgres"), Severity::Critical),
        ("/.env.local", Some("mysql"), Severity::Critical),
        ("/.env.production", Some("mongodb"), Severity::Critical),
        ("/.env.backup", Some("redis"), Severity::Critical),
        ("/.env.bak", None, Severity::High),
    ];
    for (path, service, severity) in expected {
        let matches = finding_for_path(&findings, "exposed.env", path);
        assert_eq!(matches.len(), 1, "{path}");
        let finding = matches[0];
        assert_eq!(finding.status, Status::Fail);
        assert_eq!(finding.service.as_deref(), service, "{path}");
        assert_eq!(finding.severity, severity, "{path}");
    }
    assert_no_fake_secrets(&serde_json::to_string(&findings).expect("JSON"), "findings");
}

#[test]
fn git_head_ref_sha1_and_sha256_are_proofs() {
    for (index, fixture) in [HEAD_REF, HEAD_SHA1, HEAD_SHA256].into_iter().enumerate() {
        let map = HashMap::from([
            ("/.git/HEAD", fixture.to_vec()),
            ("/.git/config", GIT_SAFE.to_vec()),
        ]);
        let lab = Lab::http(serve(map));
        let findings = scan_findings(&only("exposed.git"), &lab, &format!("git-{index}"));
        assert_eq!(findings.len(), 1);
        let matches = finding_for_path(&findings, "exposed.git", "/.git/HEAD");
        assert_eq!(matches.len(), 1, "fixture {index}");
        assert_eq!(matches[0].status, Status::Fail);
        assert!(
            matches[0]
                .evidence
                .iter()
                .any(|e| e == "proof: git HEAD file")
        );
    }
}

#[test]
fn git_head_of_another_length_is_not_a_proof() {
    let map = HashMap::from([
        ("/.git/HEAD", HEAD_41HEX.to_vec()),
        ("/.git/config", GIT_SAFE.to_vec()),
    ]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(&only("exposed.git"), &lab, "git-41hex");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Pass);
}

#[test]
fn htpasswd_apr1_bcrypt_and_sha_are_proofs() {
    for (index, fixture) in [HTPASSWD_APR1, HTPASSWD_BCRYPT, HTPASSWD_SHA]
        .into_iter()
        .enumerate()
    {
        let map = HashMap::from([("/.htpasswd", fixture.to_vec())]);
        let lab = Lab::http(serve(map));
        let findings = scan_findings(
            &only("exposed.credentials_file"),
            &lab,
            &format!("htpasswd-{index}"),
        );
        assert_eq!(findings.len(), 1);
        let matches = finding_for_path(&findings, "exposed.credentials_file", "/.htpasswd");
        assert_eq!(matches.len(), 1, "fixture {index}");
        assert_eq!(matches[0].status, Status::Fail);
        assert!(
            matches[0]
                .evidence
                .iter()
                .any(|e| e == "proof: htpasswd hash")
        );
        let json = serde_json::to_string(&findings).expect("JSON");
        assert_no_fake_secrets(&json, "findings");
        assert!(!json.contains("exampleuser"), "the user name leaked");
    }
}

#[test]
fn coding_agent_config_proofs_and_secret_severity() {
    let cases = [
        (SETTINGS_HOOKS, "hooks", Severity::High),
        (SETTINGS_ENV, "env", Severity::Critical),
        (HEADERS_SECRET, "mcpServers", Severity::Critical),
        (MCP_SERVERS_SECRET, "mcpServers", Severity::Critical),
    ];
    for (index, (fixture, proof, severity)) in cases.into_iter().enumerate() {
        let map = HashMap::from([
            ("/.mcp.json", fixture.to_vec()),
            ("/.cursor/mcp.json", fixture.to_vec()),
            ("/.claude/settings.json", fixture.to_vec()),
        ]);
        let lab = Lab::http(serve(map));
        let findings = scan_findings(
            &only("exposed.coding_agent_config"),
            &lab,
            &format!("agent-{index}"),
        );
        assert_eq!(findings.len(), 3);
        for path in ["/.mcp.json", "/.cursor/mcp.json", "/.claude/settings.json"] {
            let matches = finding_for_path(&findings, "exposed.coding_agent_config", path);
            assert_eq!(matches.len(), 1, "fixture {index} {path}");
            assert_eq!(matches[0].status, Status::Fail);
            assert_eq!(matches[0].severity, severity, "fixture {index} {path}");
            assert!(
                matches[0]
                    .evidence
                    .iter()
                    .any(|e| e == &format!("proof: {proof}")),
                "fixture {index} {path}: {:?}",
                matches[0].evidence
            );
        }
        let json = serde_json::to_string(&findings).expect("JSON");
        assert_no_fake_secrets(&json, "findings");
        assert!(!json.contains("Bearer"), "a header value leaked");
    }
}

#[test]
fn coding_agent_config_evidence_stops_at_twenty_keys() {
    let map = HashMap::from([
        ("/.mcp.json", AGENT_MANY_KEYS.to_vec()),
        ("/.cursor/mcp.json", AGENT_MANY_KEYS.to_vec()),
        ("/.claude/settings.json", AGENT_MANY_KEYS.to_vec()),
    ]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(&only("exposed.coding_agent_config"), &lab, "agent-many");
    assert_eq!(findings.len(), 3);
    for finding in &findings {
        let keys = key_names(finding);
        assert!(keys.len() <= 20, "{} key names", keys.len());
        assert!(!keys.contains(&"K25"), "{keys:?}");
    }
}

#[test]
fn a_200_mb_backup_is_not_read_to_the_end() {
    const TOTAL: usize = 200 * 1024 * 1024;
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        if path == "/backup.zip" {
            Reply::large(
                200,
                &[],
                b"PK\x03\x04",
                b"FAKE-EXAMPLE-BACKUP-CHUNK-0123456789",
                TOTAL,
            )
        } else {
            Reply::new(404, &[], b"not found")
        }
    });
    let findings = scan_findings(&only("exposed.backup"), &lab, "backup-200mb");
    assert_eq!(findings.len(), 1);
    let matches = finding_for_path(&findings, "exposed.backup", "/backup.zip");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].status, Status::Fail);
    assert!(
        matches[0]
            .evidence
            .iter()
            .any(|e| e == "proof: zip archive")
    );
    let bodies = lab.bodies();
    let body = bodies
        .iter()
        .find(|b| b.target == "/backup.zip" && b.method == "GET")
        .expect("the lab recorded the backup answer");
    assert_eq!(body.body_len, TOTAL);
    assert!(!body.read_to_end(), "sent all {} bytes", body.sent);
    assert!(
        body.sent < 16 * 1024 * 1024,
        "the client read {} bytes of {TOTAL}",
        body.sent
    );
}

#[test]
fn a_path_without_an_answer_marks_the_rule_skipped() {
    let lab = Lab::http(|record| {
        let path = record.target.split('?').next().unwrap_or_default();
        if path == "/.git/HEAD" {
            Reply::nothing()
        } else {
            Reply::new(404, &[], b"not found")
        }
    });
    let findings = scan_findings(&only("exposed.git"), &lab, "no-answer");
    assert!(!findings.iter().any(|f| f.status == Status::Pass));
    assert!(!findings.iter().any(|f| f.status == Status::Fail));
    let skipped: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Skipped)
        .collect();
    assert_eq!(skipped.len(), 1);
    assert!(skipped[0].evidence.iter().any(|e| e.contains("/.git/HEAD")));
}
