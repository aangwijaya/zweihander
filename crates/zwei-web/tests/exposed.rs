//! Exposed files: only content proves a path; soft 404s and pages about files
//! are not findings, and no content or secret reaches the output.

mod lab;

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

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
const ENV_ESCAPED_QUOTE: &[u8] = include_bytes!("fixtures/exposed/env/escaped_quote.env");
const ENV_TRIPLE_QUOTED: &[u8] = include_bytes!("fixtures/exposed/env/triple_quoted.env");
const ENV_BACKTICK: &[u8] = include_bytes!("fixtures/exposed/env/backtick.env");
const ENV_BASE64_UNQUOTED: &[u8] = include_bytes!("fixtures/exposed/env/base64_unquoted.env");
const NPMRC_VARIABLE: &[u8] = include_bytes!("fixtures/exposed/credentials/npmrc_variable.txt");
const NPMRC_EMPTY: &[u8] = include_bytes!("fixtures/exposed/credentials/npmrc_empty.txt");
const ENV_SERVICE_POSTGRES: &[u8] = include_bytes!("fixtures/exposed/env/service_postgres.env");
const ENV_SERVICE_MYSQL: &[u8] = include_bytes!("fixtures/exposed/env/service_mysql.env");
const ENV_SERVICE_MONGO: &[u8] = include_bytes!("fixtures/exposed/env/service_mongo.env");
const ENV_SERVICE_REDIS: &[u8] = include_bytes!("fixtures/exposed/env/service_redis.env");
const ENV_PRIVATE_QUOTED: &[u8] = include_bytes!("fixtures/exposed/env/private_key_quoted.env");
const ENV_PRIVATE_UNQUOTED: &[u8] = include_bytes!("fixtures/exposed/env/private_key_unquoted.env");
const ENV_MULTILINE: &[u8] = include_bytes!("fixtures/exposed/env/multiline_quoted.env");
const ENV_LONG_NAME: &[u8] = include_bytes!("fixtures/exposed/env/long_name.env");
const ENV_PUBLIC_NAMES: &[u8] = include_bytes!("fixtures/exposed/env/public_names.env");
const ENV_AUTH_KEY: &[u8] = include_bytes!("fixtures/exposed/env/auth_key.env");
const ENV_PASS_DB: &[u8] = include_bytes!("fixtures/exposed/env/pass_db.env");
const ENV_PASS_MAIL: &[u8] = include_bytes!("fixtures/exposed/env/pass_mail.env");
const ENV_PASS_SMTP: &[u8] = include_bytes!("fixtures/exposed/env/pass_smtp.env");
const ENV_MULTILINE_COMMENT: &[u8] = include_bytes!("fixtures/exposed/env/multiline_comment.env");
const ENV_PRIVATE_KEY_COMMENT: &[u8] =
    include_bytes!("fixtures/exposed/env/private_key_comment.env");

const AWS_CREDENTIALS: &[u8] = include_bytes!("fixtures/exposed/credentials/aws.txt");
const NPMRC: &[u8] = include_bytes!("fixtures/exposed/credentials/npmrc.txt");
const HTPASSWD_APR1: &[u8] = include_bytes!("fixtures/exposed/credentials/htpasswd_apr1.txt");
const HTPASSWD_BCRYPT: &[u8] = include_bytes!("fixtures/exposed/credentials/htpasswd_bcrypt.txt");
const HTPASSWD_SHA: &[u8] = include_bytes!("fixtures/exposed/credentials/htpasswd_sha.txt");
const ID_RSA: &[u8] = include_bytes!("fixtures/exposed/credentials/id_rsa.txt");
const WP_CONFIG: &[u8] = include_bytes!("fixtures/exposed/credentials/wp_config.txt");
const CREDENTIALS_SAFE: &[u8] = include_bytes!("fixtures/exposed/credentials/safe.txt");
const HTPASSWD_ABOUT: &[u8] = include_bytes!("fixtures/exposed/credentials/htpasswd_about.txt");
const WP_HTML_PREFIX: &[u8] = include_bytes!("fixtures/exposed/credentials/wp_html_prefix.txt");

const ZIP_BACKUP: &[u8] = include_bytes!("fixtures/exposed/backup/zip.bin");
const GZIP_BACKUP: &[u8] = include_bytes!("fixtures/exposed/backup/gzip.bin");
const BACKUP_SAFE: &[u8] = include_bytes!("fixtures/exposed/backup/safe.bin");

const DUMP_CREATE: &[u8] = include_bytes!("fixtures/exposed/dump/create.sql");
const DUMP_INSERT: &[u8] = include_bytes!("fixtures/exposed/dump/insert.sql");
const DUMP_MYSQLDUMP: &[u8] = include_bytes!("fixtures/exposed/dump/mysqldump.sql");
const DUMP_PGDUMP: &[u8] = include_bytes!("fixtures/exposed/dump/pg_dump.sql");
const DUMP_SAFE: &[u8] = include_bytes!("fixtures/exposed/dump/safe.sql");
const DUMP_HTML_PREFIX: &[u8] = include_bytes!("fixtures/exposed/dump/html_prefix.sql");
const DUMP_HTML_PREFIX_UPPER: &[u8] = include_bytes!("fixtures/exposed/dump/html_prefix_upper.sql");
const DUMP_HTML_LATER: &[u8] = include_bytes!("fixtures/exposed/dump/html_later.sql");

const ACTUATOR_INDEX: &[u8] = include_bytes!("fixtures/exposed/heapdump/actuator_index.json");
const ACTUATOR_SAFE: &[u8] = include_bytes!("fixtures/exposed/heapdump/actuator_safe.json");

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
const AGENT_ENV_STRING: &[u8] = include_bytes!("fixtures/exposed/agent/env_string.json");
const AGENT_LONG_KEY: &[u8] = include_bytes!("fixtures/exposed/agent/long_key.json");
const AGENT_HEADERS_API_KEY: &[u8] = include_bytes!("fixtures/exposed/agent/headers_api_key.json");
const AGENT_ENV_AUTHOR: &[u8] = include_bytes!("fixtures/exposed/agent/env_author.json");

const GIT_CONFIG_ABOUT: &[u8] = include_bytes!("fixtures/exposed/git/config_about.txt");
const SVN_ENTRIES_LONG: &[u8] = include_bytes!("fixtures/exposed/svn/entries_long.txt");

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
    "FAKE-API-KEY-VALUE",
    "FAKE-HEADER-TOKEN",
    "FAKE-AUTHOR-NAME",
    "FAKE-AUTHORIZATION-VALUE",
    "FAKE-PUBLIC-KEY",
    "FAKE-PUBLIC-SECRET",
    "FAKE-AUTH-SECRET",
    "FAKE-UNQUOTED-KEY-VALUE",
    "FAKE-MULTILINE",
    "FAKE-INSIDE-QUOTE",
    "FAKE-LONG-NAME",
    "FAKE-AFTER-LONG-NAME",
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
        path: "/actuator",
        vulnerable: ACTUATOR_INDEX,
        safe: ACTUATOR_SAFE,
        proof: "heapdump in the Actuator index",
        severity: Severity::High,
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
    let rules: Vec<Rule> = checks::exposed::rules()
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
    let is_json = matches!(path, "/actuator" | "/actuator/env")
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
    let ids = exposed_ids();
    let findings: Vec<Finding> = ran
        .stdout
        .lines()
        .map(|line| serde_json::from_str::<ScanEvent>(line).expect("a ScanEvent"))
        .filter_map(|event| match event {
            ScanEvent::Finding { finding } => Some(finding),
            _ => None,
        })
        .filter(|finding| ids.contains(finding.rule_id.as_str()))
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
    let findings = scan_findings(&checks::exposed::rules(), &lab, "exposed-safe");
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
    let findings = scan_findings(&checks::exposed::rules(), &lab, "soft404-start");
    assert!(findings.iter().all(|f| f.status == Status::Pass));
    assert_eq!(findings.len(), exposed_ids().len());
}

#[test]
fn a_same_body_with_proof_like_text_is_still_not_a_finding() {
    let lab = Lab::http(|_| Reply::new(200, &[], HEAD_REF));
    let findings = scan_findings(&checks::exposed::rules(), &lab, "soft404-proof");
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
    let findings = scan_findings(&checks::exposed::rules(), &lab, "soft404-different");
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
}

/// The server sends 1 KiB and one byte, then takes longer than the timeout of
/// one request. A Rule that wants more bytes gets no answer.
#[test]
fn archives_wc_db_and_ds_store_are_read_at_most_1_kib() {
    const AT_ONCE: usize = 1025;
    let cases: [(&str, &str, &[u8]); 6] = [
        ("exposed.backup", "/backup.zip", b"PK\x03\x04"),
        ("exposed.backup", "/site.zip", b"PK\x03\x04"),
        ("exposed.backup", "/www.zip", b"PK\x03\x04"),
        ("exposed.backup", "/backup.tar.gz", b"\x1f\x8b\x08\x00"),
        ("exposed.svn", "/.svn/wc.db", b"SQLite format 3\0"),
        (
            "exposed.ds_store",
            "/.DS_Store",
            &[0x00, 0x00, 0x00, 0x01, 0x42, 0x75, 0x64, 0x31],
        ),
    ];
    let one = |index: usize, (rule, path, prefix): (&str, &'static str, &'static [u8])| {
        let mut body = prefix.to_vec();
        body.resize(AT_ONCE + 30, b'x');
        let lab = Lab::http(move |record| {
            if record.target == path {
                Reply::new(200, &[], &body).drip_after(AT_ONCE, Duration::from_millis(500))
            } else {
                Reply::new(404, &[], b"not found")
            }
        });
        let findings = scan_findings(&only(rule), &lab, &format!("start-1k-{index}"));
        assert_eq!(findings.len(), 1, "{path}");
        assert_eq!(findings[0].status, Status::Fail, "{path}");
    };
    std::thread::scope(|scope| {
        for (index, case) in cases.into_iter().enumerate() {
            scope.spawn(move || one(index, case));
        }
    });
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

fn with_bom_and_spaces(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0xef, 0xbb, 0xbf, b' ', b'\t', b'\n', b' '];
    out.extend_from_slice(body);
    out
}

#[test]
fn pages_about_git_htpasswd_wp_config_svn_and_agent_files_are_not_findings() {
    let git = Lab::http(serve(HashMap::from([
        ("/.git/HEAD", GIT_SAFE.to_vec()),
        ("/.git/config", GIT_CONFIG_ABOUT.to_vec()),
    ])));
    let findings = scan_findings(&only("exposed.git"), &git, "git-about");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Pass);

    let htpasswd = Lab::http(serve(HashMap::from([(
        "/.htpasswd",
        HTPASSWD_ABOUT.to_vec(),
    )])));
    let findings = scan_findings(
        &only("exposed.credentials_file"),
        &htpasswd,
        "htpasswd-about",
    );
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Pass);

    for (index, body) in [WP_HTML_PREFIX.to_vec(), with_bom_and_spaces(WP_HTML_PREFIX)]
        .into_iter()
        .enumerate()
    {
        let lab = Lab::http(serve(HashMap::from([("/wp-config.php.bak", body)])));
        let findings = scan_findings(
            &only("exposed.credentials_file"),
            &lab,
            &format!("wp-html-{index}"),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].status, Status::Pass, "fixture {index}");
    }

    let svn = Lab::http(serve(HashMap::from([
        ("/.svn/entries", SVN_ENTRIES_LONG.to_vec()),
        ("/.svn/wc.db", SVN_SAFE.to_vec()),
    ])));
    let findings = scan_findings(&only("exposed.svn"), &svn, "svn-long");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Pass);

    let agent = Lab::http(serve(HashMap::from([(
        "/.mcp.json",
        AGENT_ENV_STRING.to_vec(),
    )])));
    let findings = scan_findings(
        &only("exposed.coding_agent_config"),
        &agent,
        "agent-env-string",
    );
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Pass);
}

#[test]
fn html_pages_about_sql_are_not_dumps_but_html_later_still_is() {
    for (index, body) in [
        DUMP_HTML_PREFIX.to_vec(),
        with_bom_and_spaces(DUMP_HTML_PREFIX),
        DUMP_HTML_PREFIX_UPPER.to_vec(),
    ]
    .into_iter()
    .enumerate()
    {
        let lab = Lab::http(serve(HashMap::from([("/db.sql", body)])));
        let findings = scan_findings(
            &only("exposed.database_dump"),
            &lab,
            &format!("dump-html-{index}"),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].status, Status::Pass, "fixture {index}");
    }
    let lab = Lab::http(serve(HashMap::from([(
        "/db.sql",
        DUMP_HTML_LATER.to_vec(),
    )])));
    let findings = scan_findings(&only("exposed.database_dump"), &lab, "dump-html-later");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Fail);
}

#[test]
fn env_multiline_values_private_keys_and_long_names_stay_out_of_keys() {
    let map = HashMap::from([
        ("/.env", ENV_PRIVATE_QUOTED.to_vec()),
        ("/.env.local", ENV_PRIVATE_UNQUOTED.to_vec()),
        ("/.env.production", ENV_MULTILINE.to_vec()),
        ("/.env.backup", ENV_LONG_NAME.to_vec()),
    ]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(&only("exposed.env"), &lab, "env-multiline");
    assert_eq!(findings.len(), 4);
    let expected = [
        ("/.env", "PRIVATE_KEY"),
        ("/.env.local", "SECRET_KEY"),
        ("/.env.production", "MULTILINE"),
        ("/.env.backup", "SECRET_KEY"),
    ];
    let forbidden = [
        concat!("QUJDRk", "FLRUtFWUVORA"),
        "NOT_A_KEY",
        "QUJDRA",
        "SECOND_KEY",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ];
    for (path, present) in expected {
        let matches = finding_for_path(&findings, "exposed.env", path);
        assert_eq!(matches.len(), 1, "{path}");
        assert_eq!(matches[0].status, Status::Fail);
        let keys = key_names(matches[0]);
        assert!(keys.contains(&present), "{path}: {keys:?}");
        for name in forbidden {
            assert!(!keys.contains(&name), "{path}: {keys:?}");
        }
        assert!(
            keys.iter().all(|key| key.chars().count() <= 64),
            "{path}: {keys:?}"
        );
    }
    let json = serde_json::to_string(&findings).expect("JSON");
    assert_no_fake_secrets(&json, "findings");
    assert!(
        !json.contains(concat!("QUJDRk", "FLRUtFWUVORA")),
        "base64 leaked"
    );
}

#[test]
fn public_names_and_author_fields_do_not_make_env_critical() {
    let map = HashMap::from([
        ("/.env", ENV_PUBLIC_NAMES.to_vec()),
        ("/.env.local", ENV_AUTH_KEY.to_vec()),
    ]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(&only("exposed.env"), &lab, "env-names");
    assert_eq!(findings.len(), 2);
    let public = finding_for_path(&findings, "exposed.env", "/.env");
    assert_eq!(public.len(), 1);
    assert_eq!(public[0].status, Status::Fail);
    assert_eq!(public[0].severity, Severity::High);
    let auth = finding_for_path(&findings, "exposed.env", "/.env.local");
    assert_eq!(auth.len(), 1);
    assert_eq!(auth[0].status, Status::Fail);
    assert_eq!(auth[0].severity, Severity::Critical);
    assert_no_fake_secrets(&serde_json::to_string(&findings).expect("JSON"), "findings");
}

#[test]
fn pass_as_a_name_part_makes_env_critical() {
    let map = HashMap::from([
        ("/.env", ENV_PASS_DB.to_vec()),
        ("/.env.local", ENV_PASS_MAIL.to_vec()),
        ("/.env.production", ENV_PASS_SMTP.to_vec()),
    ]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(&only("exposed.env"), &lab, "env-pass");
    assert_eq!(findings.len(), 3);
    for path in ["/.env", "/.env.local", "/.env.production"] {
        let matches = finding_for_path(&findings, "exposed.env", path);
        assert_eq!(matches.len(), 1, "{path}");
        assert_eq!(matches[0].status, Status::Fail, "{path}");
        assert_eq!(matches[0].severity, Severity::Critical, "{path}");
    }
    assert_no_fake_secrets(&serde_json::to_string(&findings).expect("JSON"), "findings");
}

#[test]
fn multiline_values_close_before_a_trailing_comment() {
    let map = HashMap::from([
        ("/.env", ENV_MULTILINE_COMMENT.to_vec()),
        ("/.env.local", ENV_PRIVATE_KEY_COMMENT.to_vec()),
    ]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(&only("exposed.env"), &lab, "env-multiline-comment");
    assert_eq!(findings.len(), 2);
    let base64 = concat!("QUJDRk", "FLRUtFWUVORA");
    let multiline = finding_for_path(&findings, "exposed.env", "/.env");
    assert_eq!(multiline.len(), 1);
    assert_eq!(multiline[0].status, Status::Fail);
    assert_eq!(multiline[0].severity, Severity::Critical);
    assert_eq!(multiline[0].service.as_deref(), Some("redis"));
    let keys = key_names(multiline[0]);
    for name in ["MULTILINE", "DB_PASSWORD", "REDIS_URL"] {
        assert!(keys.contains(&name), "{keys:?}");
    }
    assert!(!keys.contains(&base64), "base64 leaked: {keys:?}");

    let private = finding_for_path(&findings, "exposed.env", "/.env.local");
    assert_eq!(private.len(), 1);
    assert_eq!(private[0].status, Status::Fail);
    assert_eq!(private[0].severity, Severity::Critical);
    assert_eq!(private[0].service.as_deref(), Some("postgres"));
    let keys = key_names(private[0]);
    for name in ["PRIVATE_KEY", "DB_PASSWORD", "POSTGRES_URL"] {
        assert!(keys.contains(&name), "{keys:?}");
    }
    assert!(!keys.contains(&base64), "base64 leaked: {keys:?}");
    let json = serde_json::to_string(&findings).expect("JSON");
    assert_no_fake_secrets(&json, "findings");
    assert!(!json.contains(base64), "base64 leaked");
}

#[test]
fn hyphenated_api_key_headers_make_agent_config_critical() {
    let map = HashMap::from([("/.mcp.json", AGENT_HEADERS_API_KEY.to_vec())]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(
        &only("exposed.coding_agent_config"),
        &lab,
        "agent-hyphen-headers",
    );
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Fail);
    assert_eq!(findings[0].severity, Severity::Critical);
    assert!(
        findings[0]
            .evidence
            .iter()
            .any(|e| e == "proof: mcpServers")
    );
    assert_no_fake_secrets(&serde_json::to_string(&findings).expect("JSON"), "findings");
}

#[test]
fn git_author_in_json_env_is_not_a_secret() {
    let map = HashMap::from([
        ("/.mcp.json", AGENT_ENV_AUTHOR.to_vec()),
        ("/.claude/settings.json", AGENT_ENV_AUTHOR.to_vec()),
    ]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(
        &only("exposed.coding_agent_config"),
        &lab,
        "agent-author-env",
    );
    assert_eq!(findings.len(), 2);
    for path in ["/.mcp.json", "/.claude/settings.json"] {
        let matches = finding_for_path(&findings, "exposed.coding_agent_config", path);
        assert_eq!(matches.len(), 1, "{path}");
        assert_eq!(matches[0].status, Status::Fail, "{path}");
        assert_eq!(matches[0].severity, Severity::High, "{path}");
    }
    assert_no_fake_secrets(&serde_json::to_string(&findings).expect("JSON"), "findings");
}

#[test]
fn coding_agent_config_drops_names_longer_than_sixty_four_characters() {
    let map = HashMap::from([
        ("/.mcp.json", AGENT_LONG_KEY.to_vec()),
        ("/.cursor/mcp.json", AGENT_LONG_KEY.to_vec()),
        ("/.claude/settings.json", AGENT_LONG_KEY.to_vec()),
    ]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(&only("exposed.coding_agent_config"), &lab, "agent-long-key");
    assert_eq!(findings.len(), 3);
    let long = "A".repeat(65);
    for finding in &findings {
        let keys = key_names(finding);
        assert!(keys.contains(&"mcpServers"), "{keys:?}");
        assert!(!keys.contains(&long.as_str()), "{keys:?}");
        assert!(keys.iter().all(|key| key.chars().count() <= 64), "{keys:?}");
    }
}

#[test]
fn a_compressed_200_makes_the_rule_skipped_with_the_reason() {
    let lab = Lab::http(|record| {
        let path = record.target.split('?').next().unwrap_or_default();
        if path == "/backup.tar.gz" {
            Reply::new(200, &[("Content-Encoding", "gzip")], b"not really gzip")
        } else {
            Reply::new(404, &[], b"not found")
        }
    });
    let findings = scan_findings(&only("exposed.backup"), &lab, "compressed-one");
    assert!(!findings.iter().any(|f| f.status == Status::Pass));
    assert!(!findings.iter().any(|f| f.status == Status::Fail));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Skipped);
    assert!(
        findings[0]
            .evidence
            .iter()
            .any(|e| e.contains("compressed")),
        "{:?}",
        findings[0].evidence
    );
    assert!(
        findings[0]
            .evidence
            .iter()
            .any(|e| e.contains("/backup.tar.gz")),
        "{:?}",
        findings[0].evidence
    );
}

#[test]
fn compressed_200_random_paths_still_skip_once() {
    let lab = Lab::http(|_| {
        Reply::new(
            200,
            &[("Content-Encoding", "gzip")],
            b"compressed FAKE body",
        )
    });
    let findings = scan_findings(&only("exposed.backup"), &lab, "compressed-all");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Skipped);
    assert!(
        !findings
            .iter()
            .any(|f| matches!(f.status, Status::Pass | Status::Fail))
    );
}

#[test]
fn a_compressed_random_path_makes_the_rule_skipped() {
    let lab = Lab::http(|record| {
        let path = record.target.split('?').next().unwrap_or_default();
        if path == "/backup.zip" {
            Reply::new(200, &[], ZIP_BACKUP)
        } else if path.starts_with("/zwei-") {
            Reply::new(200, &[("Content-Encoding", "gzip")], b"compressed")
        } else {
            Reply::new(404, &[], b"not found")
        }
    });
    let findings = scan_findings(&only("exposed.backup"), &lab, "compressed-random");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Skipped);
    assert!(!findings.iter().any(|f| f.status == Status::Fail));
    assert!(
        findings[0]
            .evidence
            .iter()
            .any(|e| e.contains("random path") && e.contains("compressed")),
        "{:?}",
        findings[0].evidence
    );
}

#[test]
fn a_compressed_404_random_path_does_not_hide_a_real_proof() {
    let lab = Lab::http(|record| {
        let path = record.target.split('?').next().unwrap_or_default();
        if path == "/.env" {
            Reply::new(200, &[], ENV_BASE)
        } else if path.starts_with("/zwei-") {
            Reply::new(404, &[("Content-Encoding", "gzip")], b"compressed page")
        } else {
            Reply::new(404, &[], b"not found")
        }
    });
    let findings = scan_findings(&only("exposed.env"), &lab, "compressed-404-random");
    assert_eq!(findings.len(), 1);
    let matches = finding_for_path(&findings, "exposed.env", "/.env");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].status, Status::Fail);
    assert_eq!(matches[0].severity, Severity::Critical);
    assert!(matches[0].evidence.iter().any(|e| e == "status: 200"));
}

#[test]
fn non_200_answers_with_proof_content_are_passes() {
    for status in [302u16, 401, 403, 404] {
        let lab = Lab::http(move |record| {
            let path = record.target.split('?').next().unwrap_or_default();
            if path == "/.env" {
                let location = [("Location", "/")];
                let headers: &[(&str, &str)] = if status == 302 { &location } else { &[] };
                Reply::new(status, headers, ENV_BASE)
            } else {
                Reply::new(404, &[], b"not found")
            }
        });
        let findings = scan_findings(&only("exposed.env"), &lab, &format!("status-{status}"));
        assert_eq!(findings.len(), 1, "{status}");
        assert_eq!(findings[0].status, Status::Pass, "{status}");
        assert!(
            !findings.iter().any(|f| f.status == Status::Fail),
            "{status}"
        );
    }
}

#[test]
fn sql_dumps_are_read_at_most_64_kib() {
    const TOTAL: usize = 200 * 1024 * 1024;
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        if path == "/db.sql" {
            Reply::large(
                200,
                &[],
                b"CREATE TABLE users (id INTEGER);\n",
                b"-- padding row 0123456789\n",
                TOTAL,
            )
        } else {
            Reply::new(404, &[], b"not found")
        }
    });
    let findings = scan_findings(&only("exposed.database_dump"), &lab, "sql-start-bytes");
    assert_eq!(findings.len(), 1);
    let matches = finding_for_path(&findings, "exposed.database_dump", "/db.sql");
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].status, Status::Fail);
    let body = lab
        .bodies()
        .into_iter()
        .find(|b| b.target == "/db.sql" && b.method == "GET")
        .expect("the lab recorded the answer");
    assert_eq!(body.body_len, TOTAL);
    assert!(!body.read_to_end(), "sent all {} bytes", body.sent);
}

#[test]
fn actuator_index_reports_heapdump_without_requesting_it() {
    let map = HashMap::from([("/actuator", ACTUATOR_INDEX.to_vec())]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(&only("exposed.heapdump"), &lab, "heapdump-index");
    assert_eq!(findings.len(), 1);
    let finding = &findings[0];
    assert_eq!(finding.status, Status::Fail);
    assert_eq!(finding.severity, Severity::High);
    assert!(
        finding.evidence.iter().any(|e| e == "path: /actuator"),
        "{:?}",
        finding.evidence
    );
    assert!(
        finding
            .evidence
            .iter()
            .any(|e| e == "proof: heapdump in the Actuator index"),
        "{:?}",
        finding.evidence
    );
    assert!(
        finding.assumptions.iter().any(|a| a.contains("not tried")),
        "{:?}",
        finding.assumptions
    );
    let requests = lab.requests();
    assert!(
        requests.iter().any(|r| r == "GET /actuator"),
        "{requests:?}"
    );
    assert!(
        !requests.iter().any(|r| r.contains("/actuator/heapdump")),
        "{requests:?}"
    );
}

#[test]
fn a_sql_dump_proof_after_64_kib_is_not_read() {
    let mut prefix = vec![b'-'; 70 * 1024];
    prefix.extend_from_slice(b"\nCREATE TABLE users (id INTEGER);\n");
    let total = prefix.len() + 1024;
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        if path == "/db.sql" {
            Reply::large(200, &[], &prefix, b"x", total)
        } else {
            Reply::new(404, &[], b"not found")
        }
    });
    let findings = scan_findings(&only("exposed.database_dump"), &lab, "dump-start-limit");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Pass);
}

#[test]
fn archive_proof_and_random_paths_are_compared_over_the_same_start_bytes() {
    let lab = Lab::http(|_| {
        Reply::large(
            200,
            &[],
            b"PK\x03\x04FAKE-EXAMPLE-ARCHIVE-START",
            b"padding-chunk-0123456789",
            200 * 1024,
        )
    });
    let findings = scan_findings(&only("exposed.backup"), &lab, "archive-same-start");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Pass);
}

#[test]
fn a_clean_site_asks_only_the_paths_and_no_random_path() {
    let lab = Lab::http(|_| Reply::new(404, &[], b"not found"));
    let findings = scan_findings(&checks::exposed::rules(), &lab, "clean-requests");
    assert!(findings.iter().all(|f| f.status == Status::Pass));
    assert_eq!(findings.len(), exposed_ids().len());
    let requests = lab.requests();
    assert_eq!(requests.len(), 31, "{requests:?}");
    assert!(
        !requests.iter().any(|r| r.contains("/zwei-")),
        "{requests:?}"
    );
}

#[test]
fn random_paths_are_asked_only_for_a_proof_and_before_the_report() {
    let map = HashMap::from([("/.env.bak", ENV_BASE.to_vec())]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(&only("exposed.env"), &lab, "random-lazy");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Fail);
    let requests = lab.requests();
    let random: Vec<&String> = requests.iter().filter(|r| r.contains("/zwei-")).collect();
    assert_eq!(random.len(), 2, "{requests:?}");
    let proof_at = requests
        .iter()
        .position(|r| r == "GET /.env.bak")
        .expect("the proof request");
    for (index, request) in requests.iter().enumerate() {
        if request.contains("/zwei-") {
            assert!(index > proof_at, "{requests:?}");
        }
    }
    assert_eq!(
        requests[..4]
            .iter()
            .filter(|r| r.contains("/zwei-"))
            .count(),
        0,
        "{requests:?}"
    );
}

#[test]
fn a_base64_line_of_any_multiline_value_stays_out_of_keys() {
    let map = HashMap::from([
        ("/.env", ENV_ESCAPED_QUOTE.to_vec()),
        ("/.env.local", ENV_TRIPLE_QUOTED.to_vec()),
        ("/.env.production", ENV_BACKTICK.to_vec()),
        ("/.env.backup", ENV_BASE64_UNQUOTED.to_vec()),
    ]);
    let lab = Lab::http(serve(map));
    let findings = scan_findings(&only("exposed.env"), &lab, "env-base64");
    assert_eq!(findings.len(), 4);
    for (path, keys) in [
        ("/.env", vec!["PORT", "NOTE", "LAST"]),
        ("/.env.local", vec!["PORT", "CERT", "LAST"]),
        ("/.env.production", vec!["PORT", "CERT", "LAST"]),
        ("/.env.backup", vec!["PORT", "CERT", "EMPTY", "LAST"]),
    ] {
        let matches = finding_for_path(&findings, "exposed.env", path);
        assert_eq!(matches.len(), 1, "{path}");
        assert_eq!(key_names(matches[0]), keys, "{path}");
    }
}

#[test]
fn an_npmrc_that_names_a_variable_or_no_token_is_not_a_finding() {
    for (index, body) in [NPMRC_VARIABLE, NPMRC_EMPTY].into_iter().enumerate() {
        let lab = Lab::http(serve(HashMap::from([("/.npmrc", body.to_vec())])));
        let name = format!("npmrc-safe-{index}");
        let findings = scan_findings(&only("exposed.credentials_file"), &lab, &name);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].status, Status::Pass);
    }
}

#[test]
fn a_site_that_repeats_the_path_is_not_a_finding() {
    let lab = Lab::http(|r| Reply::ok(&format!("path={}\n", r.target)));
    let findings = scan_findings(&checks::exposed::rules(), &lab, "echo");
    assert!(findings.iter().all(|f| f.status == Status::Pass));
    assert_eq!(findings.len(), exposed_ids().len());
}

#[test]
fn a_json_name_cannot_send_control_characters_to_the_terminal() {
    let body = br#"{"mcpServers":{"a\u001b[31mb":{},"c\u202ed":{}}}"#;
    let lab = Lab::http(serve(HashMap::from([("/.mcp.json", body.to_vec())])));
    let findings = scan_findings(&only("exposed.coding_agent_config"), &lab, "agent-control");
    assert_eq!(findings.len(), 1);
    assert_eq!(
        key_names(&findings[0]),
        ["mcpServers", "a\\u{1B}[31mb", "c\\u{202E}d"]
    );
}
