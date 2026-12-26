//! Acceptance tests for M6.7: post-quantum readiness Rules in Area Code.
//!
//! Each pattern in `rules/crypto.toml` fires on a vulnerable fixture and stays
//! quiet on a safe one, per language. HMAC/AES and ed25519 signing must never
//! match, and the TLS group list must show up in clear text in the evidence.

use std::path::{Path, PathBuf};

use zwei_code::rules::{Rule, embedded_rules};
use zwei_code::secrets::{Lang, scan_text};
use zwei_code::{ScanOpts, scan_files};
use zwei_core::{Category, Confidence, Exposure, Finding, Report, Severity, Target};

fn fixture(name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "crypto",
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn scan(name: &str, path: &str) -> Vec<Finding> {
    let rules = embedded_rules().expect("embedded rules load");
    scan_text(&rules, path, &fixture(name), Lang::En)
}

fn count(findings: &[Finding], rule: &str) -> usize {
    findings.iter().filter(|f| f.rule_id == rule).count()
}

#[track_caller]
fn assert_fires(name: &str, path: &str, rule: &str) {
    let findings = scan(name, path);
    assert!(
        count(&findings, rule) > 0,
        "{name} at {path} must produce `{rule}`: {findings:#?}"
    );
}

#[track_caller]
fn assert_clean(name: &str, path: &str) {
    let findings = scan(name, path);
    let crypto: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id.starts_with("crypto.pq_"))
        .collect();
    assert!(
        crypto.is_empty(),
        "{name} at {path} must not produce a crypto.pq_ Finding: {crypto:#?}"
    );
}

fn rules() -> Vec<Rule> {
    embedded_rules().expect("embedded rules load")
}

fn rule(id: &str) -> Rule {
    rules()
        .into_iter()
        .find(|r| r.id == id)
        .unwrap_or_else(|| panic!("missing embedded rule `{id}`"))
}

#[test]
fn crypto_rules_have_expected_metadata() {
    let tls = rule("crypto.pq_tls_groups_without_hybrid");
    assert_eq!(tls.category, Category::Crypto);
    assert_eq!(tls.severity, Severity::Low);
    assert_eq!(tls.exposure, Exposure::Network);
    assert_eq!(tls.cwe, vec!["CWE-327"]);
    assert!(tls.source.is_some());

    let secp = rule("crypto.pq_secp256k1_key");
    assert_eq!(secp.category, Category::Crypto);
    assert_eq!(secp.severity, Severity::Info);
    assert_eq!(secp.exposure, Exposure::Internet);
    assert_eq!(
        secp.assumption.as_deref(),
        Some("public key is published on chain")
    );
    assert_eq!(
        secp.confidence,
        Confidence::Medium,
        "an uncertain Exposure lowers confidence one level"
    );
    assert_eq!(secp.cwe, vec!["CWE-327"]);
    assert!(secp.source.is_some());

    let keygen = rule("crypto.pq_classical_keygen");
    assert_eq!(keygen.category, Category::Crypto);
    assert_eq!(keygen.severity, Severity::Info);
    assert_eq!(keygen.exposure, Exposure::Network);
    assert_eq!(keygen.cwe, vec!["CWE-327"]);
    assert!(keygen.source.is_some());
}

#[test]
fn explicit_tls_group_lists_without_hybrid_fire_per_language() {
    let id = "crypto.pq_tls_groups_without_hybrid";
    assert_fires("tls_node_vulnerable.ts", "tls.ts", id);
    assert_fires("tls_go_vulnerable.go", "tls.go", id);
    assert_fires("tls_python_vulnerable.py", "tls.py", id);
    assert_fires("tls_nginx_vulnerable.conf", "nginx.conf", id);
}

#[test]
fn safe_tls_lists_and_defaults_do_not_fire() {
    assert_clean("tls_node_safe.ts", "tls.ts");
    assert_clean("tls_go_safe.go", "tls.go");
    assert_clean("tls_python_safe.py", "tls.py");
    assert_clean("tls_nginx_safe.conf", "nginx.conf");
    assert_clean("tls_auto_safe.py", "tls.py");
    assert_clean("tls_no_override.ts", "tls.ts");
    assert_clean("tls_go_empty_safe.go", "tls.go");
}

#[test]
fn tls_evidence_keeps_the_group_list_in_clear_text() {
    let findings = scan("tls_node_vulnerable.ts", "tls.ts");
    let tls: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "crypto.pq_tls_groups_without_hybrid")
        .collect();
    let finding = tls.first().expect("TLS Finding");
    assert!(
        finding.evidence.iter().any(|e| e.contains("X25519:P-256")),
        "evidence must show the list unmasked: {:?}",
        finding.evidence
    );

    let go = scan("tls_go_vulnerable.go", "tls.go");
    let finding = go
        .iter()
        .find(|f| f.rule_id == "crypto.pq_tls_groups_without_hybrid")
        .expect("Go TLS Finding");
    assert!(
        finding.evidence.iter().any(|e| e.contains("X25519")),
        "Go evidence must show the list unmasked: {:?}",
        finding.evidence
    );
}

#[test]
fn secp256k1_libraries_fire_per_language() {
    let id = "crypto.pq_secp256k1_key";
    assert_fires("secp_rust_vulnerable.rs", "key.rs", id);
    assert_fires("secp_js_vulnerable.js", "curve.js", id);
    assert_fires("secp_js_ec_vulnerable.js", "curve.js", id);
    assert_fires("secp_python_vulnerable.py", "curve.py", id);
    assert_fires("secp_python_coincurve_vulnerable.py", "curve.py", id);
    assert_fires("secp_go_vulnerable.go", "key.go", id);
    assert_fires("secp_node_vulnerable.ts", "curve.ts", id);
}

#[test]
fn non_secp256k1_libraries_do_not_fire() {
    assert_clean("secp_rust_safe.rs", "key.rs");
    assert_clean("secp_js_safe.js", "curve.js");
    assert_clean("secp_python_safe.py", "curve.py");
    assert_clean("secp_go_safe.go", "key.go");
    assert_clean("secp_node_safe.ts", "curve.ts");
}

#[test]
fn classical_key_generation_fires_per_language() {
    let id = "crypto.pq_classical_keygen";
    assert_fires("keygen_node_vulnerable.ts", "keygen.ts", id);
    assert_fires("keygen_go_vulnerable.go", "keygen.go", id);
    assert_fires("keygen_go_ecdsa_vulnerable.go", "keygen.go", id);
    assert_fires("keygen_python_vulnerable.py", "keygen.py", id);
    assert_fires("keygen_python_ec_vulnerable.py", "keygen.py", id);
}

#[test]
fn ed25519_signing_without_keygen_does_not_fire() {
    assert_clean("keygen_node_safe.ts", "keygen.ts");
    assert_clean("keygen_go_safe.go", "keygen.go");
    assert_clean("keygen_python_safe.py", "keygen.py");
}

#[test]
fn hmac_and_aes_never_match() {
    assert_clean("hmac_aes_safe.ts", "crypto.ts");
}

/// Every alternative of every crypto Rule fires on its own, one line, with no
/// other alternative in the input: none can be removed from a pattern
/// unnoticed.
#[test]
fn every_pattern_alternative_fires_alone() {
    const TLS: &str = "crypto.pq_tls_groups_without_hybrid";
    const SECP: &str = "crypto.pq_secp256k1_key";
    const KEYGEN: &str = "crypto.pq_classical_keygen";
    let rules = rules();
    let cases: &[(&str, &str, &str)] = &[
        (
            TLS,
            "src/tls.ts",
            "const o = { ecdhCurve: 'X25519:P-256' };",
        ),
        (
            TLS,
            "main.go",
            "c := tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}",
        ),
        (TLS, "app.py", "ctx.set_ecdh_curve('prime256v1')"),
        (TLS, "nginx.conf", "    ssl_ecdh_curve X25519:prime256v1;"),
        (
            SECP,
            "src/a.ts",
            "import { secp256k1 } from '@noble/curves/secp256k1.js';",
        ),
        (
            SECP,
            "src/b.ts",
            "import { secp256k1 } from '@noble/curves/secp256k1';",
        ),
        (
            SECP,
            "src/c.ts",
            "import * as secp from '@noble/secp256k1';",
        ),
        (SECP, "src/d.js", "const ec = new EC('secp256k1');"),
        (SECP, "w.py", "from coincurve import PrivateKey"),
        (SECP, "x.py", "from ecdsa import SigningKey, SECP256k1"),
        (SECP, "y.go", "import \"github.com/btcsuite/btcd/btcec/v2\""),
        (
            SECP,
            "z.go",
            "import \"github.com/decred/dcrd/dcrec/secp256k1/v4\"",
        ),
        (
            SECP,
            "src/e.ts",
            "generateKeyPairSync('ec', { namedCurve: 'secp256k1' });",
        ),
        (SECP, "src/f.rs", "use k256::ecdsa::SigningKey;"),
        (SECP, "src/g.rs", "use secp256k1 as secp;"),
        (SECP, "src/h.rs", "let s = secp256k1::Secp256k1::new();"),
        (
            KEYGEN,
            "src/k.ts",
            "generateKeyPair('rsa', { modulusLength: 2048 }, cb);",
        ),
        (
            KEYGEN,
            "src/l.ts",
            "generateKeyPairSync('ec', { namedCurve: 'P-256' });",
        ),
        (
            KEYGEN,
            "m.go",
            "k, err := rsa.GenerateKey(rand.Reader, 2048)",
        ),
        (
            KEYGEN,
            "n.go",
            "k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)",
        ),
        (
            KEYGEN,
            "o.py",
            "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
        ),
        (
            KEYGEN,
            "p.py",
            "key = ec.generate_private_key(ec.SECP256R1())",
        ),
    ];
    for (rule, path, line) in cases {
        let found = scan_text(&rules, path, line, Lang::En);
        assert_eq!(
            count(&found, rule),
            1,
            "{rule} at {path}: `{line}`: {found:#?}"
        );
    }
}

const TLS_VERIFY: &str = "crypto.tls_verify_disabled";
const PREDICTABLE: &str = "crypto.predictable_random_secret";

#[track_caller]
fn assert_rule_fires(rule: &str, name: &str, path: &str) {
    let findings = scan(name, path);
    assert!(
        count(&findings, rule) > 0,
        "{name} at {path} must produce `{rule}`: {findings:#?}"
    );
}

#[track_caller]
fn assert_rule_clean(rule: &str, name: &str, path: &str) {
    let findings = scan(name, path);
    assert_eq!(
        count(&findings, rule),
        0,
        "{name} at {path} must not produce `{rule}`: {findings:#?}"
    );
}

#[test]
fn m7b_crypto_rules_have_expected_metadata() {
    let tls = rule(TLS_VERIFY);
    assert_eq!(tls.category, Category::Crypto);
    assert_eq!(tls.severity, Severity::Medium);
    assert_eq!(tls.confidence, Confidence::Medium);
    assert_eq!(tls.exposure, Exposure::Network);
    assert_eq!(tls.cwe, vec!["CWE-295"]);
    assert!(tls.source.is_some());
    assert!(!tls.message.en.is_empty() && !tls.message.id.is_empty());
    assert!(!tls.remediation.en.is_empty() && !tls.remediation.id.is_empty());
    let description = tls.description.as_ref().expect("TLS description");
    assert!(!description.en.is_empty() && !description.id.is_empty());

    let random = rule(PREDICTABLE);
    assert_eq!(random.category, Category::Crypto);
    assert_eq!(random.severity, Severity::Medium);
    assert_eq!(random.confidence, Confidence::Low);
    assert_eq!(random.exposure, Exposure::Internet);
    assert_eq!(random.cwe, vec!["CWE-338"]);
    assert!(random.source.is_some());
    assert!(!random.message.en.is_empty() && !random.message.id.is_empty());
    assert!(!random.remediation.en.is_empty() && !random.remediation.id.is_empty());
    let description = random.description.as_ref().expect("random description");
    assert!(!description.en.is_empty() && !description.id.is_empty());
}

#[test]
fn tls_verify_disabled_fires_on_every_library_form() {
    for (name, path) in [
        ("tls_verify_disabled/node_vulnerable.js", "src/https.js"),
        (
            "tls_verify_disabled/node_quoted_vulnerable.ts",
            "src/https.ts",
        ),
        ("tls_verify_disabled/env_file/vulnerable.env", ".env"),
        ("tls_verify_disabled/env_file/vulnerable.env", "config/.env"),
        ("tls_verify_disabled/env_js_vulnerable.js", "src/https.js"),
        (
            "tls_verify_disabled/env_yml_vulnerable.yml",
            "docker-compose.yml",
        ),
        (
            "tls_verify_disabled/env_yaml_vulnerable.yaml",
            "deploy.yaml",
        ),
        ("tls_verify_disabled/dockerfile/Dockerfile", "Dockerfile"),
        ("tls_verify_disabled/go_vulnerable.go", "main.go"),
        ("tls_verify_disabled/requests_vulnerable.py", "app.py"),
        ("tls_verify_disabled/httpx_vulnerable.py", "app.py"),
        ("tls_verify_disabled/session_vulnerable.py", "app.py"),
        ("tls_verify_disabled/client_vulnerable.py", "app.py"),
    ] {
        assert_rule_fires(TLS_VERIFY, name, path);
    }
    for (name, path) in [
        ("tls_verify_disabled/node_safe.js", "src/https.js"),
        ("tls_verify_disabled/node_quoted_safe.ts", "src/https.ts"),
        ("tls_verify_disabled/env_file_safe/safe.env", ".env"),
        ("tls_verify_disabled/env_js_safe.js", "src/https.js"),
        ("tls_verify_disabled/env_yml_safe.yml", "docker-compose.yml"),
        ("tls_verify_disabled/env_yaml_safe.yaml", "deploy.yaml"),
        (
            "tls_verify_disabled/dockerfile_safe/Dockerfile",
            "Dockerfile",
        ),
        ("tls_verify_disabled/go_safe.go", "main.go"),
        ("tls_verify_disabled/requests_safe.py", "app.py"),
        ("tls_verify_disabled/httpx_safe.py", "app.py"),
        ("tls_verify_disabled/session_safe.py", "app.py"),
        ("tls_verify_disabled/client_safe.py", "app.py"),
    ] {
        assert_rule_clean(TLS_VERIFY, name, path);
    }
    assert_rule_clean(
        TLS_VERIFY,
        "tls_verify_disabled/node_vulnerable.js",
        "src/https.rs",
    );
}

#[test]
fn predictable_random_secret_fires_on_every_form() {
    for (name, path) in [
        (
            "predictable_random_secret/js_math_random_vulnerable.js",
            "src/auth.js",
        ),
        (
            "predictable_random_secret/ts_annotation_vulnerable.ts",
            "src/auth.ts",
        ),
        (
            "predictable_random_secret/session_id_vulnerable.js",
            "src/auth.js",
        ),
        (
            "predictable_random_secret/reset_token_vulnerable.tsx",
            "src/App.tsx",
        ),
        (
            "predictable_random_secret/svelte_csrf_vulnerable.svelte",
            "src/App.svelte",
        ),
        (
            "predictable_random_secret/py_random_random_vulnerable.py",
            "auth.py",
        ),
        (
            "predictable_random_secret/py_randint_vulnerable.py",
            "auth.py",
        ),
        (
            "predictable_random_secret/py_choice_vulnerable.py",
            "auth.py",
        ),
        (
            "predictable_random_secret/py_choices_vulnerable.py",
            "auth.py",
        ),
        (
            "predictable_random_secret/py_randrange_vulnerable.py",
            "auth.py",
        ),
    ] {
        assert_rule_fires(PREDICTABLE, name, path);
    }
    for (name, path) in [
        (
            "predictable_random_secret/js_math_random_safe.js",
            "src/auth.js",
        ),
        ("predictable_random_secret/js_crypto_safe.js", "src/auth.js"),
        (
            "predictable_random_secret/ts_annotation_safe.ts",
            "src/auth.ts",
        ),
        (
            "predictable_random_secret/session_id_safe.js",
            "src/auth.js",
        ),
        (
            "predictable_random_secret/reset_token_safe.tsx",
            "src/App.tsx",
        ),
        (
            "predictable_random_secret/svelte_csrf_safe.svelte",
            "src/App.svelte",
        ),
        (
            "predictable_random_secret/py_random_random_safe.py",
            "auth.py",
        ),
        ("predictable_random_secret/py_randint_safe.py", "auth.py"),
        ("predictable_random_secret/py_choice_safe.py", "auth.py"),
        ("predictable_random_secret/py_choices_safe.py", "auth.py"),
        ("predictable_random_secret/py_randrange_safe.py", "auth.py"),
    ] {
        assert_rule_clean(PREDICTABLE, name, path);
    }
    assert_eq!(
        count(
            &scan_text(
                &rules(),
                "src/colors.js",
                "const color = Math.random();",
                Lang::En
            ),
            PREDICTABLE
        ),
        0,
        "Math.random for a colour is not a secret"
    );
}

/// Every alternative of the two M7B crypto Rules fires on its own.
#[test]
fn m7b_every_pattern_alternative_fires_alone() {
    let rules = rules();
    let cases: &[(&str, &str, &str)] = &[
        (
            TLS_VERIFY,
            "src/https.js",
            "new https.Agent({ rejectUnauthorized: false });",
        ),
        (
            TLS_VERIFY,
            "src/https.js",
            "process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = '0';",
        ),
        (TLS_VERIFY, ".env", "NODE_TLS_REJECT_UNAUTHORIZED=0"),
        (
            TLS_VERIFY,
            "deploy.yml",
            "NODE_TLS_REJECT_UNAUTHORIZED: \"0\"",
        ),
        (
            TLS_VERIFY,
            "main.go",
            "cfg := &tls.Config{InsecureSkipVerify: true}",
        ),
        (TLS_VERIFY, "a.py", "requests.get(url, verify=False)"),
        (TLS_VERIFY, "b.py", "httpx.get(url, verify=False)"),
        (TLS_VERIFY, "c.py", "session.get(url, verify=False)"),
        (TLS_VERIFY, "d.py", "client.post(url, verify=False)"),
        (PREDICTABLE, "src/a.js", "const token = Math.random();"),
        (
            PREDICTABLE,
            "src/b.ts",
            "const otp: string = Math.random().toString();",
        ),
        (PREDICTABLE, "c.py", "secret = random.random()"),
        (PREDICTABLE, "d.py", "passcode = random.randint(0, 9)"),
        (PREDICTABLE, "e.py", "password = random.choice(alphabet)"),
        (
            PREDICTABLE,
            "f.py",
            "verification_code = random.choices(digits)",
        ),
        (PREDICTABLE, "g.py", "nonce = random.randrange(100)"),
        (PREDICTABLE, "h.py", "csrf = random.random()"),
        (PREDICTABLE, "i.py", "session_id = random.random()"),
        (PREDICTABLE, "j.py", "reset_code = random.random()"),
        (PREDICTABLE, "k.js", "const sessionId = Math.random();"),
    ];
    for (rule, path, line) in cases {
        let found = scan_text(&rules, path, line, Lang::En);
        assert_eq!(
            count(&found, rule),
            1,
            "{rule} at {path}: `{line}`: {found:#?}"
        );
    }
}

fn scan_report(files: &[(String, String)]) -> Report {
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    scan_files(
        files.to_vec(),
        target,
        None,
        &ScanOpts::default(),
        &mut |_| {},
    )
    .expect("scan_files")
}

fn fixture_files(dir: &Path, base: &Path, out: &mut Vec<(String, String)>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.expect("fixture entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            fixture_files(&path, base, out);
        } else {
            let rel = path
                .strip_prefix(base)
                .expect("under fixture root")
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            out.push((rel, text));
        }
    }
}

/// The new crypto fixtures give the same Findings with LF and CRLF.
#[test]
fn m7b_crypto_fixtures_crlf_gives_the_same_result_as_lf() {
    let base: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", "crypto"]
        .iter()
        .collect();
    let mut files = Vec::new();
    for sub in ["tls_verify_disabled", "predictable_random_secret"] {
        fixture_files(&base.join(sub), &base, &mut files);
    }
    assert!(!files.is_empty(), "no M7B crypto fixtures");

    let lf_files: Vec<(String, String)> = files
        .iter()
        .map(|(path, text)| (path.clone(), text.replace("\r\n", "\n")))
        .collect();
    let crlf_files: Vec<(String, String)> = lf_files
        .iter()
        .map(|(path, text)| (path.clone(), text.replace('\n', "\r\n")))
        .collect();

    let lf = scan_report(&lf_files);
    let crlf = scan_report(&crlf_files);
    assert!(lf.findings.iter().any(|f| f.rule_id == TLS_VERIFY));
    assert!(lf.findings.iter().any(|f| f.rule_id == PREDICTABLE));
    assert_eq!(lf.findings, crlf.findings, "Findings differ");
    assert_eq!(lf.suppressed, crlf.suppressed, "Suppressions differ");
}
