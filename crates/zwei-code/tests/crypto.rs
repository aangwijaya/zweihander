//! Acceptance tests for M6.7: post-quantum readiness Rules in Area Code.
//!
//! Each pattern in `rules/crypto.toml` fires on a vulnerable fixture and stays
//! quiet on a safe one, per language. HMAC/AES and ed25519 signing must never
//! match, and the TLS group list must show up in clear text in the evidence.

use std::path::PathBuf;

use zwei_code::rules::{Rule, embedded_rules};
use zwei_code::secrets::{Lang, scan_text};
use zwei_core::{Category, Confidence, Exposure, Finding, Severity};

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
