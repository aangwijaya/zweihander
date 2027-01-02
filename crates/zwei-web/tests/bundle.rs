//! Secrets in the JavaScript a site sends, source maps, and BaaS project
//! references in the bundle.

mod lab;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::{Duration, Instant};

use lab::{Lab, Reply, local, network};
use zwei_core::{Area, Category, Confidence, Finding, Lang, ScanEvent, Severity, Status};
use zwei_web::checks;
use zwei_web::client::Client;
use zwei_web::scan::{Ctx, scan};

const ONE_TOKEN: &str = include_str!("fixtures/bundle/one_token.js");
const TWO_TOKENS: &str = include_str!("fixtures/bundle/two_tokens.js");
const MINIFIED_SAFE: &str = include_str!("fixtures/bundle/minified_safe.js");
const HTML_SCRIPTS: &str = include_str!("fixtures/bundle/html_scripts.html");
const INLINE_SECRET: &str = include_str!("fixtures/bundle/inline_secret.html");
const IMPORTS_MAIN: &str = include_str!("fixtures/bundle/imports_main.js");
const IMPORTS_CHUNK: &str = include_str!("fixtures/bundle/imports_chunk.js");
const IMPORTS_DEEP: &str = include_str!("fixtures/bundle/imports_deep.js");
const SOURCE_MAP_JS: &str = include_str!("fixtures/bundle/source_map.js");
const SOURCE_MAP_DATA_JS: &str = include_str!("fixtures/bundle/source_map_data.js");
const SMALL_MAP_LOW: &str = include_str!("fixtures/bundle/small_map_low.map");
const SMALL_MAP_CODE: &str = include_str!("fixtures/bundle/small_map_code.map");
const LARGE_MAP_PREFIX: &[u8] = include_bytes!("fixtures/bundle/large_map_prefix.json");
const JWTS_JS: &str = include_str!("fixtures/bundle/jwts.js");
const SPECIAL_SECRETS_JS: &str = include_str!("fixtures/bundle/special_secrets.js");
const BAAS_JS: &str = include_str!("fixtures/bundle/baas.js");

const MIB: usize = 1024 * 1024;

fn scan_bundle(lab: &Lab, name: &str) -> Vec<Finding> {
    let (_world, client) = local(name, lab);
    scan_clients(&[client])
}

fn scan_clients(clients: &[Client]) -> Vec<Finding> {
    let ctx = Ctx {
        clients,
        lang: Lang::En,
    };
    let mut found = Vec::new();
    scan(&ctx, &checks::bundle::rules(), |event| {
        if let ScanEvent::Finding { finding } = event {
            found.push(finding.clone());
        }
        Ok(())
    })
    .expect("scan");
    found
}

fn finding<'a>(findings: &'a [Finding], id: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule_id == id).collect()
}

fn quoted_strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let quote = bytes[i];
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end] != quote {
                end += 1;
            }
            if end <= bytes.len() {
                out.push(text[start..end].to_string());
                i = end + 1;
            } else {
                break;
            }
        } else {
            i += 1;
        }
    }
    out
}

fn fixture_token(text: &str) -> String {
    quoted_strings(text)
        .into_iter()
        .find(|value| value.starts_with("ghp_"))
        .expect("a token in the fixture")
}

fn high_entropy_token(i: u64) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut x = i.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0xdead_beef_cafe_babe;
    let mut suffix = String::from("FAKE");
    for _ in 0..32 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        suffix.push(CHARS[(x as usize) % CHARS.len()] as char);
    }
    format!("ghp_{suffix}")
}

fn page(script: &str) -> Vec<u8> {
    format!("<!DOCTYPE html><html><head>{script}</head><body></body></html>").into_bytes()
}

#[test]
fn minified_bundle_over_one_mib_finds_token_at_end_and_safe_bundle_is_clean() {
    let safe = MINIFIED_SAFE.trim();
    let token_line = ONE_TOKEN.trim();
    let mut filler = String::with_capacity(MIB + 512);
    while filler.len() < MIB {
        filler.push_str(safe);
    }
    let mut vulnerable = filler.clone();
    vulnerable.push_str(token_line);
    assert!(vulnerable.len() > MIB);
    assert!(!vulnerable.contains('\n'));
    let mut safe_body = filler;
    while safe_body.len() < vulnerable.len() {
        safe_body.push(' ');
    }

    let html = page(r#"<script src="/static/app.js"></script>"#);
    let vulnerable_body = vulnerable.into_bytes();
    let html_a = html.clone();
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html_a),
            "/static/app.js" => Reply::new(
                200,
                &[("Content-Type", "application/javascript")],
                &vulnerable_body,
            ),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "bundle-big");
    let hits = finding(&findings, "bundle.github_pat");
    assert_eq!(hits.len(), 1);
    let hit = hits[0];
    assert_eq!(hit.status, Status::Fail);
    assert_eq!(hit.area, Area::Web);
    assert_eq!(hit.category, Category::Secrets);
    assert_eq!(hit.severity, Severity::Critical);
    assert!(hit.location.is_none());
    assert!(hit.http.is_none());
    assert!(
        hit.evidence
            .iter()
            .any(|e| e.starts_with("url: ") && e.ends_with("/static/app.js")),
        "{:?}",
        hit.evidence
    );
    let json = serde_json::to_string(&findings).expect("JSON");
    assert!(!json.contains(&fixture_token(ONE_TOKEN)));

    let html_b = html;
    let safe_body = safe_body.into_bytes();
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html_b),
            "/static/app.js" => Reply::new(
                200,
                &[("Content-Type", "application/javascript")],
                &safe_body,
            ),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "bundle-big-safe");
    assert!(findings.iter().all(|f| f.status == Status::Pass));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "bundle.secrets");
}

#[test]
fn same_secret_under_two_build_names_has_same_fingerprint() {
    let which = Arc::new(AtomicUsize::new(0));
    let body = ONE_TOKEN.as_bytes().to_vec();
    let handler_which = Arc::clone(&which);
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => {
                let script = if handler_which.load(SeqCst) == 0 {
                    r#"<script src="/static/main.111.js"></script>"#
                } else {
                    r#"<script src="/static/main.222.js"></script>"#
                };
                Reply::new(200, &[], script.as_bytes())
            }
            "/static/main.111.js" | "/static/main.222.js" => Reply::new(200, &[], &body),
            _ => Reply::new(404, &[], b"not found"),
        }
    });

    which.store(0, SeqCst);
    let first = scan_bundle(&lab, "same-secret-build-a");
    which.store(1, SeqCst);
    let second = scan_bundle(&lab, "same-secret-build-b");
    let a = finding(&first, "bundle.github_pat");
    let b = finding(&second, "bundle.github_pat");
    assert_eq!(a.len(), 1);
    assert_eq!(b.len(), 1);
    assert_eq!(a[0].fingerprint, b[0].fingerprint);

    let two = TWO_TOKENS.as_bytes().to_vec();
    let html = page(r#"<script src="/static/two.js"></script>"#);
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html),
            "/static/two.js" => Reply::new(200, &[], &two),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "two-secrets");
    let hits = finding(&findings, "bundle.github_pat");
    assert_eq!(hits.len(), 2);
    let fingerprints: BTreeSet<&str> = hits.iter().map(|f| f.fingerprint.as_str()).collect();
    assert_eq!(fingerprints.len(), 2);
}

#[test]
fn same_secret_in_two_files_is_one_finding_listing_both() {
    let html = page(r#"<script src="/static/a.js"></script><script src="/static/b.js"></script>"#);
    let body = ONE_TOKEN.as_bytes().to_vec();
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html),
            "/static/a.js" | "/static/b.js" => Reply::new(200, &[], &body),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "same-secret-two-files");
    let hits = finding(&findings, "bundle.github_pat");
    assert_eq!(hits.len(), 1);
    assert!(
        hits[0]
            .evidence
            .iter()
            .any(|e| e.starts_with("url: ") && e.ends_with("/static/a.js")),
        "{:?}",
        hits[0].evidence
    );
    assert!(
        hits[0]
            .evidence
            .iter()
            .any(|e| e.starts_with("url: ") && e.ends_with("/static/b.js")),
        "{:?}",
        hits[0].evidence
    );
}

#[test]
fn secret_across_piece_edge_is_one_finding() {
    let token = fixture_token(ONE_TOKEN);
    let mut body = "a".repeat(64 * 1024 - 10);
    body.push_str(&token);
    body.push_str(&"a".repeat(100));
    assert!(!body.contains('\n'));
    let html = page(r#"<script src="/static/edge.js"></script>"#);
    let body = body.into_bytes();
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html),
            "/static/edge.js" => Reply::new(200, &[], &body),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "piece-edge");
    let hits = finding(&findings, "bundle.github_pat");
    assert_eq!(hits.len(), 1);
    assert!(
        hits[0].evidence.iter().any(|e| e == "ghp_…(40)"),
        "{:?}",
        hits[0].evidence
    );
}

#[test]
fn one_mib_with_500_keys_is_done_within_30_seconds_in_debug() {
    let mut body = String::with_capacity(MIB + 1024);
    let step = MIB / 500;
    for i in 0..500u64 {
        body.push_str(&high_entropy_token(i));
        body.push(';');
        let target = ((i as usize) + 1) * step;
        if body.len() < target {
            body.extend(std::iter::repeat_n(' ', target - body.len()));
        }
    }
    while body.len() < MIB {
        body.push(' ');
    }
    assert!(body.len() >= MIB);
    assert!(!body.contains('\n'));
    let html = page(r#"<script src="/static/many.js"></script>"#);
    let body = body.into_bytes();
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html),
            "/static/many.js" => Reply::new(200, &[], &body),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let start = Instant::now();
    let findings = scan_bundle(&lab, "many-keys");
    let elapsed = start.elapsed();
    let hits = finding(&findings, "bundle.github_pat");
    assert_eq!(hits.len(), 500);
    assert!(elapsed < Duration::from_secs(30), "scan took {elapsed:?}");
}

#[test]
fn source_map_over_one_mib_is_found_and_body_is_cut() {
    let js = SOURCE_MAP_JS.as_bytes().to_vec();
    let html = page(r#"<script src="/static/app.js"></script>"#);
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html),
            "/static/app.js" => Reply::new(200, &[], &js),
            "/static/app.js.map" => Reply::large(
                200,
                &[],
                LARGE_MAP_PREFIX,
                b"padding-chunk-0123456789",
                200 * 1024 * 1024,
            ),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "source-map-large");
    let maps = finding(&findings, "exposed.source_map");
    assert_eq!(maps.len(), 1);
    let map = maps[0];
    assert_eq!(map.status, Status::Fail);
    assert_eq!(map.area, Area::Web);
    assert_eq!(map.category, Category::ExposedFiles);
    assert_eq!(map.cwe, ["CWE-540"]);
    assert_eq!(map.severity, Severity::Medium);
    assert!(map.http.is_none());
    assert!(map.location.is_none());
    assert!(
        map.evidence.iter().any(|e| e == "path: /static/app.js.map"),
        "{:?}",
        map.evidence
    );
    assert!(map.evidence.iter().any(|e| e == "status: 200"));
    let body = lab
        .bodies()
        .into_iter()
        .find(|b| b.target == "/static/app.js.map")
        .expect("the lab recorded the map answer");
    assert_eq!(body.body_len, 200 * 1024 * 1024);
    assert!(!body.read_to_end());
}

#[test]
fn source_map_proof_and_sources_content() {
    let html = page(
        r#"<script src="/static/low.js"></script><script src="/static/code.js"></script><script src="/static/inline.js"></script>"#,
    );
    let low_map = SMALL_MAP_LOW.as_bytes().to_vec();
    let code_map = SMALL_MAP_CODE.as_bytes().to_vec();
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html),
            "/static/low.js" => Reply::new(200, &[], b"var l=1;//# sourceMappingURL=low.map"),
            "/static/code.js" => Reply::new(200, &[], b"var c=1;//# sourceMappingURL=code.map"),
            "/static/inline.js" => Reply::new(200, &[], SOURCE_MAP_DATA_JS.as_bytes()),
            "/static/low.map" => Reply::new(200, &[], &low_map),
            "/static/code.map" => Reply::new(200, &[], &code_map),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "source-map-proof");
    let maps = finding(&findings, "exposed.source_map");
    assert_eq!(maps.len(), 2);
    let low = maps
        .iter()
        .find(|f| f.evidence.iter().any(|e| e == "path: /static/low.map"))
        .expect("low map finding");
    assert_eq!(low.severity, Severity::Low);
    let code = maps
        .iter()
        .find(|f| f.evidence.iter().any(|e| e == "path: /static/code.map"))
        .expect("code map finding");
    assert_eq!(code.severity, Severity::Medium);
    let requests = lab.requests();
    assert!(!requests.iter().any(|r| r.contains("data")), "{requests:?}");
}

#[test]
fn root_without_200_or_compressed_is_skipped() {
    let lab = Lab::http(|_| Reply::new(500, &[], b"server error"));
    let findings = scan_bundle(&lab, "root-500");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_id, "bundle.secrets");
    assert_eq!(findings[0].status, Status::Skipped);
    assert!(
        !findings
            .iter()
            .any(|f| matches!(f.status, Status::Pass | Status::Fail))
    );
    assert!(
        findings[0]
            .evidence
            .iter()
            .any(|e| e.contains("500") && e.contains('/')),
        "{:?}",
        findings[0].evidence
    );

    let lab = Lab::http(|_| Reply::new(200, &[("Content-Encoding", "gzip")], b"compressed page"));
    let findings = scan_bundle(&lab, "root-compressed");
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
}

#[test]
fn html_parsing_follows_base_and_ignores_comments_and_other_hosts() {
    let html = HTML_SCRIPTS.as_bytes().to_vec();
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html),
            p if p.ends_with(".js") => Reply::new(200, &[], b"var ok=1;"),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "html-parse");
    let requests: BTreeSet<String> = lab.requests().into_iter().collect();
    let expected: BTreeSet<String> = [
        "GET /",
        "GET /app/one.js",
        "GET /app/two.js",
        "GET /three.js",
        "GET /app/four.js",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    assert_eq!(requests, expected);
    assert!(!findings.iter().any(|f| f.status == Status::Fail));
    let skipped: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "bundle.secrets" && f.status == Status::Skipped)
        .collect();
    assert_eq!(skipped.len(), 1);
    assert!(
        skipped[0]
            .evidence
            .iter()
            .any(|e| e.contains("other.example")),
        "{:?}",
        skipped[0].evidence
    );
}

#[test]
fn inline_scripts_and_one_level_of_imports_are_scanned() {
    let html = INLINE_SECRET.as_bytes().to_vec();
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "inline-secret");
    let hits = finding(&findings, "bundle.github_pat");
    assert_eq!(hits.len(), 1);
    assert_eq!(lab.requests(), vec!["GET /".to_string()]);

    let html = page(r#"<script type="module" src="/static/main.js"></script>"#);
    let main = IMPORTS_MAIN.as_bytes().to_vec();
    let chunk = IMPORTS_CHUNK.as_bytes().to_vec();
    let deep = IMPORTS_DEEP.as_bytes().to_vec();
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html),
            "/static/main.js" => Reply::new(200, &[], &main),
            "/static/chunk-abc.js" => Reply::new(200, &[], &chunk),
            "/static/deep.js" => Reply::new(200, &[], &deep),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "imports");
    let hits = finding(&findings, "bundle.github_pat");
    assert_eq!(hits.len(), 1);
    let requests: BTreeSet<String> = lab.requests().into_iter().collect();
    let expected: BTreeSet<String> = ["GET /", "GET /static/main.js", "GET /static/chunk-abc.js"]
        .into_iter()
        .map(str::to_string)
        .collect();
    assert_eq!(requests, expected);
    let json = serde_json::to_string(&findings).expect("JSON");
    assert!(!json.contains(&fixture_token(IMPORTS_DEEP)));
}

#[test]
fn compressed_cut_and_over_cap_scripts_are_named_in_one_skipped_finding() {
    let html = page(
        r#"<script src="/ok.js"></script><script src="/missing.js"></script><script src="/gzip.js"></script><script src="/big.js"></script><script src="//cdn.example/lib.js"></script>"#,
    );
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html),
            "/ok.js" => Reply::new(200, &[], b"var ok=1;"),
            "/missing.js" => Reply::new(404, &[], b"not found"),
            "/gzip.js" => Reply::new(200, &[("Content-Encoding", "gzip")], b"compressed script"),
            "/big.js" => Reply::large(
                200,
                &[("Content-Type", "application/javascript")],
                b"var a=1;",
                b"var b=2;",
                5 * MIB + 100,
            ),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "script-problems");
    let skipped: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "bundle.secrets" && f.status == Status::Skipped)
        .collect();
    assert_eq!(skipped.len(), 1);
    let evidence = &skipped[0].evidence;
    assert!(
        evidence
            .iter()
            .any(|e| e.contains("/gzip.js") && e.contains("compressed")),
        "{evidence:?}"
    );
    assert!(
        evidence
            .iter()
            .any(|e| e.contains("/big.js") && (e.contains("cut") || e.contains("limit"))),
        "{evidence:?}"
    );
    assert!(
        evidence.iter().any(|e| e.contains("cdn.example")),
        "{evidence:?}"
    );
    assert!(
        !evidence.iter().any(|e| e.contains("/missing.js")),
        "{evidence:?}"
    );
    assert!(!findings.iter().any(|f| f.status == Status::Pass));
}

#[test]
fn lab_records_no_request_to_other_host_baas_or_over_cap() {
    let scripts: String = (0..45)
        .map(|i| format!(r#"<script src="/s{i}.js"></script>"#))
        .collect();
    let html = format!(
        r#"<!DOCTYPE html><html><head><script src="//cdn.example/evil.js"></script>{scripts}</head><body></body></html>"#
    )
    .into_bytes();
    let baas = BAAS_JS.as_bytes().to_vec();
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        if path == "/" {
            Reply::new(200, &[], &html)
        } else if path == "/s0.js" {
            Reply::new(200, &[], &baas)
        } else if path.starts_with("/s") && path.ends_with(".js") {
            Reply::new(200, &[], b"var ok=1;")
        } else {
            Reply::new(404, &[], b"not found")
        }
    });
    let findings = scan_bundle(&lab, "cap-baas");
    let requests = lab.requests();
    assert_eq!(requests.len(), 41, "{requests:?}");
    assert!(
        requests
            .iter()
            .all(|r| r.starts_with("GET /s") || r == "GET /")
    );
    assert!(!requests.iter().any(|r| r.contains("/s40.js")));
    assert!(!requests.iter().any(|r| r.contains("/s44.js")));
    assert!(!requests.iter().any(|r| r.contains("evil")));
    assert!(!requests.iter().any(|r| r.contains("supabase")));
    assert!(!requests.iter().any(|r| r.contains("firebase")));
    let skipped: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.rule_id == "bundle.secrets" && f.status == Status::Skipped)
        .collect();
    assert_eq!(skipped.len(), 1);
    assert!(
        skipped[0].evidence.iter().any(|e| e.contains("/s40.js")),
        "{:?}",
        skipped[0].evidence
    );
    assert!(
        skipped[0]
            .evidence
            .iter()
            .any(|e| e.contains("cdn.example")),
        "{:?}",
        skipped[0].evidence
    );

    let supa = finding(&findings, "baas.supabase_project");
    assert_eq!(supa.len(), 1);
    assert_eq!(supa[0].severity, Severity::Info);
    assert_eq!(supa[0].category, Category::Baas);
    let firebase = finding(&findings, "baas.firebase_project");
    assert_eq!(firebase.len(), 2);
    assert!(
        firebase
            .iter()
            .all(|f| f.severity == Severity::Info && f.category == Category::Baas)
    );
}

#[test]
fn jwt_tokens_are_classified_without_verifying_signature() {
    let html = page(r#"<script src="/app.js"></script>"#);
    let js = JWTS_JS.as_bytes().to_vec();
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html),
            "/app.js" => Reply::new(200, &[], &js),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "jwts");
    let anon = finding(&findings, "baas.supabase_anon_key");
    assert_eq!(anon.len(), 1);
    assert_eq!(anon[0].status, Status::Fail);
    assert_eq!(anon[0].area, Area::Web);
    assert_eq!(anon[0].category, Category::Baas);
    assert_eq!(anon[0].severity, Severity::Info);
    assert!(anon[0].location.is_none());
    assert!(anon[0].http.is_none());

    let service = finding(&findings, "baas.supabase_service_role");
    assert_eq!(service.len(), 1);
    assert_eq!(service[0].status, Status::Fail);
    assert_eq!(service[0].category, Category::Baas);
    assert_eq!(service[0].severity, Severity::Critical);

    let other = finding(&findings, "bundle.jwt");
    assert_eq!(other.len(), 3);
    assert!(
        other
            .iter()
            .all(|f| f.severity == Severity::High && f.category == Category::Secrets)
    );
    let fingerprints: BTreeSet<&str> = anon
        .iter()
        .chain(service.iter())
        .chain(other.iter())
        .map(|f| f.fingerprint.as_str())
        .collect();
    assert_eq!(fingerprints.len(), 5);
    let json = serde_json::to_string(&findings).expect("JSON");
    for token in quoted_strings(JWTS_JS) {
        assert!(!json.contains(&token), "a JWT leaked");
    }
}

#[test]
fn gcp_generic_public_env_and_project_urls_are_normal_browser_findings() {
    let html = page(r#"<script src="/special.js"></script><script src="/baas.js"></script>"#);
    let special = SPECIAL_SECRETS_JS.as_bytes().to_vec();
    let baas = BAAS_JS.as_bytes().to_vec();
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html),
            "/special.js" => Reply::new(200, &[], &special),
            "/baas.js" => Reply::new(200, &[], &baas),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "special");
    let google = finding(&findings, "bundle.google_api_key");
    assert_eq!(google.len(), 1);
    assert_eq!(google[0].severity, Severity::Info);
    assert_eq!(google[0].category, Category::Secrets);
    assert!(
        google[0]
            .remediation
            .to_ascii_lowercase()
            .contains("restrict"),
        "{}",
        google[0].remediation
    );
    assert!(finding(&findings, "bundle.gcp_api_key").is_empty());

    let generic = finding(&findings, "bundle.generic_api_key");
    assert!(!generic.is_empty());
    assert!(
        generic
            .iter()
            .all(|f| f.severity == Severity::Medium && f.confidence == Confidence::Low)
    );

    let public = finding(&findings, "bundle.public_env_secret");
    assert_eq!(public.len(), 1);
    assert_eq!(public[0].category, Category::ClientExposure);
    assert_eq!(public[0].severity, Severity::Critical);
    assert!(finding(&findings, "client_exposure.public_env_secret").is_empty());
    assert!(finding(&findings, "secrets.github_pat").is_empty());

    let supa = finding(&findings, "baas.supabase_project");
    assert_eq!(supa.len(), 1);
    assert_eq!(supa[0].category, Category::Baas);
    assert_eq!(supa[0].severity, Severity::Info);
    assert!(
        supa[0]
            .evidence
            .iter()
            .any(|e| e.contains("https://fake-example.supabase.co")),
        "{:?}",
        supa[0].evidence
    );
    let firebase = finding(&findings, "baas.firebase_project");
    assert_eq!(firebase.len(), 2);
    for finding in &firebase {
        assert_eq!(finding.category, Category::Baas);
        assert_eq!(finding.severity, Severity::Info);
        assert!(
            finding
                .evidence
                .iter()
                .any(|e| e.starts_with("url: https://fake-example")),
            "{:?}",
            finding.evidence
        );
    }
    let requests: BTreeSet<String> = lab.requests().into_iter().collect();
    let expected: BTreeSet<String> = ["GET /", "GET /special.js", "GET /baas.js"]
        .into_iter()
        .map(str::to_string)
        .collect();
    assert_eq!(requests, expected);
}

#[test]
fn secret_finding_uses_local_assumption_masked_value_and_url_without_query() {
    let html = page(r#"<script src="/static/app.js?v=123"></script>"#);
    let body = ONE_TOKEN.as_bytes().to_vec();
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(200, &[], &html),
            "/static/app.js" => Reply::new(200, &[], &body),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "secret-fields");
    let hits = finding(&findings, "bundle.github_pat");
    assert_eq!(hits.len(), 1);
    let hit = hits[0];
    assert_eq!(hit.status, Status::Fail);
    assert_eq!(hit.assumptions, ["the same app is served on the internet"]);
    assert_eq!(hit.confidence, Confidence::Low);
    assert_eq!(hit.cwe, ["CWE-798"]);
    assert_eq!(hit.owasp, ["A07:2021"]);
    assert!(hit.location.is_none());
    assert!(hit.http.is_none());
    assert!(
        hit.evidence.iter().any(|e| e == "ghp_…(40)"),
        "{:?}",
        hit.evidence
    );
    let url = hit
        .evidence
        .iter()
        .find(|e| e.starts_with("url: "))
        .expect("url evidence");
    assert!(url.ends_with("/static/app.js"), "{url}");
    assert!(!url.contains('?'), "{url}");
    let json = serde_json::to_string(&findings).expect("JSON");
    assert!(!json.contains(&fixture_token(ONE_TOKEN)));
}

#[test]
fn root_redirect_inside_origin_is_followed_once() {
    let body = ONE_TOKEN.as_bytes().to_vec();
    let lab = Lab::http(move |record| {
        let path = record.target.split('?').next().unwrap_or_default();
        match path {
            "/" => Reply::new(302, &[("Location", "/app/index.html")], b""),
            "/app/index.html" => Reply::new(200, &[], b"<script src=\"./main.js\"></script>"),
            "/app/main.js" => Reply::new(200, &[], &body),
            _ => Reply::new(404, &[], b"not found"),
        }
    });
    let findings = scan_bundle(&lab, "root-redirect");
    assert_eq!(finding(&findings, "bundle.github_pat").len(), 1);
    let requests: BTreeSet<String> = lab.requests().into_iter().collect();
    let expected: BTreeSet<String> = ["GET /", "GET /app/index.html", "GET /app/main.js"]
        .into_iter()
        .map(str::to_string)
        .collect();
    assert_eq!(requests, expected);

    let lab = Lab::http(|_| Reply::new(302, &[("Location", "https://other.example/app")], b""));
    let findings = scan_bundle(&lab, "root-redirect-other");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].status, Status::Skipped);
    assert_eq!(lab.requests(), vec!["GET /".to_string()]);
}

#[test]
fn baas_project_in_scope_is_never_requested() {
    let world = lab::World::new(
        "baas-scope",
        &[
            "https://site.example",
            "https://fake-example.supabase.co",
            "https://fake-example.firebaseapp.com",
        ],
    );
    let site_line = world.line("https://site.example");
    let supabase_line = world.line("https://fake-example.supabase.co");
    let firebase_line = world.line("https://fake-example.firebaseapp.com");
    let html = page(r#"<script src="/app.js"></script>"#);
    let baas = BAAS_JS.as_bytes().to_vec();
    let site_lab = Lab::https("site.example", move |record| {
        if record.target == zwei_core::verify::VERIFY_PATH {
            Reply::ok(&site_line)
        } else if record.target == "/" {
            Reply::new(200, &[], &html)
        } else if record.target == "/app.js" {
            Reply::new(200, &[], &baas)
        } else {
            Reply::new(404, &[], b"not found")
        }
    });
    let supa_lab = Lab::https("fake-example.supabase.co", move |record| {
        if record.target == zwei_core::verify::VERIFY_PATH {
            Reply::ok(&supabase_line)
        } else {
            Reply::new(200, &[], b"should not be requested")
        }
    });
    let firebase_lab = Lab::https("fake-example.firebaseapp.com", move |record| {
        if record.target == zwei_core::verify::VERIFY_PATH {
            Reply::ok(&firebase_line)
        } else {
            Reply::new(200, &[], b"should not be requested")
        }
    });
    let routes = [
        ("site.example", 443, &site_lab),
        ("fake-example.supabase.co", 443, &supa_lab),
        ("fake-example.firebaseapp.com", 443, &firebase_lab),
    ];
    let clients = world.clients(&network(&routes));
    let supa_before = supa_lab.requests();
    let firebase_before = firebase_lab.requests();
    let ctx = Ctx {
        clients: &clients,
        lang: Lang::En,
    };
    let rules = checks::bundle::rules();
    let rule = rules
        .iter()
        .find(|r| r.def.id == "bundle.secrets")
        .expect("bundle rule");
    let findings = (rule.run)(&ctx, &clients[0]);
    assert_eq!(supa_lab.requests(), supa_before);
    assert_eq!(firebase_lab.requests(), firebase_before);
    assert_eq!(finding(&findings, "baas.supabase_project").len(), 1);
    assert_eq!(finding(&findings, "baas.firebase_project").len(), 2);
}
