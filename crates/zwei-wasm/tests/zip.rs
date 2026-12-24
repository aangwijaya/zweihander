//! Acceptance tests for M6W.3: the `.zip` reader and `Scanner::add_zip`
//! (`zwei_wasm::zip`), run natively against fixtures made by `generate.mjs`.

use std::path::{Path, PathBuf};

use serde_json::Value;
use zwei_code::ScanOpts;
use zwei_code::context::{self, APPLIED_PRIVATE, Context, REPO_IS_PUBLIC};
use zwei_code::scan_files;
use zwei_core::{Confidence, Exposure, Lang, Report, Severity, Target};
use zwei_wasm::api::{ApiError, Scanner};
use zwei_wasm::zip;

const CLOCK: u64 = 1_765_000_000;

fn fixed_clock() -> u64 {
    CLOCK
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/zip")
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(fixtures().join(name)).expect("read zip fixture")
}

fn parse_report(json: &str) -> Report {
    serde_json::from_str(json).expect("report JSON")
}

fn coverage_of(report: &Report) -> Value {
    match &report.targets[0] {
        Target::Codebase { coverage, .. } => serde_json::to_value(coverage).expect("coverage JSON"),
        other => panic!("unexpected target {other:?}"),
    }
}

fn assert_complete(coverage: &Value) {
    assert_eq!(coverage["state"], "complete", "{coverage}");
    for name in [
        "binary",
        "minified",
        "symlink",
        "too_large",
        "unreadable",
        "duplicate",
        "archive",
    ] {
        assert_eq!(coverage["skipped"][name], 0, "{name}: {coverage}");
    }
    assert_eq!(coverage["missed"], serde_json::json!([]), "{coverage}");
    assert_eq!(coverage["entry_limit"], false, "{coverage}");
    assert_eq!(coverage["depth_limit"], false, "{coverage}");
}

fn scan_zip(name: &str) -> (Report, Value) {
    let bytes = fixture(name);
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner.add_zip(&bytes).expect("add_zip");
    let report = parse_report(&scanner.finish().expect("finish"));
    let coverage = coverage_of(&report);
    (report, coverage)
}

fn secret_locations(report: &Report) -> Vec<String> {
    let mut files: Vec<String> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "secrets.github_pat")
        .filter_map(|f| f.location.as_ref().map(|l| l.file.clone()))
        .collect();
    files.sort();
    files.dedup();
    files
}

fn all_locations(report: &Report) -> Vec<String> {
    let mut files: Vec<String> = report
        .findings
        .iter()
        .filter_map(|f| f.location.as_ref().map(|l| l.file.clone()))
        .collect();
    files.sort();
    files.dedup();
    files
}

fn rls_summary(report: &Report) -> Vec<(String, String, String, String, u32, Vec<String>)> {
    let mut found: Vec<_> = report
        .findings
        .iter()
        .filter(|f| zwei_code::rls::RLS_RULE_IDS.contains(&f.rule_id.as_str()))
        .map(|f| {
            let loc = f.location.as_ref().expect("location");
            (
                f.rule_id.clone(),
                serde_json::to_value(f.severity)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string(),
                serde_json::to_value(f.confidence)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string(),
                loc.file.clone(),
                loc.line,
                f.evidence.clone(),
            )
        })
        .collect();
    found.sort();
    found
}

#[test]
fn rls_findings_match_between_zip_and_scan_files() {
    let (report, coverage) = scan_zip("rls.zip");
    assert_complete(&coverage);
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rls_repo");
    let files: Vec<(String, String)> = [
        "supabase/migrations/01_x.sql",
        "supabase/migrations/02_y.sql",
    ]
    .iter()
    .map(|rel| {
        (
            rel.to_string(),
            std::fs::read_to_string(root.join(rel)).expect("read rls fixture"),
        )
    })
    .collect();
    let opts = ScanOpts {
        lang: Lang::En,
        clock: Some(fixed_clock),
        ..ScanOpts::default()
    };
    let target = Target::Codebase {
        path: ".".to_string(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    let expected = scan_files(files, target, None, &opts, &mut |_| {}).expect("scan_files");
    assert_eq!(rls_summary(&report), rls_summary(&expected));
    let found = rls_summary(&report);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert!(
        found
            .iter()
            .any(|(id, sev, ..)| id == zwei_code::rls::TABLE_WITHOUT_RLS_ID && sev == "high")
    );
    assert!(
        found
            .iter()
            .any(|(id, sev, ..)| id == zwei_code::rls::RLS_ENABLED_LATER_ID && sev == "info")
    );
}

#[test]
fn crc32_matches_the_standard_vector() {
    assert_eq!(zip::crc32(b"123456789"), 0xCBF4_3926);
}

#[test]
fn normal_archive_is_scanned_like_a_folder() {
    let bytes = fixture("normal.zip");
    let archive = zip::read(&bytes).expect("read normal.zip");
    assert_eq!(archive.skipped, zip::Skipped::default());
    let paths: Vec<&str> = archive.entries.iter().map(|e| e.path.as_str()).collect();
    assert!(paths.contains(&"src/app.js"), "{paths:?}");
    assert!(paths.contains(&"win/src/util.js"), "{paths:?}");
    assert!(!paths.contains(&"src/"), "directory entry is not a file");

    let app = archive
        .entries
        .iter()
        .find(|e| e.path == "src/app.js")
        .expect("app.js");
    let data = app.data(&bytes).expect("inflate app.js");
    assert!(String::from_utf8(data).unwrap().contains("ghp_FAKE"));

    let (report, coverage) = scan_zip("normal.zip");
    assert_eq!(secret_locations(&report), ["src/app.js", "win/src/util.js"]);
    assert!(!all_locations(&report).contains(&"ignored.txt".to_string()));
    assert_complete(&coverage);
    match &report.targets[0] {
        zwei_core::Target::Codebase { files_scanned, .. } => {
            assert_eq!(
                *files_scanned, 6,
                "README, app.js, util.js, notes, .gitignore, empty.txt; ignored.txt dropped"
            );
        }
        other => panic!("unexpected target {other:?}"),
    }
}

#[test]
fn github_style_top_directory_is_stripped() {
    let bytes = fixture("github.zip");
    let archive = zip::read(&bytes).expect("read github.zip");
    let paths: Vec<&str> = archive.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["README.md", "src/app.js"]);

    let (report, coverage) = scan_zip("github.zip");
    assert_eq!(secret_locations(&report), ["src/app.js"]);
    assert!(
        all_locations(&report)
            .iter()
            .all(|p| !p.starts_with("demo-main/")),
        "{:?}",
        all_locations(&report)
    );
    assert_complete(&coverage);
}

#[test]
fn traversal_paths_are_skipped() {
    let bytes = fixture("traversal.zip");
    let archive = zip::read(&bytes).expect("read traversal.zip");
    assert_eq!(archive.skipped.unsafe_path, 3);
    let paths: Vec<&str> = archive.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["ok.txt"]);

    let (report, coverage) = scan_zip("traversal.zip");
    assert_eq!(coverage["skipped"]["archive"], 3, "{coverage}");
    assert_eq!(coverage["state"], "partial", "{coverage}");
    assert_eq!(
        coverage["missed"].as_array().unwrap().len(),
        3,
        "{coverage}"
    );
    assert_eq!(secret_locations(&report), ["ok.txt"]);
    assert!(
        all_locations(&report)
            .iter()
            .all(|p| !p.contains("..") && !p.contains("escape") && !p.contains("outside"))
    );
}

#[test]
fn absolute_paths_and_nul_are_skipped() {
    let bytes = fixture("absolute.zip");
    let archive = zip::read(&bytes).expect("read absolute.zip");
    assert_eq!(archive.skipped.unsafe_path, 4);
    let paths: Vec<&str> = archive.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["ok.txt"]);

    let (report, coverage) = scan_zip("absolute.zip");
    assert_eq!(coverage["skipped"]["archive"], 4, "{coverage}");
    assert_eq!(coverage["state"], "partial", "{coverage}");
    assert_eq!(
        coverage["missed"].as_array().unwrap().len(),
        4,
        "{coverage}"
    );
    assert_eq!(secret_locations(&report), ["ok.txt"]);
}

#[test]
fn bomb_is_rejected_before_scanning() {
    let bytes = fixture("bomb.zip");
    let archive = zip::read(&bytes).expect("read bomb.zip");
    assert_eq!(archive.skipped.bomb, 1);
    let paths: Vec<&str> = archive.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["ok.txt"]);

    let (report, coverage) = scan_zip("bomb.zip");
    assert_eq!(coverage["skipped"]["archive"], 1, "{coverage}");
    assert_eq!(coverage["skipped"]["too_large"], 0, "{coverage}");
    assert_eq!(coverage["missed"][0]["path"], "zeros.txt");
    assert_eq!(secret_locations(&report), ["ok.txt"]);
}

#[test]
fn inflate_stops_at_the_one_mib_cap() {
    let bytes = fixture("too_large.zip");
    let archive = zip::read(&bytes).expect("read too_large.zip");
    let liar = archive
        .entries
        .iter()
        .find(|e| e.path == "liar.txt")
        .expect("liar.txt listed after central directory parse");
    assert_eq!(liar.data(&bytes), Err(zip::ExtractError::TooLarge));

    let (report, coverage) = scan_zip("too_large.zip");
    assert_eq!(coverage["skipped"]["too_large"], 1, "{coverage}");
    assert_eq!(coverage["skipped"]["archive"], 0, "{coverage}");
    assert_eq!(coverage["missed"][0]["path"], "liar.txt");
    assert_eq!(secret_locations(&report), ["ok.txt"]);
}

#[test]
fn bad_crc_entry_is_skipped() {
    let bytes = fixture("bad_crc.zip");
    let archive = zip::read(&bytes).expect("read bad_crc.zip");
    let bad = archive
        .entries
        .iter()
        .find(|e| e.path == "bad.txt")
        .expect("bad.txt listed after central directory parse");
    assert_eq!(bad.data(&bytes), Err(zip::ExtractError::Crc));

    let (report, coverage) = scan_zip("bad_crc.zip");
    assert_eq!(coverage["skipped"]["archive"], 1, "{coverage}");
    assert_eq!(coverage["missed"][0]["path"], "bad.txt");
    assert_eq!(secret_locations(&report), Vec::<String>::new());
    assert!(!all_locations(&report).contains(&"bad.txt".to_string()));
}

#[test]
fn encrypted_entry_is_skipped_not_an_error() {
    let bytes = fixture("encrypted.zip");
    let archive = zip::read(&bytes).expect("read encrypted.zip");
    assert_eq!(archive.skipped.encrypted, 1);
    assert!(archive.entries.is_empty());

    let (report, coverage) = scan_zip("encrypted.zip");
    assert_eq!(coverage["skipped"]["archive"], 1, "{coverage}");
    assert_eq!(coverage["missed"][0]["path"], "secret.txt");
    assert_eq!(secret_locations(&report), Vec::<String>::new());
    assert!(all_locations(&report).is_empty());
    match &report.targets[0] {
        zwei_core::Target::Codebase { files_scanned, .. } => assert_eq!(*files_scanned, 0),
        other => panic!("unexpected target {other:?}"),
    }
}

#[test]
fn zip64_marker_is_skipped_not_an_error() {
    let bytes = fixture("zip64.zip");
    let archive = zip::read(&bytes).expect("read zip64.zip");
    assert_eq!(archive.skipped.zip64, 1);
    let paths: Vec<&str> = archive.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["ok.txt"]);

    let (report, coverage) = scan_zip("zip64.zip");
    assert_eq!(coverage["skipped"]["archive"], 1, "{coverage}");
    assert_eq!(coverage["missed"][0]["path"], "marked.txt");
    assert_eq!(secret_locations(&report), ["ok.txt"]);
}

#[test]
fn unsupported_method_is_skipped_not_an_error() {
    let bytes = fixture("unsupported.zip");
    let archive = zip::read(&bytes).expect("read unsupported.zip");
    assert_eq!(archive.skipped.unsupported, 1);
    assert!(archive.entries.is_empty());

    let (report, coverage) = scan_zip("unsupported.zip");
    assert_eq!(coverage["skipped"]["archive"], 1, "{coverage}");
    assert_eq!(coverage["missed"][0]["path"], "bzip.txt");
    assert_eq!(secret_locations(&report), Vec::<String>::new());
    assert!(all_locations(&report).is_empty());
    match &report.targets[0] {
        zwei_core::Target::Codebase { files_scanned, .. } => assert_eq!(*files_scanned, 0),
        other => panic!("unexpected target {other:?}"),
    }
}

#[test]
fn node_modules_inside_zip_is_pruned() {
    let (report, coverage) = scan_zip("node_modules.zip");
    assert_eq!(secret_locations(&report), ["src/app.js"]);
    assert!(
        all_locations(&report)
            .iter()
            .all(|p| !p.starts_with("node_modules/")),
        "{:?}",
        all_locations(&report)
    );
    assert_complete(&coverage);
}

#[test]
fn cap_is_applied_after_walk_rules() {
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner
        .add_zip(&fixture("many_after_walk.zip"))
        .expect("20,000 selected entries with node_modules pruned is under the cap");

    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    let err = scanner.add_zip(&fixture("too_many.zip")).unwrap_err();
    assert!(matches!(err, ApiError::UseCli { .. }), "{err:?}");
    assert_eq!(err.code(), "use_cli");
    let body: Value = serde_json::from_str(&err.to_json()).unwrap();
    assert_eq!(body["files"], 20_001);
}

#[test]
fn pruned_top_directory_is_not_stripped() {
    let bytes = fixture("pruned_top.zip");
    let archive = zip::read(&bytes).expect("read pruned_top.zip");
    assert_eq!(archive.skipped, zip::Skipped::default());
    let paths: Vec<&str> = archive.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(
        paths,
        ["node_modules/pkg/package.json", "node_modules/pkg/index.js"]
    );

    let (report, coverage) = scan_zip("pruned_top.zip");
    assert_complete(&coverage);
    assert_eq!(secret_locations(&report), Vec::<String>::new());
    assert!(all_locations(&report).is_empty());
    match &report.targets[0] {
        zwei_core::Target::Codebase { files_scanned, .. } => assert_eq!(*files_scanned, 0),
        other => panic!("unexpected target {other:?}"),
    }
}

#[test]
fn overlapping_entries_are_skipped_as_corrupt() {
    let bytes = fixture("overlapping.zip");
    let archive = zip::read(&bytes).expect("read overlapping.zip");
    assert_eq!(archive.skipped.corrupt, 1);
    let paths: Vec<&str> = archive.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["a.txt"]);

    let (report, coverage) = scan_zip("overlapping.zip");
    assert_eq!(coverage["skipped"]["archive"], 1, "{coverage}");
    assert_eq!(coverage["missed"][0]["path"], "b.txt");
    assert_eq!(secret_locations(&report), ["a.txt"]);
}

#[test]
fn total_bytes_cap_is_200_mb_for_zips() {
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    let err = scanner.add_zip(&fixture("too_big.zip")).unwrap_err();
    assert!(matches!(err, ApiError::UseCli { .. }), "{err:?}");
    assert_eq!(err.code(), "use_cli");
    let body: Value = serde_json::from_str(&err.to_json()).unwrap();
    assert_eq!(body["files"], 201);
    assert_eq!(body["bytes"], 201 * 1024 * 1024);
    assert_eq!(body["max_bytes"], zwei_wasm::api::MAX_TOTAL_BYTES);
}

#[test]
fn non_zip_input_is_bad_input_not_a_panic() {
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    let err = scanner.add_zip(b"not a zip archive").unwrap_err();
    assert!(matches!(err, ApiError::BadInput(_)), "{err:?}");
    assert_eq!(err.code(), "bad_input");
}

#[test]
fn symlink_entries_are_skipped_like_the_walk() {
    let (report, coverage) = scan_zip("symlink.zip");
    assert_eq!(secret_locations(&report), ["ok.txt"]);
    assert_eq!(coverage["skipped"]["symlink"], 1, "{coverage}");
    assert_eq!(coverage["state"], "complete", "{coverage}");
    assert_eq!(coverage["missed"], serde_json::json!([]), "{coverage}");
}

#[test]
fn inflate_stops_at_the_declared_size() {
    let bytes = fixture("short_liar.zip");
    let archive = zip::read(&bytes).expect("read short_liar.zip");
    let liar = archive
        .entries
        .iter()
        .find(|e| e.path == "liar.txt")
        .expect("liar.txt listed");
    assert_eq!(liar.data(&bytes), Err(zip::ExtractError::TooLarge));
    let empty = archive
        .entries
        .iter()
        .find(|e| e.path == "empty.txt")
        .expect("empty.txt listed");
    assert_eq!(empty.data(&bytes), Ok(Vec::new()));
}

const NGINX_WITHOUT_HYBRID: &str =
    "server {\n    listen 443 ssl;\n    ssl_ecdh_curve prime256v1;\n}\n";
const CONTEXT_PRIVATE: &str = "[context]\nrepo_visibility = \"private\"\n";
const CONTEXT_LONG: &str = "[context]\ncrypto_lifetime = \"long\"\n";
const CONTEXT_INVALID: &str = "[context]\nrepo_visibility = \"secret\"\n";
const CONTEXT_BROKEN: &str = "[context\nrepo_visibility = \"private\"\n";

fn fake_token() -> String {
    let text = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/paste/secrets_vulnerable.txt"),
    )
    .expect("read paste fixture");
    text.lines()
        .find_map(|line| line.strip_prefix("GITHUB_TOKEN="))
        .expect("token line in fixture")
        .trim()
        .to_string()
}

/// Builds a stored zip archive from `(name, text)` entries.
fn build_zip(entries: &[(String, String)]) -> Vec<u8> {
    let raw: Vec<(String, Vec<u8>)> = entries
        .iter()
        .map(|(name, text)| (name.clone(), text.as_bytes().to_vec()))
        .collect();
    build_zip_bytes(&raw)
}

/// Builds a stored zip archive from `(name, bytes)` entries.
fn build_zip_bytes(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in entries {
        let name = name.as_bytes();
        let data = data.as_slice();
        let crc = zip::crc32(data);
        let offset = out.len() as u32;
        let size = data.len() as u32;

        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(data);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[derive(Clone)]
struct ZipEntrySpec {
    name: String,
    data: Vec<u8>,
    raw: Vec<u8>,
    method: u16,
    crc: u32,
    flags: u16,
    made_by: u16,
    external: u32,
    comp_size: Option<u32>,
    uncomp_size: Option<u32>,
    local_sig: u32,
}

impl ZipEntrySpec {
    fn stored(name: &str, data: impl AsRef<[u8]>) -> ZipEntrySpec {
        let data = data.as_ref().to_vec();
        let crc = zip::crc32(&data);
        ZipEntrySpec {
            name: name.to_string(),
            raw: data.clone(),
            data,
            method: 0,
            crc,
            flags: 0x0800,
            made_by: 20,
            external: 0,
            comp_size: None,
            uncomp_size: None,
            local_sig: 0x0403_4b50,
        }
    }
}

fn build_zip_specs(entries: &[ZipEntrySpec]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut central = Vec::new();
    for entry in entries {
        let name = entry.name.as_bytes();
        let comp_size = entry.comp_size.unwrap_or(entry.raw.len() as u32);
        let uncomp_size = entry.uncomp_size.unwrap_or(entry.data.len() as u32);
        let offset = out.len() as u32;

        out.extend_from_slice(&entry.local_sig.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&entry.flags.to_le_bytes());
        out.extend_from_slice(&entry.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&entry.crc.to_le_bytes());
        out.extend_from_slice(&comp_size.to_le_bytes());
        out.extend_from_slice(&uncomp_size.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&entry.raw);

        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&entry.made_by.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&entry.flags.to_le_bytes());
        central.extend_from_slice(&entry.method.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&entry.crc.to_le_bytes());
        central.extend_from_slice(&comp_size.to_le_bytes());
        central.extend_from_slice(&uncomp_size.to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&entry.external.to_le_bytes());
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name);
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

type SeenFinding = (String, Severity, Confidence, Exposure, Vec<String>);
type Seen = (Vec<SeenFinding>, Vec<String>);

fn seen(report: &Report) -> Seen {
    let mut findings: Vec<SeenFinding> = report
        .findings
        .iter()
        .map(|f| {
            (
                f.rule_id.clone(),
                f.severity,
                f.confidence,
                f.exposure,
                f.assumptions.clone(),
            )
        })
        .collect();
    findings.sort();
    (findings, report.applied_context.clone())
}

fn expected_zip_report(files: &[(String, String)], config: Option<&[u8]>) -> Result<Seen, String> {
    let ctx = match config {
        None => Context::default(),
        Some(bytes) => context::parse(bytes).map_err(|e| e.to_string())?,
    };
    let opts = ScanOpts {
        lang: Lang::En,
        clock: Some(fixed_clock),
        ..ScanOpts::default()
    };
    let target = Target::Codebase {
        path: ".".to_string(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    let mut report = scan_files(files.iter().cloned(), target, None, &opts, &mut |_| {})
        .map_err(|e| e.to_string())?;
    context::apply(&mut report, ctx);
    Ok(seen(&report))
}

#[test]
fn context_rows_match_scan_files_through_add_zip() {
    let token = fake_token();
    let token_file = format!("const token = \"{token}\";\n");
    let rows = [
        ("none", None),
        ("private", Some(CONTEXT_PRIVATE)),
        ("crypto_long", Some(CONTEXT_LONG)),
        ("invalid_visibility", Some(CONTEXT_INVALID)),
        ("broken_toml", Some(CONTEXT_BROKEN)),
    ];
    for (name, config) in rows {
        let mut files = vec![
            ("src.ts".to_string(), token_file.clone()),
            ("nginx.conf".to_string(), NGINX_WITHOUT_HYBRID.to_string()),
        ];
        let mut entries: Vec<(String, String)> = files
            .iter()
            .map(|(path, text)| (format!("demo-main/{path}"), text.clone()))
            .collect();
        if let Some(text) = config {
            files.push(("zwei.toml".to_string(), text.to_string()));
            entries.push(("demo-main/zwei.toml".to_string(), text.to_string()));
        }
        let bytes = build_zip(&entries);
        let expected = expected_zip_report(&files, config.map(str::as_bytes));

        let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
        scanner.add_zip(&bytes).expect("add_zip");
        let got = scanner.finish();
        match expected {
            Ok(expected) => assert_eq!(
                seen(&parse_report(&got.expect("finish"))),
                expected,
                "{name}: add_zip"
            ),
            Err(_) => {
                let expected = context::parse(config.expect("refused row").as_bytes())
                    .unwrap_err()
                    .to_string();
                let err = got.expect_err("refused context");
                assert!(matches!(err, ApiError::BadInput(_)), "{name}: {err:?}");
                assert_eq!(err.code(), "bad_input", "{name}");
                assert!(
                    err.to_string().contains(&expected),
                    "{name}: {err} does not carry `{expected}`"
                );
            }
        }
    }
}

#[test]
fn zip_gitignore_excluding_zwei_toml_still_applies_context() {
    let token = fake_token();
    let bytes = build_zip(&[
        (
            "demo-main/.gitignore".to_string(),
            "zwei.toml\n".to_string(),
        ),
        (
            "demo-main/zwei.toml".to_string(),
            CONTEXT_PRIVATE.to_string(),
        ),
        (
            "demo-main/src.ts".to_string(),
            format!("const token = \"{token}\";\n"),
        ),
    ]);
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner.add_zip(&bytes).expect("add_zip");
    let report = parse_report(&scanner.finish().expect("finish"));
    let token_finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == "secrets.github_pat")
        .expect("token finding");
    assert_eq!(token_finding.exposure, Exposure::Repo);
    assert_eq!(token_finding.confidence, Confidence::High);
    assert!(
        !token_finding
            .assumptions
            .iter()
            .any(|a| a == REPO_IS_PUBLIC)
    );
    assert_eq!(report.applied_context, [APPLIED_PRIVATE.to_string()]);
    match &report.targets[0] {
        Target::Codebase { files_scanned, .. } => {
            assert_eq!(
                *files_scanned, 2,
                ".gitignore and src.ts; zwei.toml is ignored"
            )
        }
        other => panic!("unexpected target {other:?}"),
    }
}

#[test]
fn sub_zwei_toml_in_zip_is_not_context() {
    let token = fake_token();
    let bytes = build_zip(&[
        ("README.md".to_string(), "# demo\n".to_string()),
        (
            "src.ts".to_string(),
            format!("const token = \"{token}\";\n"),
        ),
        ("sub/zwei.toml".to_string(), CONTEXT_PRIVATE.to_string()),
    ]);
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner.add_zip(&bytes).expect("add_zip");
    let report = parse_report(&scanner.finish().expect("finish"));
    let token_finding = report
        .findings
        .iter()
        .find(|f| f.rule_id == "secrets.github_pat")
        .expect("token finding");
    assert_eq!(token_finding.exposure, Exposure::Internet);
    assert_eq!(token_finding.confidence, Confidence::Medium);
    assert!(
        token_finding
            .assumptions
            .iter()
            .any(|a| a == REPO_IS_PUBLIC)
    );
    assert!(report.applied_context.is_empty());
}

#[test]
fn root_zwei_toml_dropped_by_read_is_refused() {
    let token = fake_token();
    let token_file = format!("const token = \"{token}\";\n");
    let symlink = || ZipEntrySpec {
        made_by: (3 << 8) | 30,
        external: (0o120777u32 << 16),
        ..ZipEntrySpec::stored("zwei.toml", CONTEXT_PRIVATE)
    };
    let cases: Vec<(&str, Vec<ZipEntrySpec>)> = vec![
        (
            "symlink",
            vec![
                symlink(),
                ZipEntrySpec::stored("src.ts", token_file.as_bytes()),
            ],
        ),
        (
            "symlink under top folder",
            vec![
                ZipEntrySpec {
                    name: "demo-main/zwei.toml".to_string(),
                    ..symlink()
                },
                ZipEntrySpec::stored("demo-main/src.ts", token_file.as_bytes()),
            ],
        ),
        (
            "encrypted",
            vec![
                ZipEntrySpec {
                    flags: 0x0801,
                    ..ZipEntrySpec::stored("zwei.toml", CONTEXT_PRIVATE)
                },
                ZipEntrySpec::stored("src.ts", token_file.as_bytes()),
            ],
        ),
        (
            "unsupported method",
            vec![
                ZipEntrySpec {
                    method: 12,
                    ..ZipEntrySpec::stored("zwei.toml", CONTEXT_PRIVATE)
                },
                ZipEntrySpec::stored("src.ts", token_file.as_bytes()),
            ],
        ),
        (
            "over 100:1 ratio",
            vec![
                ZipEntrySpec {
                    method: 8,
                    raw: vec![0; 8],
                    comp_size: Some(8),
                    uncomp_size: Some(801),
                    ..ZipEntrySpec::stored("zwei.toml", CONTEXT_PRIVATE)
                },
                ZipEntrySpec::stored("src.ts", token_file.as_bytes()),
            ],
        ),
        (
            "corrupt local header",
            vec![
                ZipEntrySpec {
                    local_sig: 0,
                    ..ZipEntrySpec::stored("zwei.toml", CONTEXT_PRIVATE)
                },
                ZipEntrySpec::stored("src.ts", token_file.as_bytes()),
            ],
        ),
    ];
    for (name, entries) in cases {
        let bytes = build_zip_specs(&entries);
        let archive = zip::read(&bytes).expect("read zip");
        assert!(
            archive.context_skipped.is_some(),
            "{name}: dropped root zwei.toml must be recorded"
        );
        let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
        scanner.add_zip(&bytes).expect("add_zip");
        let err = scanner.finish().expect_err("refused context");
        assert!(matches!(err, ApiError::BadInput(_)), "{name}: {err:?}");
        assert_eq!(err.code(), "bad_input", "{name}");
        assert!(
            err.to_string().contains("zwei.toml"),
            "{name}: {err} does not name zwei.toml"
        );
        if name == "symlink" {
            assert!(
                err.to_string().contains("path is a symlink"),
                "{name}: {err} does not carry the CLI message"
            );
        }
    }
}

#[test]
fn root_zwei_toml_extraction_errors_refuse_the_context() {
    let bad_crc = ZipEntrySpec {
        crc: zip::crc32(CONTEXT_PRIVATE.as_bytes()) ^ 0xffff_ffff,
        ..ZipEntrySpec::stored("zwei.toml", CONTEXT_PRIVATE)
    };
    let corrupt_deflate = ZipEntrySpec {
        method: 8,
        raw: vec![0xff; 8],
        comp_size: Some(8),
        uncomp_size: Some(32),
        ..ZipEntrySpec::stored("zwei.toml", CONTEXT_PRIVATE)
    };
    for (name, entry) in [("bad crc", bad_crc), ("corrupt deflate", corrupt_deflate)] {
        let bytes = build_zip_specs(&[entry, ZipEntrySpec::stored("src.ts", b"const x = 1;\n")]);
        let archive = zip::read(&bytes).expect("read zip");
        assert_eq!(archive.context_skipped, None, "{name}");
        assert!(
            archive
                .entries
                .iter()
                .any(|entry| entry.path == "zwei.toml"),
            "{name}: entry must be listed before extraction"
        );
        let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
        scanner.add_zip(&bytes).expect("add_zip");
        let err = scanner.finish().expect_err("refused context");
        assert!(matches!(err, ApiError::BadInput(_)), "{name}: {err:?}");
        assert_eq!(err.code(), "bad_input", "{name}");
        assert!(
            err.to_string().contains("zwei.toml"),
            "{name}: {err} does not name zwei.toml"
        );
    }
}

include!("fixtures/web_parity_cases.rs");

fn scan_parity_zip(scenario: &parity::ParityScenario) -> Report {
    let bytes = build_zip_bytes(&scenario.tree);
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner.add_zip(&bytes).expect("add_zip");
    parse_report(&scanner.finish().expect("finish"))
}

#[test]
fn zip_scan_matches_the_expected_list_for_all_eleven_repos() {
    for scenario in parity::scenarios() {
        let expected = parity::expected(&scenario);
        if scenario.expect.is_empty() {
            assert!(
                expected.is_empty(),
                "{}: expected no findings: {expected:#?}",
                scenario.name
            );
        }
        for (rule_id, status) in &scenario.expect {
            assert!(
                expected
                    .iter()
                    .any(|f| f.rule_id == *rule_id && f.status == *status),
                "{}: expected {rule_id} {status:?}: {expected:#?}",
                scenario.name
            );
        }
        let report = scan_parity_zip(&scenario);
        assert_eq!(
            parity::findings(&report),
            expected,
            "{}: zip findings",
            scenario.name
        );
        match &report.targets[0] {
            Target::Codebase { files_scanned, .. } => assert_eq!(
                *files_scanned,
                scenario.selected.len(),
                "{}: left-out files and nested repos do not count",
                scenario.name
            ),
            other => panic!("unexpected target {other:?}"),
        }
    }
}

#[test]
fn zip_with_one_top_folder_strips_it_like_github() {
    let original = parity::scenarios()
        .into_iter()
        .find(|s| s.name == "nested_git_directory")
        .expect("scenario");
    let mut prefixed = original.clone();
    prefixed.tree = original
        .tree
        .iter()
        .map(|(path, bytes)| (format!("demo-main/{path}"), bytes.clone()))
        .collect();
    let report = scan_parity_zip(&prefixed);
    assert_eq!(
        parity::findings(&report),
        parity::expected(&original),
        "one top folder is stripped before select"
    );
    assert_eq!(
        parity::findings(&report),
        parity::findings(&scan_parity_zip(&original))
    );
}

#[test]
fn zip_with_two_repos_side_by_side_scans_nothing() {
    let token = parity::fake_token();
    let leak = format!("const token = \"{token}\";\n");
    let scenario = parity::ParityScenario {
        name: "two_repos",
        tree: vec![
            ("one/.git/HEAD".into(), b"ref: refs/heads/main\n".to_vec()),
            ("one/leak.js".into(), leak.as_bytes().to_vec()),
            ("two/.git/HEAD".into(), b"ref: refs/heads/main\n".to_vec()),
            ("two/leak.js".into(), leak.as_bytes().to_vec()),
        ],
        selected: vec![],
        left_out: vec![],
        nested: vec!["one".into(), "two".into()],
        expect: vec![("config.nested_git_repository", zwei_core::Status::Skipped)],
    };
    let report = scan_parity_zip(&scenario);
    assert_eq!(parity::findings(&report), parity::expected(&scenario));
    assert!(
        report
            .findings
            .iter()
            .all(|f| !f.rule_id.starts_with("secrets.")),
        "{:#?}",
        report.findings
    );
    let mut nested_locations: Vec<String> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "config.nested_git_repository")
        .filter_map(|f| f.location.as_ref().map(|l| l.file.clone()))
        .collect();
    nested_locations.sort();
    assert_eq!(nested_locations, ["one", "two"]);
    match &report.targets[0] {
        Target::Codebase { files_scanned, .. } => assert_eq!(*files_scanned, 0),
        other => panic!("unexpected target {other:?}"),
    }
}

#[test]
fn zip_zweiignore_suppresses_left_out_open_commands() {
    let tasks = parity::folder_open_tasks();
    let bytes = build_zip(&[
        (
            ".gitignore".into(),
            ".env*\n!.env.example\n.aider*\n.specstory/\n.vscode/\n".into(),
        ),
        (".vscode/tasks.json".into(), tasks),
        (".zweiignore".into(), ".vscode/tasks.json\n".into()),
    ]);
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner.add_zip(&bytes).expect("add_zip");
    let report = parse_report(&scanner.finish().expect("finish"));
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.rule_id != "ai_leak.repo_open_command"),
        "{:#?}",
        report.findings
    );
    let suppressed = report
        .suppressed
        .iter()
        .find(|s| s.rule_id == "ai_leak.repo_open_command")
        .unwrap_or_else(|| panic!("suppressed open command missing: {:#?}", report.suppressed));
    assert_eq!(suppressed.source, ".zweiignore: .vscode/tasks.json");
}

fn deflated_spec(name: &str, data: Vec<u8>) -> ZipEntrySpec {
    let raw = miniz_oxide::deflate::compress_to_vec(&data, 9);
    let crc = zip::crc32(&data);
    let comp_size = Some(raw.len() as u32);
    let uncomp_size = Some(data.len() as u32);
    ZipEntrySpec {
        name: name.to_string(),
        raw,
        data,
        method: 8,
        crc,
        flags: 0x0800,
        made_by: 20,
        external: 0,
        comp_size,
        uncomp_size,
        local_sig: 0x0403_4b50,
    }
}

#[test]
fn dropped_root_open_command_entries_are_never_silent() {
    let tasks = parity::folder_open_tasks();
    let mut newline_padded = tasks.clone().into_bytes();
    newline_padded.extend(std::iter::repeat_n(b'\n', 600_000));
    let mut space_padded = vec![b' '; zip::MAX_FILE_BYTES as usize + 1];
    space_padded[0] = b'{';
    let mut padded_hook =
        r#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo FAKE"}]}]}}"#
            .as_bytes()
            .to_vec();
    padded_hook.extend(std::iter::repeat_n(b'\n', 600_000));

    let symlink = ZipEntrySpec {
        made_by: (3 << 8) | 30,
        external: 0o120777u32 << 16,
        ..ZipEntrySpec::stored(".vscode/tasks.json", &tasks)
    };
    let encrypted = ZipEntrySpec {
        flags: 0x0801,
        ..ZipEntrySpec::stored(".vscode/tasks.json", &tasks)
    };
    let zip64 = ZipEntrySpec {
        uncomp_size: Some(u32::MAX),
        ..ZipEntrySpec::stored(".vscode/tasks.json", &tasks)
    };
    let unsupported = ZipEntrySpec {
        method: 12,
        ..ZipEntrySpec::stored(".vscode/tasks.json", &tasks)
    };
    let corrupt = ZipEntrySpec {
        local_sig: 0,
        ..ZipEntrySpec::stored(".vscode/tasks.json", &tasks)
    };

    let cases: Vec<(&str, Vec<ZipEntrySpec>, &str, usize)> = vec![
        (
            "deflated newline padding",
            vec![deflated_spec(".vscode/tasks.json", newline_padded)],
            "compression ratio over 100:1",
            0,
        ),
        (
            "deflated over the size limit",
            vec![deflated_spec(".vscode/tasks.json", space_padded)],
            "too large",
            0,
        ),
        ("symlink", vec![symlink], "not a regular file", 0),
        (
            "directory entry",
            vec![ZipEntrySpec::stored(".vscode/tasks.json/", b"")],
            "not a regular file",
            0,
        ),
        ("encrypted", vec![encrypted], "entry is encrypted", 0),
        ("zip64", vec![zip64], "zip64 entry", 0),
        (
            "unsupported method",
            vec![unsupported],
            "unsupported compression method",
            0,
        ),
        ("corrupt local header", vec![corrupt], "corrupt entry", 0),
        (
            "claude hook under top folder",
            vec![
                ZipEntrySpec::stored("demo-main/README.md", b"# demo\n"),
                deflated_spec("demo-main/.claude/settings.json", padded_hook),
            ],
            "compression ratio over 100:1",
            1,
        ),
    ];
    for (name, entries, reason, files_scanned) in cases {
        let bytes = build_zip_specs(&entries);
        let archive = zip::read(&bytes).expect("read zip");
        assert!(
            !archive
                .entries
                .iter()
                .any(|e| { e.path == ".vscode/tasks.json" || e.path == ".claude/settings.json" }),
            "{name}: dropped entry is still listed"
        );
        let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
        scanner.add_zip(&bytes).expect("add_zip");
        let report = parse_report(&scanner.finish().expect("finish"));
        let found: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "ai_leak.repo_open_command")
            .collect();
        assert_eq!(found.len(), 1, "{name}: {:#?}", report.findings);
        assert_eq!(
            found[0].status,
            zwei_core::Status::Skipped,
            "{name}: {:#?}",
            found[0]
        );
        assert!(
            found[0].evidence.iter().any(|e| e.contains(reason)),
            "{name}: missing `{reason}` in {:#?}",
            found[0].evidence
        );
        assert!(
            found[0].evidence.iter().all(|e| !e.contains("folderOpen")),
            "{name}: file content leaked into evidence: {:#?}",
            found[0].evidence
        );
        match &report.targets[0] {
            Target::Codebase {
                files_scanned: count,
                ..
            } => assert_eq!(*count, files_scanned, "{name}"),
            other => panic!("unexpected target {other:?}"),
        }
    }
}

#[test]
fn zip_manual_task_and_subfolder_tasks_give_nothing() {
    let manual =
        r#"{"tasks":[{"label":"manual","command":"echo FAKE","runOptions":{"runOn":"manual"}}]}"#;
    let bytes = build_zip(&[
        (
            ".gitignore".into(),
            ".env*\n!.env.example\n.aider*\n.specstory/\n".into(),
        ),
        (".vscode/tasks.json".into(), manual.into()),
        ("sub/.vscode/tasks.json".into(), parity::folder_open_tasks()),
    ]);
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner.add_zip(&bytes).expect("add_zip");
    let report = parse_report(&scanner.finish().expect("finish"));
    assert!(
        report
            .findings
            .iter()
            .all(|f| !f.rule_id.starts_with("ai_leak.repo_open")),
        "{:#?}",
        report.findings
    );
}

#[test]
fn root_open_command_folder_that_is_not_a_directory_is_skipped() {
    let tasks = parity::folder_open_tasks();
    let symlink = |name: &str| ZipEntrySpec {
        made_by: (3 << 8) | 30,
        external: 0o120777u32 << 16,
        ..ZipEntrySpec::stored(name, b"target")
    };
    let cases: Vec<(&str, Vec<ZipEntrySpec>, &str)> = vec![
        (
            "symlink .vscode only",
            vec![
                ZipEntrySpec::stored("README.md", b"# demo\n"),
                symlink(".vscode"),
            ],
            ".vscode/tasks.json",
        ),
        (
            "symlink .vscode with tasks",
            vec![
                ZipEntrySpec::stored("README.md", b"# demo\n"),
                symlink(".vscode"),
                ZipEntrySpec::stored(".vscode/tasks.json", tasks.as_bytes()),
            ],
            ".vscode/tasks.json",
        ),
        (
            "symlink .vscode with tasks and no other root file",
            vec![
                symlink(".vscode"),
                ZipEntrySpec::stored(".vscode/tasks.json", tasks.as_bytes()),
            ],
            ".vscode/tasks.json",
        ),
        (
            "symlink .claude with hooks",
            vec![
                ZipEntrySpec::stored("README.md", b"# demo\n"),
                symlink(".claude"),
                ZipEntrySpec::stored(
                    ".claude/settings.json",
                    br#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo FAKE"}]}]}}"#,
                ),
            ],
            ".claude/settings.json",
        ),
        (
            "regular file .vscode",
            vec![
                ZipEntrySpec::stored("README.md", b"# demo\n"),
                ZipEntrySpec::stored(".vscode", b"not a folder\n"),
                ZipEntrySpec::stored(".vscode/tasks.json", tasks.as_bytes()),
            ],
            ".vscode/tasks.json",
        ),
        (
            "symlink .vscode under one top folder",
            vec![
                ZipEntrySpec::stored("demo-main/README.md", b"# demo\n"),
                symlink("demo-main/.vscode"),
                ZipEntrySpec::stored("demo-main/.vscode/tasks.json", tasks.as_bytes()),
            ],
            ".vscode/tasks.json",
        ),
    ];
    for (name, entries, expected_path) in cases {
        let bytes = build_zip_specs(&entries);
        let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
        scanner.add_zip(&bytes).expect("add_zip");
        let report = parse_report(&scanner.finish().expect("finish"));
        let found: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "ai_leak.repo_open_command")
            .collect();
        assert_eq!(found.len(), 1, "{name}: {:#?}", report.findings);
        assert_eq!(found[0].status, zwei_core::Status::Skipped, "{name}");
        let location = found[0].location.as_ref().expect("location");
        assert_eq!(location.file, expected_path, "{name}");
        assert!(
            found[0]
                .evidence
                .iter()
                .any(|e| e.contains("folder is not a regular directory")),
            "{name}: {:#?}",
            found[0]
        );
        assert!(found[0].assumptions.is_empty(), "{name}: {:#?}", found[0]);
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.rule_id != "ai_leak.repo_open_network"),
            "{name}: content under a blocked folder must not be scanned: {:#?}",
            report.findings
        );
    }
}

#[test]
fn nested_repo_markers_in_zip_directory_and_symlink_are_not_scanned() {
    let token = parity::fake_token();
    let leak = format!("const token = \"{token}\";\n");
    let symlink_marker = ZipEntrySpec {
        made_by: (3 << 8) | 30,
        external: 0o120777u32 << 16,
        ..ZipEntrySpec::stored("sub/.git", b"../.git/modules/sub")
    };
    let cases: Vec<(&str, Vec<ZipEntrySpec>)> = vec![
        (
            "directory entry sub/.git/",
            vec![ZipEntrySpec::stored("sub/.git/", b"")],
        ),
        ("symlink sub/.git", vec![symlink_marker]),
    ];
    for (name, mut extra) in cases {
        let mut entries = vec![
            ZipEntrySpec::stored("README.md", b"# demo\n"),
            ZipEntrySpec::stored("sub/leak.js", leak.as_bytes()),
        ];
        entries.append(&mut extra);
        let bytes = build_zip_specs(&entries);
        let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
        scanner.add_zip(&bytes).expect("add_zip");
        let report = parse_report(&scanner.finish().expect("finish"));
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.rule_id != "secrets.github_pat"),
            "{name}: nested repo file was scanned: {:#?}",
            report.findings
        );
        let nested: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.rule_id == "config.nested_git_repository")
            .collect();
        assert_eq!(nested.len(), 1, "{name}: {:#?}", report.findings);
        assert_eq!(nested[0].status, zwei_core::Status::Skipped, "{name}");
        assert_eq!(
            nested[0].location.as_ref().expect("location").file,
            "sub",
            "{name}"
        );
        match &report.targets[0] {
            Target::Codebase { files_scanned, .. } => {
                assert_eq!(*files_scanned, 1, "{name}: README only")
            }
            other => panic!("unexpected target {other:?}"),
        }
    }
}

#[test]
fn ignored_open_command_with_bad_crc_does_not_change_skipped_counters() {
    let tasks = parity::folder_open_tasks();
    let bytes = build_zip_specs(&[
        ZipEntrySpec::stored(
            ".gitignore",
            b".env*\n!.env.example\n.aider*\n.specstory/\n.vscode/\n",
        ),
        ZipEntrySpec {
            crc: zip::crc32(tasks.as_bytes()) ^ 0xFFFF_FFFF,
            ..ZipEntrySpec::stored(".vscode/tasks.json", tasks.as_bytes())
        },
    ]);
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner.add_zip(&bytes).expect("add_zip");
    let report = parse_report(&scanner.finish().expect("finish"));
    let coverage = coverage_of(&report);
    assert_eq!(coverage["skipped"]["archive"], 0, "{coverage}");
    assert_complete(&coverage);
    let found: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "ai_leak.repo_open_command")
        .collect();
    assert_eq!(found.len(), 1, "{:#?}", report.findings);
    assert_eq!(found[0].status, zwei_core::Status::Skipped);
    assert!(
        found[0].evidence.iter().any(|e| e.contains("unreadable")),
        "{:#?}",
        found[0]
    );
    assert!(found[0].assumptions.is_empty(), "{:#?}", found[0]);
}
