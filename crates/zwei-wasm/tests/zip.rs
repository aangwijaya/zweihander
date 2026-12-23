//! Acceptance tests for M6W.3: the `.zip` reader and `Scanner::add_zip`
//! (`zwei_wasm::zip`), run natively against fixtures made by `generate.mjs`.

use std::path::{Path, PathBuf};

use serde_json::Value;
use zwei_code::{ScanOpts, scan_files};
use zwei_core::{Lang, Report, Target};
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

fn skipped_of(scanner: &Scanner) -> Value {
    serde_json::from_str(&scanner.skipped()).expect("skipped JSON")
}

fn scan_zip(name: &str) -> (Report, Value) {
    let bytes = fixture(name);
    let mut scanner = Scanner::with_clock("en", fixed_clock).expect("scanner");
    scanner.add_zip(&bytes).expect("add_zip");
    let skipped = skipped_of(&scanner);
    let report: Report =
        serde_json::from_str(&scanner.finish().expect("finish")).expect("report JSON");
    (report, skipped)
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
    let (report, skipped) = scan_zip("rls.zip");
    assert_eq!(skipped["total"], 0);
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

    let (report, skipped) = scan_zip("normal.zip");
    assert_eq!(secret_locations(&report), ["src/app.js", "win/src/util.js"]);
    assert!(!all_locations(&report).contains(&"ignored.txt".to_string()));
    assert_eq!(skipped["total"], 0);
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

    let (report, skipped) = scan_zip("github.zip");
    assert_eq!(secret_locations(&report), ["src/app.js"]);
    assert!(
        all_locations(&report)
            .iter()
            .all(|p| !p.starts_with("demo-main/")),
        "{:?}",
        all_locations(&report)
    );
    assert_eq!(skipped["total"], 0);
}

#[test]
fn traversal_paths_are_skipped() {
    let bytes = fixture("traversal.zip");
    let archive = zip::read(&bytes).expect("read traversal.zip");
    assert_eq!(archive.skipped.unsafe_path, 3);
    let paths: Vec<&str> = archive.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["ok.txt"]);

    let (report, skipped) = scan_zip("traversal.zip");
    assert_eq!(skipped["unsafe_path"], 3);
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

    let (report, skipped) = scan_zip("absolute.zip");
    assert_eq!(skipped["unsafe_path"], 4);
    assert_eq!(secret_locations(&report), ["ok.txt"]);
}

#[test]
fn bomb_is_rejected_before_scanning() {
    let bytes = fixture("bomb.zip");
    let archive = zip::read(&bytes).expect("read bomb.zip");
    assert_eq!(archive.skipped.bomb, 1);
    let paths: Vec<&str> = archive.entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, ["ok.txt"]);

    let (report, skipped) = scan_zip("bomb.zip");
    assert_eq!(skipped["bomb"], 1);
    assert_eq!(skipped["too_large"], 0);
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

    let (report, skipped) = scan_zip("too_large.zip");
    assert_eq!(skipped["too_large"], 1);
    assert_eq!(skipped["bomb"], 0);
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

    let (report, skipped) = scan_zip("bad_crc.zip");
    assert_eq!(skipped["crc"], 1);
    assert_eq!(secret_locations(&report), Vec::<String>::new());
    assert!(!all_locations(&report).contains(&"bad.txt".to_string()));
}

#[test]
fn encrypted_entry_is_skipped_not_an_error() {
    let bytes = fixture("encrypted.zip");
    let archive = zip::read(&bytes).expect("read encrypted.zip");
    assert_eq!(archive.skipped.encrypted, 1);
    assert!(archive.entries.is_empty());

    let (report, skipped) = scan_zip("encrypted.zip");
    assert_eq!(skipped["encrypted"], 1);
    assert_eq!(skipped["total"], 1);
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

    let (report, skipped) = scan_zip("zip64.zip");
    assert_eq!(skipped["zip64"], 1);
    assert_eq!(secret_locations(&report), ["ok.txt"]);
}

#[test]
fn unsupported_method_is_skipped_not_an_error() {
    let bytes = fixture("unsupported.zip");
    let archive = zip::read(&bytes).expect("read unsupported.zip");
    assert_eq!(archive.skipped.unsupported, 1);
    assert!(archive.entries.is_empty());

    let (report, skipped) = scan_zip("unsupported.zip");
    assert_eq!(skipped["unsupported"], 1);
    assert_eq!(secret_locations(&report), Vec::<String>::new());
    assert!(all_locations(&report).is_empty());
    match &report.targets[0] {
        zwei_core::Target::Codebase { files_scanned, .. } => assert_eq!(*files_scanned, 0),
        other => panic!("unexpected target {other:?}"),
    }
}

#[test]
fn node_modules_inside_zip_is_pruned() {
    let (report, skipped) = scan_zip("node_modules.zip");
    assert_eq!(secret_locations(&report), ["src/app.js"]);
    assert!(
        all_locations(&report)
            .iter()
            .all(|p| !p.starts_with("node_modules/")),
        "{:?}",
        all_locations(&report)
    );
    assert_eq!(skipped["total"], 0);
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

    let (report, skipped) = scan_zip("pruned_top.zip");
    assert_eq!(skipped["total"], 0);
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

    let (report, skipped) = scan_zip("overlapping.zip");
    assert_eq!(skipped["corrupt"], 1);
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
    let (report, skipped) = scan_zip("symlink.zip");
    assert_eq!(secret_locations(&report), ["ok.txt"]);
    assert_eq!(skipped["symlink"], 1);
    assert_eq!(skipped["total"], 1);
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
