//! Performance acceptance test for M2.8 (SPEC: "Repo 10.000 file … < 15
//! detik"). Ignored by default; run in release mode:
//!
//! `cargo test --release -p zwei-code --test perf -- --ignored`
//!
//! Needs the default feature `fs`; deliberately no `cfg` gate, so a base
//! without `scan_codebase` fails to compile instead of running zero tests.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use zwei_code::rules::load_rules;
use zwei_code::{ScanOpts, scan_codebase};
use zwei_core::Target;

const FILES: usize = 10_000;
const LIMIT: Duration = Duration::from_secs(15);

/// About 2 KiB of ordinary source text, varied per file.
fn body(i: usize) -> String {
    let mut s = String::with_capacity(2300);
    s.push_str(&format!("// generated file {i}\n"));
    let mut line = 0;
    while s.len() < 1500 + (i % 1000) {
        s.push_str(&format!(
            "export function handler_{i}_{line}(req, res) {{ return res.json({{ ok: true, n: {line} }}); }}\n"
        ));
        line += 1;
    }
    // Every 50th file carries a fake secret for the test Rules.
    if i.is_multiple_of(50) {
        s.push_str(&format!("const token = \"zst_FAKE{i:020}\";\n"));
        s.push_str("const scan_password = \"EXAMPLEpass1234\";\n");
    }
    s
}

#[test]
#[ignore = "performance; run with --release -- --ignored"]
fn ten_thousand_files_under_fifteen_seconds() {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let root: PathBuf =
        std::env::temp_dir().join(format!("zwei-perf-{}-{nanos}", std::process::id()));
    for i in 0..FILES {
        let dir = root.join(format!("pkg{:03}", i / 100));
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join(format!("file{i:05}.js")), body(i)).expect("write");
    }

    // `embedded_rules()` is always loaded; the test Rules make sure matching
    // actually runs even while the built-in Rule files are small.
    let fixture: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "scan_rules.toml",
    ]
    .iter()
    .collect();
    let text = std::fs::read_to_string(fixture).expect("scan_rules");
    let opts = ScanOpts {
        extra_rules: load_rules(&text, "scan_rules.toml").expect("load"),
        ..ScanOpts::default()
    };

    let start = Instant::now();
    let report = scan_codebase(&root, &opts, &mut |_| {}).expect("scan");
    let elapsed = start.elapsed();
    let _ = std::fs::remove_dir_all(&root);

    match &report.targets[0] {
        Target::Codebase { files_scanned, .. } => assert_eq!(*files_scanned, FILES),
        other => panic!("unexpected target {other:?}"),
    }
    assert_eq!(report.findings.len(), 2 * FILES / 50);
    eprintln!("scanned {FILES} files in {elapsed:?}");
    assert!(elapsed < LIMIT, "took {elapsed:?}, limit {LIMIT:?}");
}
