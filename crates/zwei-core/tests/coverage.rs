//! The Coverage contract: what makes a scan Partial, JSON defaults, wording,
//! and Reports of an older version.

use serde_json::json;
use zwei_core::coverage::{
    ARCHIVE_DUPLICATE_NAME, ARCHIVE_UNREADABLE, MAX_MISSED, NOT_UTF8, TOO_LARGE, TOO_MANY_NAMES,
    UNREADABLE, not_checked,
};
use zwei_core::report::markdown::to_markdown;
use zwei_core::{
    Coverage, CoverageState, Lang, MissedFile, REPORT_VERSION, Report, SkippedFiles, Target,
};

fn missed(path: &str, reason: &str) -> MissedFile {
    MissedFile {
        path: path.to_string(),
        reason: reason.to_string(),
    }
}

/// `SkippedFiles` with 1 in the field called `name`.
fn one(name: &str) -> SkippedFiles {
    serde_json::from_value(json!({ name: 1 })).expect("a count")
}

fn report(version: u32, coverage: Coverage) -> Report {
    Report {
        version,
        zwei_version: "0.0.0".to_string(),
        targets: vec![Target::Codebase {
            path: ".".to_string(),
            git_commit: None,
            files_scanned: 7,
            coverage,
        }],
        started_at: 1,
        finished_at: 2,
        findings: vec![],
        attack_paths: vec![],
        baseline_hidden: None,
        applied_context: vec!["kept".to_string()],
        suppressed: vec![],
    }
}

fn partial() -> Coverage {
    Coverage::new(one("too_large"), false, false, vec![missed("a", TOO_LARGE)])
}

#[test]
fn each_count_alone_decides_the_state() {
    for (name, state) in [
        ("binary", CoverageState::Complete),
        ("minified", CoverageState::Complete),
        ("symlink", CoverageState::Complete),
        ("too_large", CoverageState::Partial),
        ("unreadable", CoverageState::Partial),
        ("duplicate", CoverageState::Partial),
        ("archive", CoverageState::Partial),
    ] {
        let skipped = one(name);
        assert_ne!(skipped, SkippedFiles::default(), "{name} is a field");
        let coverage = Coverage::new(skipped, false, false, vec![]);
        assert_eq!(coverage.state, state, "{name}");
        assert_eq!(coverage.skipped, skipped, "{name}");
    }
}

#[test]
fn each_limit_alone_is_partial() {
    let new = |entry, depth| Coverage::new(SkippedFiles::default(), entry, depth, vec![]);
    assert_eq!(new(false, false).state, CoverageState::Complete);
    let entry = new(true, false);
    assert_eq!(entry.state, CoverageState::Partial);
    assert!(entry.entry_limit && !entry.depth_limit);
    let depth = new(false, true);
    assert_eq!(depth.state, CoverageState::Partial);
    assert!(depth.depth_limit && !depth.entry_limit);
}

#[test]
fn missed_files_are_sorted_and_cut_to_20() {
    let files = (0..25)
        .rev()
        .map(|i| missed(&format!("f{i:02}"), NOT_UTF8))
        .collect();
    let coverage = Coverage::new(one("unreadable"), false, false, files);
    assert_eq!(MAX_MISSED, 20);
    let paths: Vec<&str> = coverage.missed.iter().map(|m| m.path.as_str()).collect();
    let want: Vec<String> = (0..20).map(|i| format!("f{i:02}")).collect();
    assert_eq!(paths, want);
}

#[test]
fn json_names_and_defaults() {
    assert_eq!(CoverageState::default(), CoverageState::Unknown);
    assert_eq!(
        serde_json::from_value::<Coverage>(json!({})).unwrap(),
        Coverage::default()
    );
    assert_eq!(
        serde_json::from_value::<Coverage>(json!({"state": "partial", "skipped": {"archive": 2}}))
            .unwrap(),
        Coverage {
            state: CoverageState::Partial,
            skipped: SkippedFiles {
                archive: 2,
                ..SkippedFiles::default()
            },
            ..Coverage::default()
        }
    );
    assert_eq!(
        serde_json::to_value(partial()).unwrap(),
        json!({
            "state": "partial",
            "skipped": {
                "binary": 0, "minified": 0, "symlink": 0, "too_large": 1,
                "unreadable": 0, "duplicate": 0, "archive": 0
            },
            "entry_limit": false,
            "depth_limit": false,
            "missed": [{"path": "a", "reason": "larger than 1 MiB"}]
        })
    );
}

#[test]
fn only_a_version_1_report_loses_its_coverage() {
    let old = report(1, partial()).upgraded();
    assert_eq!(old, report(REPORT_VERSION, Coverage::default()));

    let current = report(REPORT_VERSION, partial());
    assert_eq!(current.clone().upgraded(), current);

    let newer = report(REPORT_VERSION + 1, partial());
    assert_eq!(newer.clone().upgraded(), newer);
}

#[test]
fn wording_in_both_languages() {
    let all = Coverage::new(
        SkippedFiles {
            binary: 1,
            minified: 2,
            symlink: 3,
            too_large: 4,
            unreadable: 5,
            duplicate: 6,
            archive: 7,
        },
        true,
        true,
        vec![],
    );
    assert_eq!(
        all.describe(Lang::En),
        "partial (4 larger than 1 MiB, 5 unreadable or not UTF-8, \
         6 over 100 names for one file, 7 unreadable in the archive, \
         entry limit reached, depth limit reached, 1 binary, 2 minified, 3 symlink)"
    );
    assert_eq!(
        all.describe(Lang::Id),
        "partial (4 lebih dari 1 MiB, 5 tidak bisa dibaca atau bukan UTF-8, \
         6 lebih dari 100 nama untuk satu file, 7 tidak bisa dibaca di dalam arsip, \
         batas entri tercapai, batas kedalaman tercapai, 1 biner, 2 minified, 3 symlink)"
    );
    let clean = Coverage::new(SkippedFiles::default(), false, false, vec![]);
    for lang in [Lang::En, Lang::Id] {
        assert_eq!(clean.describe(lang), "complete");
        assert_eq!(Coverage::default().describe(lang), "unknown");
    }

    assert_eq!(not_checked(Lang::En), "not checked");
    assert_eq!(not_checked(Lang::Id), "tidak diperiksa");
    for (reason, id) in [
        (UNREADABLE, "tidak bisa dibaca"),
        (NOT_UTF8, "bukan UTF-8"),
        (TOO_LARGE, "lebih dari 1 MiB"),
        (TOO_MANY_NAMES, "lebih dari 100 nama untuk satu file"),
        (ARCHIVE_UNREADABLE, "tidak bisa dibaca di dalam arsip"),
        (ARCHIVE_DUPLICATE_NAME, "entri lain memiliki nama yang sama"),
        ("from a file", "from a file"),
    ] {
        assert_eq!(missed("a", reason).reason_text(Lang::En), reason);
        assert_eq!(missed("a", reason).reason_text(Lang::Id), id);
    }
}

#[test]
fn markdown_shows_coverage_under_the_codebase() {
    let md = to_markdown(&report(REPORT_VERSION, partial()), Lang::Id);
    assert!(
        md.contains(
            "- Codebase: `.`\n  \
             - coverage: partial (1 lebih dari 1 MiB)\n  \
             - tidak diperiksa: `a` (lebih dari 1 MiB)\n"
        ),
        "{md}"
    );
}
