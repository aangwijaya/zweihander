//! Acceptance tests for #174: nested git repositories are skipped and
//! recorded as skipped Findings.
//!
//! The trees are built at runtime because `.git` cannot live in a fixture.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use zwei_code::rules::Lang;
use zwei_code::{ScanOpts, scan_codebase};
use zwei_core::{Area, Category, Exposure, Report, Severity, Status, Target};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

const NESTED_ID: &str = "config.nested_git_repository";
const GITIGNORE: &str = ".env*\n!.env.example\n.aider*\n.specstory/\n";

fn fake_key_body() -> String {
    ["FAKE", "9cQ2x", "K7mW3", "vB8nZ", "5rT1y", "U6pL4", "oI0sH"].concat()
}

fn fake_github_pat() -> String {
    [
        "gh", "p_", "FAKE", "9cQ2x", "K7mW3", "vB8nZ", "5rT1y", "U6pL4", "oI0sH", "tx",
    ]
    .concat()
}

fn fake_api_key_line() -> String {
    format!("api_key = \"{}\"\n", fake_key_body())
}

struct Tmp {
    base: PathBuf,
}

impl Tmp {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock after epoch")
            .as_nanos();
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!(
            "zwei-code-nested-repo-{}-{nanos}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&base).expect("create temp base");
        Tmp { base }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.base.join(rel)
    }

    fn write(&self, rel: &str, content: &[u8]) {
        let p = self.path(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).expect("create parent dirs");
        }
        std::fs::write(p, content).expect("write file");
    }

    fn write_str(&self, rel: &str, content: &str) {
        self.write(rel, content.as_bytes());
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn scan(tmp: &Tmp) -> Report {
    scan_codebase(&tmp.base, &ScanOpts::default(), &mut |_| {}).expect("scan_codebase")
}

/// The scenario from the issue: `tools/inner` has a real `.git` directory,
/// `sub` has a `.git` file but is not listed in `.gitmodules`, and each holds
/// a fake secret.
fn tree() -> Tmp {
    let tmp = Tmp::new();
    tmp.write_str(".gitignore", GITIGNORE);
    tmp.write_str("a.txt", "outer\n");
    tmp.write_str("tools/inner/.git/HEAD", "ref: refs/heads/main\n");
    tmp.write_str(
        "tools/inner/leak.sh",
        &format!(
            "export GITHUB_TOKEN={}\n{}",
            fake_github_pat(),
            fake_api_key_line()
        ),
    );
    tmp.write_str("sub/.git", "gitdir: ../.git/modules/sub\n");
    tmp.write_str("sub/s.sh", &fake_api_key_line());
    tmp
}

fn nested(report: &Report) -> Vec<&zwei_core::Finding> {
    report
        .findings
        .iter()
        .filter(|f| f.rule_id == NESTED_ID)
        .collect()
}

fn nested_locations(report: &Report) -> Vec<String> {
    nested(report)
        .iter()
        .map(|f| {
            f.location
                .as_ref()
                .expect("nested finding has a location")
                .file
                .clone()
        })
        .collect()
}

#[test]
fn nested_repositories_are_skipped_and_recorded() {
    let tmp = tree();
    let report = scan(&tmp);

    assert!(
        report
            .findings
            .iter()
            .all(|f| f.category != Category::Secrets),
        "no secret may come from a nested repository: {:#?}",
        report.findings
    );
    assert!(
        report.findings.iter().all(|f| {
            f.location
                .as_ref()
                .is_none_or(|l| !(l.file.starts_with("tools/inner/") || l.file.starts_with("sub/")))
        }),
        "nothing inside a nested repository may be reported: {:#?}",
        report.findings
    );

    let found = nested(&report);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert_eq!(
        nested_locations(&report),
        vec!["sub".to_string(), "tools/inner".to_string()],
        "{found:#?}"
    );
    for f in found {
        assert_eq!(f.status, Status::Skipped);
        assert_eq!(f.area, Area::Code);
        assert_eq!(f.category, Category::Config);
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(f.exposure, Exposure::Repo);
        assert!(f.cwe.is_empty(), "a skipped notice has no CWE: {f:#?}");
        let loc = f.location.as_ref().expect("location");
        assert_eq!(loc.line, 1, "{f:#?}");
        assert!(loc.snippet.is_empty(), "{f:#?}");
        assert_eq!(
            f.evidence,
            vec!["nested git repository; scan it separately"],
            "{f:#?}"
        );
        assert_eq!(f.title, "Nested git repository not scanned");
        assert!(
            f.remediation.contains("zwei code") && f.remediation.contains(&loc.file),
            "remediation names a command for the folder: {}",
            f.remediation
        );
    }

    match &report.targets[0] {
        Target::Codebase { files_scanned, .. } => {
            assert_eq!(*files_scanned, 2, ".gitignore and a.txt only");
        }
        other => panic!("unexpected target {other:?}"),
    }
}

#[test]
fn tracked_submodule_in_gitmodules_is_walked_as_today() {
    let tmp = tree();
    tmp.write_str(
        ".gitmodules",
        "[submodule \"sub\"]\n\tpath = sub\n\turl = https://example.com/sub.git\n",
    );
    let report = scan(&tmp);

    assert_eq!(
        nested_locations(&report),
        vec!["tools/inner".to_string()],
        "{:#?}",
        nested(&report)
    );
    let secret = report
        .findings
        .iter()
        .find(|f| f.rule_id == "secrets.generic_api_key")
        .unwrap_or_else(|| panic!("sub/s.sh must still be scanned: {:#?}", report.findings));
    assert_eq!(
        secret.location.as_ref().expect("location").file,
        "sub/s.sh",
        "{secret:#?}"
    );
    assert!(
        report.findings.iter().all(|f| {
            f.location
                .as_ref()
                .is_none_or(|l| !l.file.starts_with("tools/inner/"))
        }),
        "{:#?}",
        report.findings
    );
}

#[cfg(unix)]
#[test]
fn symlinked_gitmodules_gives_no_exceptions() {
    use std::os::unix::fs::symlink;

    let tmp = tree();
    let outside = tmp.path("outside-gitmodules");
    std::fs::write(&outside, "[submodule \"sub\"]\n\tpath = sub\n").expect("write outside");
    symlink(&outside, tmp.path(".gitmodules")).expect("symlink");

    let report = scan(&tmp);

    assert_eq!(
        nested_locations(&report),
        vec!["sub".to_string(), "tools/inner".to_string()],
        "{:#?}",
        nested(&report)
    );
}

#[test]
fn nested_finding_texts_are_in_both_languages() {
    let tmp = tree();
    let opts = ScanOpts {
        lang: Lang::Id,
        ..ScanOpts::default()
    };
    let report = scan_codebase(&tmp.base, &opts, &mut |_| {}).expect("scan_codebase");
    let found = nested(&report);
    assert_eq!(found.len(), 2, "{found:#?}");
    for f in found {
        assert_eq!(f.title, "Repository git bersarang tidak dipindai");
        assert!(
            f.remediation.starts_with("Pindai terpisah:"),
            "{}",
            f.remediation
        );
        assert_eq!(
            f.evidence,
            vec!["nested git repository; scan it separately"]
        );
    }
}
