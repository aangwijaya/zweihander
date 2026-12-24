//! Acceptance tests for M6W.1: the Code file walk rules without a filesystem
//! (`zwei_code::select`) and the injectable clock for `scan_files`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use zwei_code::select::{Entry, Kind, classify, select};
use zwei_code::walk::{WalkOpts, walk};
use zwei_code::{ScanOpts, scan_files};
use zwei_core::{ScanEvent, Target};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A unique directory under the temp dir that removes itself on drop.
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
            "zwei-code-select-{}-{nanos}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&base).expect("create temp base");
        Tmp { base }
    }

    fn root(&self, name: &str) -> PathBuf {
        let p = self.base.join(name);
        std::fs::create_dir_all(&p).expect("create root");
        p
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn write(root: &Path, rel: &str, content: &[u8]) {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(path, content).expect("write file");
}

fn write_str(root: &Path, rel: &str, content: &str) {
    write(root, rel, content.as_bytes());
}

/// Every file under `root` as a relative path and its size, in the shape a
/// browser folder picker sends to `select`.
fn listing(root: &Path) -> Vec<Entry> {
    fn visit(root: &Path, dir: &Path, out: &mut Vec<Entry>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("read dir")
            .map(|e| e.expect("dir entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let meta = entry.metadata().expect("metadata");
            if meta.is_dir() {
                visit(root, &path, out);
            } else if meta.is_file() {
                let rel = path.strip_prefix(root).expect("relative path");
                out.push(Entry {
                    path: PathBuf::from(rel),
                    size: meta.len(),
                });
            }
        }
    }
    let mut out = Vec::new();
    visit(root, root, &mut out);
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

fn names(walked: &zwei_code::walk::Walked) -> Vec<String> {
    walked
        .files
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

#[test]
fn select_matches_walk_on_gitignore_prune_hidden_and_size_rules() {
    let tmp = Tmp::new();
    // The root itself is named `build` and must still be walked.
    let root = tmp.root("build");

    write_str(
        &root,
        ".gitignore",
        "*.tmp\n*.log\n!important.log\nignored_dir/\n!ignored_dir/keep.txt\n/root-only.env\n",
    );
    write_str(&root, "sub/.gitignore", "!keep.tmp\n");
    write_str(&root, ".git/info/exclude", "excluded-by-git.txt\n");
    write_str(&root, ".git/config", "[core]\n");

    write_str(&root, "README.md", "hello\n");
    write_str(&root, ".env", "SECRET=fake\n");
    write_str(&root, ".npmrc", "//registry.npmjs.org/:_authToken=FAKE\n");
    write_str(&root, "sub/.hidden", "hidden\n");
    write_str(&root, "sub/nested.txt", "nested\n");
    write_str(&root, "src/main.rs", "fn main() {}\n");

    // Ignore rules: root pattern, root negation, nested negation, and an
    // ignored directory whose negation cannot re-include a child.
    write_str(&root, "root.tmp", "ignored\n");
    write_str(&root, "other.log", "ignored\n");
    write_str(&root, "important.log", "kept\n");
    write_str(&root, "root-only.env", "ignored\n");
    write_str(&root, "excluded-by-git.txt", "ignored\n");
    write_str(&root, "sub/keep.tmp", "kept by nested negation\n");
    write_str(&root, "sub/drop.tmp", "ignored by root\n");
    write_str(&root, "ignored_dir/keep.txt", "still ignored\n");
    write_str(&root, "ignored_dir/drop.txt", "ignored\n");

    // Pruned directories below the root.
    write_str(&root, "src/node_modules/pkg/index.js", "x\n");
    write_str(&root, "app/vendor/lib.js", "x\n");
    write_str(&root, "app/dist/out.js", "x\n");
    write_str(&root, "nested/build/out.txt", "x\n");

    // Exactly at the size limit is kept; one byte over is skipped.
    let exact: String = "x\n".repeat(512);
    assert_eq!(exact.len(), 1024);
    write_str(&root, "exact.txt", &exact);
    let big: String = "x\n".repeat(512) + "y";
    assert_eq!(big.len(), 1025);
    write_str(&root, "big.txt", &big);

    let opts = WalkOpts {
        max_file_bytes: 1024,
        ..WalkOpts::default()
    };
    let walked = walk(&root, &opts).expect("walk");
    let ignores = vec![
        (
            String::new(),
            std::fs::read_to_string(root.join(".gitignore")).expect("root gitignore"),
        ),
        (
            "sub".to_string(),
            std::fs::read_to_string(root.join("sub/.gitignore")).expect("nested gitignore"),
        ),
        (
            ".git/info".to_string(),
            std::fs::read_to_string(root.join(".git/info/exclude")).expect("exclude"),
        ),
    ];
    let selection = select(&listing(&root), &ignores, None, &opts);

    let selected: Vec<String> = selection
        .files
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    assert_eq!(selected, names(&walked), "select must match walk");
    assert_eq!(
        selection.too_large,
        vec![entry("big.txt", big.len() as u64)]
    );
    assert_eq!(walked.skipped.too_large, 1);

    for kept in [
        "README.md",
        ".env",
        ".npmrc",
        ".gitignore",
        "sub/.gitignore",
        "sub/.hidden",
        "sub/nested.txt",
        "sub/keep.tmp",
        "src/main.rs",
        "important.log",
        "exact.txt",
    ] {
        assert!(
            selected.iter().any(|p| p == kept),
            "{kept} must be selected: {selected:#?}"
        );
    }
    for skipped in [
        "root.tmp",
        "sub/drop.tmp",
        "other.log",
        "root-only.env",
        "excluded-by-git.txt",
        "ignored_dir/keep.txt",
        "ignored_dir/drop.txt",
        "src/node_modules/pkg/index.js",
        "app/vendor/lib.js",
        "app/dist/out.js",
        "nested/build/out.txt",
        "big.txt",
    ] {
        assert!(
            selected.iter().all(|p| p != skipped),
            "{skipped} must not be selected: {selected:#?}"
        );
    }
    assert!(selected.iter().all(|p| !p.starts_with(".git/")));
}

#[test]
fn select_matches_walk_at_the_depth_limit() {
    let tmp = Tmp::new();
    let root = tmp.root("depth");
    write_str(&root, "top.txt", "top\n");
    write_str(&root, "a/b/ok.txt", "depth 3\n");
    write_str(&root, "a/b/c/d/deep.txt", "depth 5\n");

    let opts = WalkOpts {
        max_depth: 3,
        ..WalkOpts::default()
    };
    let walked = walk(&root, &opts).expect("walk");
    let selection = select(&listing(&root), &[], None, &opts);
    let selected: Vec<String> = selection
        .files
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    assert_eq!(selected, names(&walked));
    assert_eq!(
        selected,
        vec!["a/b/ok.txt".to_string(), "top.txt".to_string()]
    );
    assert!(selection.depth_limit);
    assert!(walked.depth_limit_reached);
}

#[test]
fn classify_matches_the_walk_skips() {
    let tmp = Tmp::new();
    let root = tmp.root("classify");
    write(&root, "bin.dat", b"abc\x00def");
    write_str(&root, "min.js", &"a".repeat(1001));
    write(&root, "latin1.txt", b"caf\xe9 au lait\n");
    write_str(&root, "ok.txt", "hello\n");

    assert_eq!(
        classify(b"abc\x00def"),
        Kind::Binary,
        "NUL in the first 8 KiB is binary"
    );
    assert_eq!(
        classify(&"a".repeat(1001).into_bytes()),
        Kind::Minified,
        "a line over 1000 chars is minified"
    );
    assert_eq!(
        classify(b"caf\xe9 au lait\n"),
        Kind::NotUtf8,
        "invalid UTF-8 is NotUtf8"
    );
    assert_eq!(classify(b"hello\n"), Kind::Text("hello\n".to_string()));
    // NUL only after the 8 KiB sniff window does not make a file binary.
    let mut late_nul = "abcdefgh\n".repeat(1000).into_bytes();
    late_nul[8200] = 0;
    assert!(matches!(classify(&late_nul), Kind::Text(_)));

    let opts = WalkOpts::default();
    let walked = walk(&root, &opts).expect("walk");
    let selection = select(&listing(&root), &[], None, &opts);
    let text_files: Vec<PathBuf> = selection
        .files
        .iter()
        .filter(|p| {
            matches!(
                classify(&std::fs::read(root.join(p)).expect("read")),
                Kind::Text(_)
            )
        })
        .cloned()
        .collect();

    assert_eq!(text_files, walked.files, "classify skips must match walk");
    assert_eq!(names(&walked), vec!["ok.txt".to_string()]);
    assert_eq!(walked.skipped.binary, 1);
    assert_eq!(walked.skipped.minified, 1);
    assert_eq!(walked.skipped.total(), 3, "non-UTF-8 is skipped too");
}

#[test]
fn scan_files_uses_the_injected_clock() {
    let opts = ScanOpts {
        clock: Some(|| 1_700_000_000),
        ..ScanOpts::default()
    };
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    let mut events = Vec::new();
    let report = scan_files(
        vec![("a.txt".to_string(), "hello\n".to_string())],
        target,
        None,
        &opts,
        &mut |e| events.push(e),
    )
    .expect("scan_files");

    assert_eq!(report.started_at, 1_700_000_000);
    assert_eq!(report.finished_at, 1_700_000_000);
    assert!(matches!(
        events.first(),
        Some(ScanEvent::Started {
            started_at: 1_700_000_000,
            ..
        })
    ));
    assert!(matches!(
        events.last(),
        Some(ScanEvent::Finished {
            finished_at: 1_700_000_000
        })
    ));
}

#[test]
fn select_applies_the_exclude_file_of_a_nested_checkout() {
    let tmp = Tmp::new();
    let root = tmp.root("nested-checkout");
    write_str(&root, ".gitignore", "*.log\n");
    write_str(&root, "lib/.git/info/exclude", "local.txt\n");
    write_str(&root, "lib/local.txt", "excluded in lib\n");
    write_str(&root, "lib/kept.txt", "kept\n");
    write_str(&root, "lib/debug.log", "ignored by root\n");
    write_str(&root, "local.txt", "the root has no such exclude\n");
    // A plain directory named `exclude` is not a git exclude file.
    write_str(&root, "docs/exclude/.gitignore", "*.md\n");
    write_str(&root, "docs/exclude/a.md", "ignored here only\n");
    write_str(&root, "docs/b.md", "kept\n");

    let opts = WalkOpts::default();
    let walked = walk(&root, &opts).expect("walk");
    let ignores = vec![
        (String::new(), "*.log\n".to_string()),
        ("lib/.git/info".to_string(), "local.txt\n".to_string()),
        ("docs/exclude".to_string(), "*.md\n".to_string()),
    ];
    let selected: Vec<String> = select(&listing(&root), &ignores, None, &opts)
        .files
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    // The CLI walk skips the nested repository `lib` entirely (#174). The
    // flat listing has a `lib/.git` entry too, so `select` detects the same
    // nested repository and leaves its exclude file and files out.
    let walked_names = names(&walked);
    assert_eq!(
        walked_names,
        vec![
            ".gitignore".to_string(),
            "docs/b.md".to_string(),
            "docs/exclude/.gitignore".to_string(),
            "local.txt".to_string(),
        ]
    );
    assert_eq!(
        selected, walked_names,
        "select must match walk outside nested repositories"
    );
    let selection = select(&listing(&root), &ignores, None, &opts);
    assert_eq!(
        selection.nested_repos,
        vec![PathBuf::from("lib")],
        "{selection:#?}"
    );
    assert!(selected.contains(&"local.txt".to_string()));
    assert!(selected.contains(&"docs/b.md".to_string()));
    assert!(!selected.contains(&"lib/kept.txt".to_string()));
    assert!(!selected.contains(&"lib/local.txt".to_string()));
    assert!(!selected.contains(&"docs/exclude/a.md".to_string()));
}

#[test]
fn a_line_of_exactly_1000_chars_is_not_minified() {
    assert!(matches!(
        classify(&"a".repeat(1000).into_bytes()),
        Kind::Text(_)
    ));
}

#[test]
fn directory_entries_in_a_listing_are_never_selected() {
    let entries = vec![
        Entry {
            path: PathBuf::from("src/"),
            size: 0,
        },
        Entry {
            path: PathBuf::from("src/a.rs"),
            size: 1,
        },
    ];
    let selection = select(&entries, &[], None, &WalkOpts::default());
    assert_eq!(selection.files, vec![PathBuf::from("src/a.rs")]);
}

#[test]
fn files_two_levels_under_an_ignored_directory_stay_ignored() {
    let tmp = Tmp::new();
    let root = tmp.root("deep-ignored");
    write_str(&root, ".gitignore", "cache/\n!cache/sub/keep.txt\n");
    write_str(&root, "cache/sub/keep.txt", "still ignored\n");
    write_str(&root, "cache/sub/deeper/x.txt", "ignored\n");
    write_str(&root, "src/cache.txt", "kept\n");

    let opts = WalkOpts::default();
    let walked = walk(&root, &opts).expect("walk");
    let ignores = vec![(String::new(), "cache/\n!cache/sub/keep.txt\n".to_string())];
    let selected: Vec<String> = select(&listing(&root), &ignores, None, &opts)
        .files
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    assert_eq!(selected, names(&walked), "select must match walk");
    assert_eq!(
        selected,
        vec![".gitignore".to_string(), "src/cache.txt".to_string()]
    );
}

fn entry(path: &str, size: u64) -> Entry {
    Entry {
        path: PathBuf::from(path),
        size,
    }
}

fn selected(selection: &zwei_code::select::Selection) -> Vec<String> {
    selection
        .files
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

fn nested(selection: &zwei_code::select::Selection) -> Vec<String> {
    selection
        .nested_repos
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect()
}

#[test]
fn each_git_entry_form_marks_a_nested_repository() {
    let forms = [
        (
            "git file",
            vec![entry("lib/.git", 26), entry("lib/leak.js", 10)],
        ),
        (
            "git directory entry",
            vec![entry("lib/.git/", 0), entry("lib/leak.js", 10)],
        ),
        (
            "path below git",
            vec![entry("lib/.git/HEAD", 22), entry("lib/leak.js", 10)],
        ),
    ];
    for (name, entries) in forms {
        let selection = select(&entries, &[], None, &WalkOpts::default());
        assert!(selection.files.is_empty(), "{name}: {selection:#?}");
        assert_eq!(nested(&selection), ["lib"], "{name}: {selection:#?}");
    }
}

#[test]
fn only_the_outermost_nested_repository_is_reported() {
    let entries = vec![
        entry("a/.git/HEAD", 1),
        entry("a/keep.txt", 1),
        entry("a/nested/.git", 1),
        entry("a/nested/deep.txt", 1),
        entry("b/.git", 1),
        entry("b/file.txt", 1),
        entry("c/.git", 1),
        entry("c/child/.git/HEAD", 1),
        entry("root.txt", 1),
    ];
    let selection = select(&entries, &[], None, &WalkOpts::default());
    assert_eq!(selected(&selection), ["root.txt"]);
    assert_eq!(nested(&selection), ["a", "b", "c"]);
}

#[test]
fn ignored_pruned_and_too_deep_nested_repositories_are_not_reported() {
    let ignores = vec![(String::new(), "ignored/\n".to_string())];
    let entries = vec![
        entry("ignored/.git/HEAD", 1),
        entry("ignored/leak.js", 1),
        entry("node_modules/pkg/.git/HEAD", 1),
        entry("node_modules/pkg/leak.js", 1),
        entry("vendor/v/.git", 1),
        entry("vendor/v/leak.js", 1),
        entry("a/b/c/.git/HEAD", 1),
        entry("a/b/c/leak.js", 1),
        entry("a/keep.txt", 1),
    ];
    let opts = WalkOpts {
        max_depth: 2,
        ..WalkOpts::default()
    };
    let selection = select(&entries, &ignores, None, &opts);
    assert_eq!(selected(&selection), ["a/keep.txt"]);
    assert!(selection.nested_repos.is_empty(), "{selection:#?}");
}

#[test]
fn gitmodules_paths_are_walked_instead_of_being_nested_repositories() {
    let gitmodules = "[submodule \"sub\"]\n\tpath = sub\n\turl = https://example.invalid/sub.git\n";
    assert_eq!(
        zwei_code::gitmodules_paths(gitmodules),
        [PathBuf::from("sub")]
    );
    let entries = vec![
        entry("sub/.git/HEAD", 1),
        entry("sub/keep.txt", 1),
        entry("sub/inner/.git/HEAD", 1),
        entry("sub/inner/leak.txt", 1),
    ];
    let selection = select(&entries, &[], Some(gitmodules), &WalkOpts::default());
    assert_eq!(selected(&selection), ["sub/keep.txt"]);
    assert_eq!(nested(&selection), ["sub/inner"]);
}

#[test]
fn root_git_is_the_repository_itself() {
    let entries = vec![
        entry(".git/", 0),
        entry(".git/HEAD", 1),
        entry(".git/config", 1),
        entry("top.txt", 1),
    ];
    let selection = select(&entries, &[], None, &WalkOpts::default());
    assert_eq!(selected(&selection), ["top.txt"]);
    assert!(selection.nested_repos.is_empty(), "{selection:#?}");
}

#[test]
fn a_plain_folder_named_git_suffix_is_not_a_repository() {
    let entries = vec![entry("x.git/file.txt", 1), entry("x.git/other.txt", 1)];
    let selection = select(&entries, &[], None, &WalkOpts::default());
    assert_eq!(selected(&selection), ["x.git/file.txt", "x.git/other.txt"]);
    assert!(selection.nested_repos.is_empty(), "{selection:#?}");
}

#[test]
fn select_returns_left_out_open_command_files_with_sizes() {
    let entries = vec![
        entry(".vscode/tasks.json", 300),
        entry(".claude/settings.json", 200),
        entry("sub/.vscode/tasks.json", 100),
        entry("src/app.js", 50),
    ];
    let ignores = vec![(String::new(), "/.vscode/\n".to_string())];
    let selection = select(&entries, &ignores, None, &WalkOpts::default());
    assert_eq!(
        selected(&selection),
        [
            ".claude/settings.json",
            "src/app.js",
            "sub/.vscode/tasks.json"
        ]
    );
    assert_eq!(
        selection.left_out,
        vec![entry(".vscode/tasks.json", 300)],
        "{selection:#?}"
    );

    let opts = WalkOpts {
        max_file_bytes: 100,
        ..WalkOpts::default()
    };
    let selection = select(&entries, &[], None, &opts);
    assert_eq!(
        selection.too_large,
        vec![
            entry(".claude/settings.json", 200),
            entry(".vscode/tasks.json", 300)
        ],
        "{selection:#?}"
    );
    assert_eq!(
        selection.left_out,
        vec![
            entry(".claude/settings.json", 200),
            entry(".vscode/tasks.json", 300)
        ],
        "{selection:#?}"
    );
    assert_eq!(
        selected(&selection),
        ["src/app.js", "sub/.vscode/tasks.json"]
    );
}

#[test]
fn directory_entries_match_directory_ignore_rules() {
    let ignores = vec![(String::new(), "data/\n".to_string())];
    let entries = vec![
        entry("ok.txt", 1),
        entry("data/", 0),
        entry("node_modules/", 0),
        entry("data.txt", 1),
    ];
    let selection = select(&entries, &ignores, None, &WalkOpts::default());
    assert_eq!(
        selected(&selection),
        ["data.txt", "ok.txt"],
        "a directory-only pattern ignores the folder entry itself"
    );
    assert!(selection.dirs.is_empty(), "{selection:#?}");
    assert!(selection.too_large.is_empty());

    let selection = select(&entries[..2], &[], None, &WalkOpts::default());
    assert_eq!(selected(&selection), ["ok.txt"]);
    assert_eq!(selection.dirs, vec![PathBuf::from("data")]);
}

#[test]
fn too_large_lists_only_selected_files_and_depth_limit_only_reachable_files() {
    use zwei_code::select::{BINARY_SNIFF_BYTES, is_binary};

    assert_eq!(BINARY_SNIFF_BYTES, 8 * 1024);
    assert!(is_binary(b"a\0b"));
    let mut late = vec![b'a'; BINARY_SNIFF_BYTES + 1];
    late[BINARY_SNIFF_BYTES] = 0;
    assert!(
        !is_binary(&late),
        "NUL after the sniff window is not binary"
    );

    let ignores = vec![(String::new(), "ignored/\n".to_string())];
    let entries = vec![
        entry("big.txt", 101),
        entry("ignored/big.txt", 101),
        entry("node_modules/big.txt", 101),
        entry("sub/.git", 12),
        entry("sub/big.txt", 101),
        entry("deep/a/b/c/d/big.txt", 101),
    ];
    let opts = WalkOpts {
        max_file_bytes: 100,
        max_depth: 3,
        ..WalkOpts::default()
    };
    let selection = select(&entries, &ignores, None, &opts);
    assert_eq!(selection.too_large, vec![entry("big.txt", 101)]);
    assert!(
        selection.depth_limit,
        "reachable deep file sets depth_limit"
    );

    let deep_ignored = vec![
        entry("ignored/a/b/c/d/big.txt", 101),
        entry("node_modules/a/b/c/d/big.txt", 101),
        entry("sub/.git", 12),
        entry("sub/a/b/c/d/big.txt", 101),
    ];
    let selection = select(&deep_ignored, &ignores, None, &opts);
    assert!(selection.too_large.is_empty());
    assert!(
        !selection.depth_limit,
        "ignored, pruned and nested deep files do not set depth_limit"
    );

    // A deep text file sets the limit even though it is under no prune rule.
    let selection = select(&[entry("a/b/c/d/ok.txt", 1)], &[], None, &opts);
    assert!(selection.depth_limit);
    assert!(selection.files.is_empty());
}
