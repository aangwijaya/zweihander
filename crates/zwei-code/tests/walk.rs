//! Acceptance tests for M2.2: file walk for Area Code.

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(unix)]
use zwei_code::walk::read_files;
use zwei_code::walk::{Skipped, WalkOpts, Walked, walk};

/// A path with `/` on every platform.
fn slashes(path: impl AsRef<std::path::Path>) -> String {
    let path = path.as_ref().to_string_lossy();
    if cfg!(windows) {
        path.replace('\\', "/")
    } else {
        path.into_owned()
    }
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// A unique directory under `std::env::temp_dir()` that removes itself on
/// drop. The walk tree is built at runtime because binary files, large files,
/// symlinks, and `.env` cannot live in the repository as fixtures.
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
        let base =
            std::env::temp_dir().join(format!("zwei-code-walk-{}-{nanos}-{n}", std::process::id()));
        std::fs::create_dir_all(&base).expect("create temp base");
        Tmp { base }
    }

    /// The walk root, guaranteed to exist.
    fn root(&self) -> PathBuf {
        let p = self.base.join("root");
        std::fs::create_dir_all(&p).expect("create root");
        p
    }

    /// Absolute path of a path inside the root (does not create it).
    fn path(&self, rel: &str) -> PathBuf {
        self.root().join(rel)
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

fn hard_link(from: &std::path::Path, to: &std::path::Path) {
    std::fs::hard_link(from, to).unwrap_or_else(|e| {
        panic!(
            "cannot create hard link {} -> {}: {e}",
            from.display(),
            to.display()
        )
    });
}

fn names(walked: &Walked) -> Vec<String> {
    walked.files.iter().map(slashes).collect()
}

#[test]
fn hidden_files_are_walked() {
    let tmp = Tmp::new();
    tmp.write_str(".env", "SECRET=fake\n");
    tmp.write_str(".npmrc", "//registry.npmjs.org/:_authToken=fake\n");
    tmp.write_str("visible.txt", "hello\n");

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    let names = names(&walked);
    assert!(names.contains(&".env".to_string()), "{names:#?}");
    assert!(names.contains(&".npmrc".to_string()), "{names:#?}");
    assert!(names.contains(&"visible.txt".to_string()), "{names:#?}");
}

#[test]
fn gitignore_is_respected_without_a_git_repo() {
    let tmp = Tmp::new();
    tmp.write_str(".gitignore", "secret.txt\n");
    tmp.write_str("secret.txt", "do not scan me\n");
    tmp.write_str("kept.txt", "scan me\n");

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    let names = names(&walked);
    assert!(names.contains(&"kept.txt".to_string()), "{names:#?}");
    assert!(
        !names.contains(&"secret.txt".to_string()),
        "gitignored file must not be walked: {names:#?}"
    );
}

#[test]
fn git_directory_is_always_skipped() {
    let tmp = Tmp::new();
    tmp.write_str(".git/config", "[core]\n");
    tmp.write_str(".git/hooks/pre-commit", "#!/bin/sh\n");
    tmp.write_str("outside.txt", "hello\n");

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    let names = names(&walked);
    assert!(names.contains(&"outside.txt".to_string()), "{names:#?}");
    assert!(
        names.iter().all(|p| !p.starts_with(".git")),
        "no path under .git may be walked: {names:#?}"
    );
}

#[test]
fn vendored_directories_are_skipped_at_any_depth() {
    let tmp = Tmp::new();
    tmp.write_str("src/main.rs", "fn main() {}\n");
    tmp.write_str("node_modules/pkg/index.js", "x\n");
    tmp.write_str("app/vendor/lib.js", "x\n");
    tmp.write_str("app/dist/bundle.js", "x\n");
    tmp.write_str("build/out.js", "x\n");
    tmp.write_str("nested/node_modules/deep/x.js", "x\n");

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    let names = names(&walked);
    assert_eq!(names, vec!["src/main.rs".to_string()], "{names:#?}");
    for pruned in ["node_modules", "vendor", "dist", "build"] {
        assert!(
            names.iter().all(|p| !p.contains(pruned)),
            "{pruned} must not appear in walked paths: {names:#?}"
        );
    }
}

#[test]
fn binary_oversized_and_minified_files_are_skipped_and_counted() {
    let tmp = Tmp::new();
    tmp.write("bin.dat", b"abc\x00def");
    tmp.write("big.txt", &[b'x'; 4096]);
    tmp.write_str("min.js", &"a".repeat(1001));
    tmp.write_str("ok.txt", "hello\nworld\n");

    let opts = WalkOpts {
        max_file_bytes: 2048,
        max_entries: WalkOpts::default().max_entries,
        ..WalkOpts::default()
    };
    let walked = walk(&tmp.root(), &opts).expect("walk");

    assert_eq!(names(&walked), vec!["ok.txt".to_string()], "{walked:#?}");
    assert_eq!(
        walked.skipped,
        Skipped {
            binary: 1,
            too_large: 1,
            minified: 1,
            symlink: 0,
            duplicate: 0,
            unreadable: 0,
        }
    );
}

#[cfg(unix)]
#[test]
fn symlinks_are_not_followed() {
    use std::os::unix::fs::symlink;

    let tmp = Tmp::new();
    let outside = tmp.base.join("outside");
    std::fs::create_dir_all(&outside).expect("create outside dir");
    std::fs::write(outside.join("secret.txt"), "secret outside root\n").expect("write");
    std::fs::write(outside.join("nested.txt"), "nested outside root\n").expect("write");
    tmp.write_str("real.txt", "real\n");
    symlink("../outside/secret.txt", tmp.path("link_file")).expect("file symlink");
    symlink("../outside", tmp.path("link_dir")).expect("dir symlink");

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    let names = names(&walked);
    assert_eq!(names, vec!["real.txt".to_string()], "{names:#?}");
    assert_eq!(walked.skipped.symlink, 2, "{walked:#?}");
}

#[test]
fn entry_limit_stops_the_walk_and_flags_it() {
    let tmp = Tmp::new();
    for i in 0..10 {
        tmp.write_str(&format!("f{i}.txt"), "x\n");
    }

    let opts = WalkOpts {
        max_file_bytes: WalkOpts::default().max_file_bytes,
        max_entries: 5,
        ..WalkOpts::default()
    };
    let walked = walk(&tmp.root(), &opts).expect("walk");

    assert!(walked.limit_reached, "limit must be flagged: {walked:#?}");
    // The root counts as one entry, so four files are walked before the limit.
    assert_eq!(walked.files.len(), 4, "{walked:#?}");
}

#[test]
fn paths_are_relative_to_root_and_sorted() {
    let tmp = Tmp::new();
    tmp.write_str("b.txt", "b\n");
    tmp.write_str("a.txt", "a\n");
    tmp.write_str("sub/c.txt", "c\n");

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    assert_eq!(
        names(&walked),
        vec![
            "a.txt".to_string(),
            "b.txt".to_string(),
            "sub/c.txt".to_string()
        ]
    );
    assert!(
        walked.files.iter().all(|p| p.is_relative()),
        "paths must be relative to root: {walked:#?}"
    );
    assert_eq!(walked.skipped.total(), 0, "{walked:#?}");
}

#[test]
fn both_names_of_a_hard_link_are_listed() {
    // SPEC, Prinsip keamanan nomor 6: every hard link name is checked as its
    // own file.
    let tmp = Tmp::new();
    tmp.write_str("a.txt", "same file\n");
    hard_link(&tmp.path("a.txt"), &tmp.path("b.txt"));
    tmp.write_str("c.txt", "other file\n");

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    assert_eq!(
        names(&walked),
        vec![
            "a.txt".to_string(),
            "b.txt".to_string(),
            "c.txt".to_string()
        ],
        "{walked:#?}"
    );
    assert_eq!(walked.skipped.duplicate, 0, "{walked:#?}");
}

#[cfg(unix)] // Windows has no `(dev, ino)` to count names by.
#[test]
fn a_file_lists_at_most_hundred_names_in_sorted_order() {
    let tmp = Tmp::new();
    tmp.write_str("link-000.txt", "same file\n");
    for i in 1..103 {
        let name = format!("link-{i:03}.txt");
        hard_link(&tmp.path("link-000.txt"), &tmp.path(&name));
    }

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    let want: Vec<String> = (0..100).map(|i| format!("link-{i:03}.txt")).collect();
    assert_eq!(names(&walked), want, "{walked:#?}");
    assert_eq!(walked.skipped.duplicate, 3, "{walked:#?}");
}

#[cfg(unix)]
#[test]
fn symlink_to_a_listed_file_is_skipped_as_a_symlink() {
    use std::os::unix::fs::symlink;

    let tmp = Tmp::new();
    tmp.write_str("real.txt", "same file\n");
    symlink("real.txt", tmp.path("a-link.txt")).expect("symlink");

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    assert_eq!(names(&walked), vec!["real.txt".to_string()], "{walked:#?}");
    assert_eq!(walked.skipped.symlink, 1, "{walked:#?}");
    assert_eq!(walked.skipped.duplicate, 0, "{walked:#?}");
}

#[test]
fn different_files_with_the_same_content_do_not_count_towards_the_limit() {
    let tmp = Tmp::new();
    for i in 0..101 {
        tmp.write_str(&format!("f{i:03}.txt"), "same content\n");
    }

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    assert_eq!(walked.files.len(), 101, "{walked:#?}");
    assert_eq!(walked.skipped.duplicate, 0, "{walked:#?}");
}

#[test]
fn depth_limit_stops_descending_and_flags_it() {
    // SPEC, Prinsip keamanan nomor 7: bounded depth.
    let tmp = Tmp::new();
    tmp.write_str("top.txt", "top\n");
    tmp.write_str("a/b/ok.txt", "depth 3\n");
    tmp.write_str("a/b/c/d/deep.txt", "depth 5\n");

    let opts = WalkOpts {
        max_depth: 3,
        ..WalkOpts::default()
    };
    let walked = walk(&tmp.root(), &opts).expect("walk");

    let names = names(&walked);
    assert!(names.contains(&"top.txt".to_string()), "{names:#?}");
    assert!(names.contains(&"a/b/ok.txt".to_string()), "{names:#?}");
    assert!(!names.iter().any(|n| n.ends_with("deep.txt")), "{names:#?}");
    assert!(walked.depth_limit_reached);

    let shallow = walk(&tmp.root(), &WalkOpts::default()).expect("walk");
    assert!(!shallow.depth_limit_reached);
    assert_eq!(WalkOpts::default().max_depth, 64);
}

#[cfg(unix)]
#[test]
fn unreadable_files_are_counted() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = Tmp::new();
    tmp.write_str("open.txt", "readable\n");
    tmp.write_str("locked.txt", "not readable\n");
    let locked = tmp.path("locked.txt");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    if std::fs::read(&locked).is_ok() {
        // Running as root: permissions do not stop the read, nothing to test.
        return;
    }

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    assert_eq!(names(&walked), vec!["open.txt".to_string()]);
    assert_eq!(walked.skipped.unreadable, 1);
    assert_eq!(walked.skipped.total(), 1);
}

/// `(path, reason)` of every missed file.
fn missed(walked: &Walked) -> Vec<(String, &'static str)> {
    walked
        .missed
        .iter()
        .map(|(path, reason)| (slashes(path), *reason))
        .collect()
}

fn list(items: &[(&str, &'static str)]) -> Vec<(String, &'static str)> {
    items.iter().map(|(p, r)| (p.to_string(), *r)).collect()
}

#[cfg(unix)]
#[test]
fn missed_names_text_that_was_not_checked_and_nothing_else() {
    let tmp = Tmp::new();
    tmp.write("z/big.txt", &[b'x'; 4096]);
    tmp.write("latin.py", b"caf\xe9\n");
    tmp.write("bin.dat", b"abc\x00def");
    tmp.write_str("min.js", &"a".repeat(1001));
    std::os::unix::fs::symlink("ok.txt", tmp.path("link")).expect("symlink");
    tmp.write_str("ok.txt", "hello\n");
    tmp.write_str("same-000.txt", "same\n");
    for i in 1..102 {
        hard_link(
            &tmp.path("same-000.txt"),
            &tmp.path(&format!("same-{i:03}.txt")),
        );
    }

    let opts = WalkOpts {
        max_file_bytes: 2048,
        ..WalkOpts::default()
    };
    let walked = walk(&tmp.root(), &opts).expect("walk");

    assert_eq!(
        missed(&walked),
        list(&[
            ("latin.py", "not UTF-8"),
            ("same-100.txt", "over 100 names for one file"),
            ("same-101.txt", "over 100 names for one file"),
            ("z/big.txt", "larger than 1 MiB"),
        ])
    );
    assert_eq!(
        walked.skipped,
        Skipped {
            binary: 1,
            too_large: 1,
            minified: 1,
            symlink: 1,
            duplicate: 2,
            unreadable: 1,
        }
    );
}

#[test]
fn a_file_over_the_limit_is_binary_only_with_a_nul_in_the_first_8_kib() {
    let tmp = Tmp::new();
    let mut bytes = vec![b'x'; 20_000];
    bytes[8 * 1024 - 1] = 0;
    tmp.write("last-sniffed.dat", &bytes);
    let mut bytes = vec![b'x'; 20_000];
    bytes[8 * 1024] = 0;
    tmp.write("too-late.dat", &bytes);

    let opts = WalkOpts {
        max_file_bytes: 10_000,
        ..WalkOpts::default()
    };
    let walked = walk(&tmp.root(), &opts).expect("walk");

    assert_eq!(walked.skipped.binary, 1, "{walked:#?}");
    assert_eq!(walked.skipped.too_large, 1, "{walked:#?}");
    assert_eq!(
        missed(&walked),
        list(&[("too-late.dat", "larger than 1 MiB")])
    );
}

#[cfg(unix)]
#[test]
fn a_locked_file_and_folder_are_missed_with_their_path() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = Tmp::new();
    tmp.write_str("a/locked.txt", "x\n");
    tmp.write("big.bin", &[0; 4096]);
    tmp.write_str("folder/inside.txt", "x\n");
    // Left out from the start, so not missed.
    tmp.write_str(".gitignore", "ignored/\n");
    tmp.write_str("ignored/inside.txt", "x\n");
    tmp.write_str("node_modules/inside.txt", "x\n");
    let locked = [
        "a/locked.txt",
        "big.bin",
        "folder",
        "ignored",
        "node_modules",
    ]
    .map(|p| tmp.path(p));
    let chmod = |mode| {
        for path in &locked {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        }
    };
    chmod(0o000);
    let root = std::fs::read(&locked[0]).is_ok();
    let opts = WalkOpts {
        max_file_bytes: 2048,
        ..WalkOpts::default()
    };
    let walked = walk(&tmp.root(), &opts);
    chmod(0o755);
    if root {
        return; // permissions do not stop root
    }

    let walked = walked.expect("walk");
    assert_eq!(
        missed(&walked),
        list(&[
            ("a/locked.txt", "unreadable"),
            ("big.bin", "unreadable"),
            ("folder", "unreadable"),
        ])
    );
    assert_eq!(walked.skipped.unreadable, 3);
    assert_eq!(walked.skipped.total(), 3);
}

#[test]
fn a_reached_limit_makes_the_coverage_partial() {
    use zwei_core::CoverageState;

    let tmp = Tmp::new();
    tmp.write_str("a/b/c.txt", "x\n");
    // Four entries: the root, `a`, `a/b` and `a/b/c.txt`.
    let state = |max_entries, max_depth| {
        let opts = WalkOpts {
            max_entries,
            max_depth,
            ..WalkOpts::default()
        };
        let c = walk(&tmp.root(), &opts).expect("walk").coverage();
        (c.state, c.entry_limit, c.depth_limit)
    };
    assert_eq!(state(4, 3), (CoverageState::Complete, false, false));
    assert_eq!(state(3, 3), (CoverageState::Partial, true, false));
    assert_eq!(state(4, 2), (CoverageState::Partial, false, true));
}

#[test]
fn a_pruned_folder_below_the_depth_limit_is_not_missed() {
    let tmp = Tmp::new();
    tmp.write_str("a/ok.txt", "x\n");
    tmp.write_str("a/node_modules/x.js", "x\n");
    let opts = WalkOpts {
        max_depth: 1,
        ..WalkOpts::default()
    };
    assert!(walk(&tmp.root(), &opts).expect("walk").depth_limit_reached);

    std::fs::remove_file(tmp.path("a/ok.txt")).expect("remove");
    assert!(!walk(&tmp.root(), &opts).expect("walk").depth_limit_reached);
}

#[cfg(unix)]
#[test]
fn a_file_that_changes_before_the_second_read_is_counted() {
    let tmp = Tmp::new();
    for name in ["gone.txt", "grown.txt", "latin.txt", "link.txt", "ok.txt"] {
        tmp.write_str(name, "x\n");
    }
    let opts = WalkOpts {
        max_file_bytes: 2048,
        ..WalkOpts::default()
    };
    let mut walked = walk(&tmp.root(), &opts).expect("walk");
    assert_eq!(walked.files.len(), 5);

    std::fs::remove_file(tmp.path("gone.txt")).expect("remove");
    tmp.write("grown.txt", &[b'x'; 4096]);
    tmp.write("latin.txt", b"caf\xe9\n");
    std::fs::remove_file(tmp.path("link.txt")).expect("remove");
    std::os::unix::fs::symlink("ok.txt", tmp.path("link.txt")).expect("symlink");

    let files = read_files(&tmp.root(), &mut walked, opts.max_file_bytes);

    assert_eq!(files, [("ok.txt".to_string(), "x\n".to_string())]);
    assert_eq!(names(&walked), ["ok.txt"]);
    assert_eq!(
        missed(&walked),
        list(&[
            ("gone.txt", "unreadable"),
            ("grown.txt", "unreadable"),
            ("latin.txt", "not UTF-8"),
            ("link.txt", "unreadable"),
        ])
    );
    assert_eq!(walked.skipped.unreadable, 4);
}

fn relative(paths: &[PathBuf]) -> Vec<String> {
    paths.iter().map(slashes).collect()
}

#[test]
fn nested_repository_with_git_directory_is_skipped_and_listed() {
    let tmp = Tmp::new();
    tmp.write_str("a.txt", "outer\n");
    tmp.write_str("tools/inner/.git/HEAD", "ref: refs/heads/main\n");
    tmp.write_str("tools/inner/leak.sh", "export TOKEN=FAKE\n");

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    assert_eq!(names(&walked), vec!["a.txt".to_string()], "{walked:#?}");
    assert_eq!(
        relative(&walked.nested_repos),
        vec!["tools/inner".to_string()],
        "{walked:#?}"
    );
}

#[test]
fn nested_repository_with_git_file_is_skipped_and_listed() {
    let tmp = Tmp::new();
    tmp.write_str("a.txt", "outer\n");
    tmp.write_str("sub/.git", "gitdir: ../.git/modules/sub\n");
    tmp.write_str("sub/s.sh", "echo FAKE\n");

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    assert_eq!(names(&walked), vec!["a.txt".to_string()], "{walked:#?}");
    assert_eq!(
        relative(&walked.nested_repos),
        vec!["sub".to_string()],
        "{walked:#?}"
    );
}

#[test]
fn nested_repository_at_depth_two_keeps_siblings_walked() {
    let tmp = Tmp::new();
    tmp.write_str("a/other.txt", "kept\n");
    tmp.write_str("a/b/.git/HEAD", "ref: refs/heads/main\n");
    tmp.write_str("a/b/inside.txt", "hidden\n");

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    assert_eq!(
        names(&walked),
        vec!["a/other.txt".to_string()],
        "{walked:#?}"
    );
    assert_eq!(
        relative(&walked.nested_repos),
        vec!["a/b".to_string()],
        "{walked:#?}"
    );
}

#[test]
fn root_git_directory_is_skipped_but_not_a_nested_repository() {
    let tmp = Tmp::new();
    tmp.write_str(".git/HEAD", "ref: refs/heads/main\n");
    tmp.write_str(".git/config", "[core]\n");
    tmp.write_str("a.txt", "outer\n");

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    assert_eq!(names(&walked), vec!["a.txt".to_string()], "{walked:#?}");
    assert!(walked.nested_repos.is_empty(), "{walked:#?}");
}

#[cfg(unix)]
#[test]
fn nested_repository_with_git_symlink_is_not_followed() {
    use std::os::unix::fs::symlink;

    let tmp = Tmp::new();
    let outside = tmp.base.join("outside");
    std::fs::create_dir_all(&outside).expect("create outside");
    std::fs::write(outside.join("target.txt"), "outside\n").expect("write");
    tmp.write_str("keep.txt", "kept\n");
    tmp.write_str("tools/inner/leak.sh", "FAKE\n");
    symlink(&outside, tmp.path("tools/inner/.git")).expect("symlink");

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    assert_eq!(names(&walked), vec!["keep.txt".to_string()], "{walked:#?}");
    assert_eq!(
        relative(&walked.nested_repos),
        vec!["tools/inner".to_string()],
        "{walked:#?}"
    );
}

#[cfg(unix)]
#[test]
fn nested_repository_with_dangling_git_symlink_is_detected() {
    use std::os::unix::fs::symlink;

    // `metadata` follows the link and fails on a missing target; only
    // `symlink_metadata` sees the `.git` entry itself.
    let tmp = Tmp::new();
    tmp.write_str("keep.txt", "kept\n");
    tmp.write_str("tools/inner/leak.sh", "FAKE\n");
    symlink(tmp.base.join("missing"), tmp.path("tools/inner/.git")).expect("symlink");

    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");

    assert_eq!(names(&walked), vec!["keep.txt".to_string()], "{walked:#?}");
    assert_eq!(
        relative(&walked.nested_repos),
        vec!["tools/inner".to_string()],
        "{walked:#?}"
    );
}
