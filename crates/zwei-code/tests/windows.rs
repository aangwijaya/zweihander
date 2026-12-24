//! M7W.2: links are never followed on Windows (ADR 0012).

#![cfg(windows)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use zwei_code::walk::{WalkOpts, read_files, walk};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct Tmp(PathBuf);

impl Tmp {
    fn new() -> Tmp {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!("zwei-win-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("repo/src")).expect("create repo");
        std::fs::create_dir_all(base.join("outside")).expect("create outside");
        std::fs::write(base.join("repo/src/ok.txt"), "ok\n").expect("write");
        std::fs::write(base.join("outside").join("secret.txt"), "outside\n").expect("write");
        Tmp(base)
    }

    fn root(&self) -> PathBuf {
        self.0.join("repo")
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn mklink(kind: &[&str], link: &Path, target: &Path) -> bool {
    std::process::Command::new("cmd")
        .args(["/c", "mklink"])
        .args(kind)
        .args([link, target])
        .output()
        .expect("mklink")
        .status
        .success()
}

#[test]
fn a_junction_is_counted_and_not_followed() {
    let tmp = Tmp::new();
    let link = tmp.root().join("src").join("link");
    assert!(mklink(&["/J"], &link, &tmp.0.join("outside")));
    let walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");
    assert_eq!(walked.files, [PathBuf::from("src\\ok.txt")]);
    assert_eq!(walked.skipped.symlink, 1, "{walked:#?}");
}

#[test]
fn a_file_replaced_after_the_walk_by_a_link_is_not_read() {
    let tmp = Tmp::new();
    let mut walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");
    let file = tmp.root().join("src").join("ok.txt");
    std::fs::remove_file(&file).expect("remove");
    if !mklink(&[], &file, &tmp.0.join("outside").join("secret.txt")) {
        assert!(std::env::var_os("CI").is_none(), "CI must run this test");
        eprintln!("skipping: creating a symlink needs a privilege");
        return;
    }
    assert!(read_files(&tmp.root(), &mut walked, 1024).is_empty());
    assert_eq!(walked.skipped.unreadable, 1, "{walked:#?}");
}

#[test]
fn read_files_uses_slashes() {
    let tmp = Tmp::new();
    let mut walked = walk(&tmp.root(), &WalkOpts::default()).expect("walk");
    let files = read_files(&tmp.root(), &mut walked, 1024);
    assert_eq!(files, [("src/ok.txt".to_string(), "ok\n".to_string())]);
}
