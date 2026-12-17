//! Helpers shared by the zwei-host integration tests.

#![allow(dead_code)]

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

pub fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

/// A fresh, empty directory under the system temp dir.
pub fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "zwei-host-test-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Copy a fixture tree into a fresh temp dir, so tests can change modes.
pub fn copy_fixture(name: &str) -> PathBuf {
    let dst = temp_dir(name);
    copy_tree(&fixture(name), &dst);
    dst
}

fn copy_tree(src: &Path, dst: &Path) {
    for e in fs::read_dir(src).expect("read fixture dir") {
        let e = e.expect("fixture entry");
        let to = dst.join(e.file_name());
        if e.file_type().expect("file type").is_dir() {
            fs::create_dir_all(&to).expect("mkdir");
            copy_tree(&e.path(), &to);
        } else {
            fs::copy(e.path(), &to).expect("copy fixture file");
        }
    }
}

/// The uid that owns files this test process creates (its effective uid).
pub fn my_uid() -> u32 {
    let dir = temp_dir("uid");
    let uid = fs::metadata(&dir).expect("stat temp dir").uid();
    let _ = fs::remove_dir_all(&dir);
    uid
}
