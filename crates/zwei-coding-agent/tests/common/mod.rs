//! Builds a fake home under `std::env::temp_dir()` and removes it on `Drop`.
//!
//! Never put `.claude`, `.codex`, `.gemini`, `.config`, or `.jcode` inside
//! the repo: a Coding Agent working there could read them.

#![allow(dead_code)]

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

static COUNTER: AtomicU32 = AtomicU32::new(0);

pub struct FakeHome {
    root: PathBuf,
}

impl FakeHome {
    /// A home holding each `(path, contents)`; parent directories are created.
    pub fn new(files: &[(&str, &str)]) -> FakeHome {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("zwei-fake-home-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let home = FakeHome { root };
        for (path, contents) in files {
            home.write(path, contents);
        }
        home
    }

    pub fn write(&self, path: &str, contents: &str) {
        let full = self.root.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, contents).unwrap();
    }

    pub fn symlink(&self, path: &str, target: &str) {
        let full = self.root.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, full).unwrap();
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn owner(&self) -> u32 {
        std::fs::metadata(&self.root).unwrap().uid()
    }
}

impl Drop for FakeHome {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}
