//! Reads one user's home directory through an allow-list.
//!
//! Only paths named in `coding-agents.toml` as `config`, `config_dirs`,
//! `shell_files`, or `history_files` can be read. `credentials` are not on the
//! list, so their contents can never be read; [`Home::stat`] only reports
//! existence and permission.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use zwei_core::safe_read::{ReadOpts, SafeReadError, safe_read};

use crate::tools::catalog;

/// Largest file [`Home::read`] returns.
pub const MAX_READ_BYTES: u64 = 4 * 1024 * 1024;
/// Most entries [`Home::list`] returns.
pub const MAX_LIST_ENTRIES: usize = 100;

/// Result of `lstat` on a path inside home.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStat {
    /// Permission bits plus file type bits, as in `st_mode`.
    pub mode: u32,
    pub is_symlink: bool,
    pub is_dir: bool,
}

/// A home directory and the uid that owns it.
#[derive(Debug, Clone)]
pub struct Home {
    root: PathBuf,
    owner: u32,
}

impl Home {
    pub fn new(root: &Path, owner: u32) -> Home {
        Home {
            root: root.to_path_buf(),
            owner,
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn owner(&self) -> u32 {
        self.owner
    }

    /// True when `rel` is a safe relative path that the allow-list covers.
    pub fn is_readable(&self, rel: &str) -> bool {
        if !is_plain_relative(rel) {
            return false;
        }
        let cat = catalog();
        if cat
            .shell_files
            .iter()
            .chain(&cat.history_files)
            .any(|p| p == rel)
        {
            return true;
        }
        cat.tools.iter().any(|t| {
            t.config.iter().any(|p| p == rel)
                || t.config_dirs.iter().any(|d| {
                    rel.strip_prefix(d.dir.as_str())
                        .and_then(|r| r.strip_prefix('/'))
                        .is_some_and(|name| {
                            !name.contains('/')
                                && name.len() > d.suffix.len()
                                && name.ends_with(&d.suffix)
                        })
                })
        })
    }

    /// Read an allowed file. `Ok(None)` when it does not exist.
    ///
    /// A path outside the allow-list is refused before anything is opened,
    /// with `Io(PermissionDenied)`. A symlink in the path, a wrong owner, or a
    /// file over 4 MiB is an error from [`safe_read`]. Bytes that are not UTF-8
    /// become U+FFFD: zsh history files hold such bytes.
    pub fn read(&self, rel: &str) -> Result<Option<String>, SafeReadError> {
        if !self.is_readable(rel) {
            return Err(SafeReadError::Io(ErrorKind::PermissionDenied));
        }
        if !self.parents_ok(rel)? {
            return Ok(None);
        }
        let path = self.root.join(rel);
        match std::fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(e) if missing(&e) => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let bytes = safe_read(
            &path,
            &ReadOpts {
                owner: self.owner,
                max_bytes: MAX_READ_BYTES,
            },
        )?;
        Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
    }

    /// List the files in a `config_dirs` directory whose name ends with
    /// `suffix`, as paths relative to home, sorted, at most 100. Anything
    /// that is not a registered `(dir, suffix)` pair, or a directory that is
    /// missing or reached through a symlink, gives an empty list.
    pub fn list(&self, dir: &str, suffix: &str) -> Vec<String> {
        let registered = catalog().tools.iter().any(|t| {
            t.config_dirs
                .iter()
                .any(|d| d.dir == dir && d.suffix == suffix)
        });
        if !registered || !is_plain_relative(dir) {
            return Vec::new();
        }
        let dir_rel = format!("{dir}/x");
        if !matches!(self.parents_ok(&dir_rel), Ok(true)) {
            return Vec::new();
        }
        let Ok(entries) = std::fs::read_dir(self.root.join(dir)) else {
            return Vec::new();
        };
        let mut found: Vec<String> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let ft = e.file_type().ok()?;
                (ft.is_file() || ft.is_symlink())
                    .then_some(name)
                    .filter(|n| n.len() > suffix.len() && n.ends_with(suffix))
            })
            .map(|n| format!("{dir}/{n}"))
            .collect();
        found.sort();
        found.truncate(MAX_LIST_ENTRIES);
        found
    }

    /// `lstat` of a path inside home. `None` when it does not exist, cannot be
    /// examined, or is not a plain relative path. Never opens the file.
    pub fn stat(&self, rel: &str) -> Option<FileStat> {
        use std::os::unix::fs::MetadataExt;
        if !is_plain_relative(rel) {
            return None;
        }
        let m = std::fs::symlink_metadata(self.root.join(rel)).ok()?;
        Some(FileStat {
            mode: m.mode(),
            is_symlink: m.file_type().is_symlink(),
            is_dir: m.file_type().is_dir(),
        })
    }

    /// Ok(false) when a parent directory is missing, `Err(Symlink)` when one
    /// is a symlink.
    fn parents_ok(&self, rel: &str) -> Result<bool, SafeReadError> {
        let parts: Vec<&str> = rel.split('/').collect();
        let mut cur = self.root.clone();
        for part in &parts[..parts.len() - 1] {
            cur.push(part);
            match std::fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => return Err(SafeReadError::Symlink),
                Ok(_) => {}
                Err(e) if missing(&e) => return Ok(false),
                Err(e) => return Err(e.into()),
            }
        }
        Ok(true)
    }
}

fn missing(e: &std::io::Error) -> bool {
    matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory)
}

/// Non-empty, relative, with no empty, `.`, or `..` component.
fn is_plain_relative(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with('/')
        && !rel.contains('\0')
        && rel
            .split('/')
            .all(|c| !c.is_empty() && c != "." && c != "..")
}
