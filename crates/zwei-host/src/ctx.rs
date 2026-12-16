//! `Ctx`: what a Rule may use to look at the host.
//!
//! All paths a Rule passes in are host paths (`/etc/passwd`). They are resolved
//! under [`Ctx::root`], which is `/` on a real host and a fixture directory in
//! tests. The root can only be changed through [`Ctx::for_test`]; there is no
//! CLI flag or environment variable for it.

use std::fmt;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use zwei_core::Lang;
use zwei_core::safe_read::{ReadOpts, SafeReadError, safe_read};

use crate::hostinfo::parse_euid;
use crate::runner::CommandRunner;

/// Largest file [`Ctx::read`] accepts (4 MiB).
pub const MAX_READ_BYTES: u64 = 4 * 1024 * 1024;

/// What a Rule sees of the host.
pub struct Ctx<'a> {
    root: PathBuf,
    /// Effective uid of the Host Scanner.
    pub euid: u32,
    /// Language of Finding text.
    pub lang: Lang,
    /// Runs the allowlisted external commands.
    pub cmd: &'a dyn CommandRunner,
}

/// Why [`Ctx::read`] returned no data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    /// Permission denied (EACCES): the data is only readable by root.
    NeedsRoot,
    /// The file does not exist.
    NotFound,
    /// The path has a `..` component or is not absolute.
    BadPath,
    /// `safe_read` refused the file (symlink, not regular, swapped, wrong owner,
    /// too large) or another I/O error happened.
    Refused(SafeReadError),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::NeedsRoot => f.write_str("needs root"),
            ReadError::NotFound => f.write_str("file not found"),
            ReadError::BadPath => f.write_str("path is not a plain absolute path"),
            ReadError::Refused(e) => write!(f, "read refused: {e}"),
        }
    }
}

impl std::error::Error for ReadError {}

fn from_io(e: &io::Error) -> ReadError {
    match e.kind() {
        io::ErrorKind::PermissionDenied => ReadError::NeedsRoot,
        io::ErrorKind::NotFound => ReadError::NotFound,
        k => ReadError::Refused(SafeReadError::Io(k)),
    }
}

fn from_safe(e: SafeReadError) -> ReadError {
    match e {
        SafeReadError::Io(io::ErrorKind::PermissionDenied) => ReadError::NeedsRoot,
        SafeReadError::Io(io::ErrorKind::NotFound) => ReadError::NotFound,
        e => ReadError::Refused(e),
    }
}

/// Limits of [`Ctx::walk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkLimits {
    /// Stop after this many entries; [`Walk::truncated`] is then set.
    pub max_entries: usize,
    /// Do not descend deeper than this many directories below the start.
    pub max_depth: usize,
}

impl Default for WalkLimits {
    fn default() -> Self {
        WalkLimits {
            max_entries: 100_000,
            max_depth: 32,
        }
    }
}

/// One entry found by [`Ctx::walk`].
#[derive(Debug, Clone)]
pub struct WalkEntry {
    /// Host path, e.g. `/srv/app/.env`.
    pub path: PathBuf,
    /// `lstat` of the entry: a symlink is reported as a symlink.
    pub meta: fs::Metadata,
}

/// Result of [`Ctx::walk`].
#[derive(Debug, Clone, Default)]
pub struct Walk {
    pub entries: Vec<WalkEntry>,
    /// The entry cap was reached; the walk is incomplete.
    pub truncated: bool,
    /// Directories that could not be listed (EACCES), as host paths.
    pub denied: Vec<PathBuf>,
}

impl<'a> Ctx<'a> {
    /// The real host: root `/`, effective uid from `/proc/self/status`.
    pub fn new(cmd: &'a dyn CommandRunner) -> Ctx<'a> {
        // An unknown euid is treated as non-root, so root-only Rules skip.
        let euid = fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| parse_euid(&s))
            .unwrap_or(u32::MAX);
        Ctx {
            root: PathBuf::from("/"),
            euid,
            lang: Lang::En,
            cmd,
        }
    }

    /// A Ctx over a fixture directory, with a given euid and command runner.
    /// Library API only: the CLI always uses [`Ctx::new`].
    pub fn for_test(root: PathBuf, euid: u32, cmd: &'a dyn CommandRunner) -> Ctx<'a> {
        Ctx {
            root,
            euid,
            lang: Lang::En,
            cmd,
        }
    }

    /// Set the language of Finding text.
    pub fn with_lang(mut self, lang: Lang) -> Self {
        self.lang = lang;
        self
    }

    /// The directory host paths are resolved under (`/` on a real host).
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// True when the Host Scanner runs as root.
    pub fn is_root(&self) -> bool {
        self.euid == 0
    }

    /// Resolve a host path under the root. Only `/` and normal components are
    /// accepted, so the result never leaves the root.
    pub fn resolve(&self, path: &Path) -> Result<PathBuf, ReadError> {
        let mut out = self.root.clone();
        let mut comps = path.components();
        if comps.next() != Some(Component::RootDir) {
            return Err(ReadError::BadPath);
        }
        for c in comps {
            match c {
                Component::Normal(n) => out.push(n),
                Component::CurDir => {}
                _ => return Err(ReadError::BadPath),
            }
        }
        Ok(out)
    }

    /// The host path of a resolved path.
    fn host_path(&self, full: &Path) -> PathBuf {
        match full.strip_prefix(&self.root) {
            Ok(rel) => Path::new("/").join(rel),
            Err(_) => full.to_path_buf(),
        }
    }

    /// Read a host file that should be owned by root, through `safe_read`.
    ///
    /// As root, a file owned by anyone else is refused. As a normal user the
    /// kernel's permission check is the guard, so no owner is required.
    /// EACCES gives [`ReadError::NeedsRoot`].
    pub fn read(&self, path: &Path) -> Result<Vec<u8>, ReadError> {
        self.read_inner(path, self.is_root().then_some(0))
    }

    /// Like [`Ctx::read`] for a file of user `uid` (or root), e.g. a file in a
    /// user's home read as root.
    pub fn read_owned_by(&self, path: &Path, uid: u32) -> Result<Vec<u8>, ReadError> {
        self.read_inner(path, self.is_root().then_some(uid))
    }

    /// [`Ctx::read`] as UTF-8 text (invalid bytes replaced).
    pub fn read_text(&self, path: &Path) -> Result<String, ReadError> {
        self.read(path)
            .map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    fn read_inner(&self, path: &Path, owner: Option<u32>) -> Result<Vec<u8>, ReadError> {
        let full = self.resolve(path)?;
        let owner = match owner {
            Some(uid) => uid,
            // Not root: accept the current owner. `safe_read` still refuses
            // symlinks, non-regular files and a swap between lstat and open.
            None => fs::symlink_metadata(&full).map_err(|e| from_io(&e))?.uid(),
        };
        safe_read(
            &full,
            &ReadOpts {
                owner,
                max_bytes: MAX_READ_BYTES,
            },
        )
        .map_err(from_safe)
    }

    /// `lstat` a host path (never follows a final symlink).
    pub fn lstat(&self, path: &Path) -> Result<fs::Metadata, ReadError> {
        let full = self.resolve(path)?;
        fs::symlink_metadata(&full).map_err(|e| from_io(&e))
    }

    /// Walk the tree under host directory `dir`: no symlinks are followed,
    /// directories on another device are listed but not entered, and the walk
    /// stops after `limits.max_entries` entries. Entries are in sorted order.
    pub fn walk(&self, dir: &Path, limits: &WalkLimits) -> Walk {
        let mut walk = Walk::default();
        let Ok(start) = self.resolve(dir) else {
            return walk;
        };
        let Ok(meta) = fs::symlink_metadata(&start) else {
            return walk;
        };
        if !meta.file_type().is_dir() {
            return walk;
        }
        let dev = meta.dev();
        // Depth-first; each stack item is (directory, depth).
        let mut stack = vec![(start, 0usize)];
        while let Some((d, depth)) = stack.pop() {
            let rd = match fs::read_dir(&d) {
                Ok(rd) => rd,
                Err(e) => {
                    if e.kind() == io::ErrorKind::PermissionDenied {
                        walk.denied.push(self.host_path(&d));
                    }
                    continue;
                }
            };
            let mut names: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
            names.sort();
            let mut subdirs = Vec::new();
            for p in names {
                if walk.entries.len() >= limits.max_entries {
                    walk.truncated = true;
                    return walk;
                }
                let Ok(m) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if m.file_type().is_dir() && m.dev() == dev && depth + 1 < limits.max_depth {
                    subdirs.push(p.clone());
                }
                walk.entries.push(WalkEntry {
                    path: self.host_path(&p),
                    meta: m,
                });
            }
            // Reverse so the stack pops subdirectories in sorted order.
            for s in subdirs.into_iter().rev() {
                stack.push((s, depth + 1));
            }
        }
        walk
    }
}
