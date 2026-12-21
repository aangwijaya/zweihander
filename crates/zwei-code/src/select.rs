//! Walk rules without a filesystem: pick the files to scan from a listing.
//!
//! Shared by [`crate::walk`] (CLI) and the web build (M6W, ADR 0011), so a
//! repository scanned in the browser selects the same files as the CLI.
//! Everything here is pure: paths, sizes and ignore-file texts in memory.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};

/// Default maximum file size in bytes: 1 MiB.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Default maximum number of entries (files and directories): 300,000.
pub const DEFAULT_MAX_ENTRIES: u64 = 300_000;
/// Default maximum directory depth below the root: 64.
pub const DEFAULT_MAX_DEPTH: usize = 64;
/// First bytes inspected to classify a file as binary.
const BINARY_SNIFF_BYTES: usize = 8 * 1024;
/// A single line longer than this many characters marks a file as minified.
const MINIFIED_LINE_CHARS: usize = 1000;
/// Directories always skipped at any depth.
pub const PRUNED_DIRS: [&str; 5] = [".git", "node_modules", "vendor", "dist", "build"];

/// Options for [`select`] and [`crate::walk::walk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalkOpts {
    /// Files larger than this many bytes are skipped.
    pub max_file_bytes: u64,
    /// Stop the walk after this many entries and flag the limit.
    pub max_entries: u64,
    /// Entries deeper than this below the root are neither listed nor
    /// descended, and the limit is flagged.
    pub max_depth: usize,
}

impl Default for WalkOpts {
    fn default() -> Self {
        WalkOpts {
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_entries: DEFAULT_MAX_ENTRIES,
            max_depth: DEFAULT_MAX_DEPTH,
        }
    }
}

/// Files skipped, grouped by reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Skipped {
    /// A NUL byte within the first 8 KiB.
    pub binary: u64,
    /// Larger than [`WalkOpts::max_file_bytes`].
    pub too_large: u64,
    /// A line longer than 1000 characters.
    pub minified: u64,
    /// A symbolic link, to a file or a directory, or a file swapped between
    /// the walk and the open.
    pub symlink: u64,
    /// Another path to a file already listed (same `(dev, ino)`, a hard link).
    pub duplicate: u64,
    /// Metadata or content could not be read, including non-UTF-8 files.
    pub unreadable: u64,
}

impl Skipped {
    /// Total number of skipped files.
    pub fn total(&self) -> u64 {
        self.binary
            + self.too_large
            + self.minified
            + self.symlink
            + self.duplicate
            + self.unreadable
    }
}

/// One file in a listing, relative to the repo root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Path relative to the root, with `/` or the platform separator.
    pub path: PathBuf,
    /// Size in bytes.
    pub size: u64,
}

/// Files selected by [`select`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    /// Files to scan, relative to the root and sorted.
    pub files: Vec<PathBuf>,
    /// Files skipped, grouped by reason; [`select`] only knows `too_large`.
    pub skipped: Skipped,
}

/// Result of inspecting one file's bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    /// Valid UTF-8 with no NUL in the sniff window and no overly long line.
    Text(String),
    /// A NUL byte within the first 8 KiB.
    Binary,
    /// A line longer than 1000 characters.
    Minified,
    /// Not valid UTF-8.
    NotUtf8,
}

/// Selects the files to scan from a flat listing, with the same rules as the
/// filesystem walk and no filesystem access.
///
/// `ignores` holds `(dir, text)` pairs for the ignore files: `dir` is the
/// relative directory a `.gitignore` lives in (`""` for the repo root), and
/// a `.git/info/exclude` is passed with dir `<repo>/.git/info` (its patterns
/// apply from `<repo>`, so `.git/info` is the root and `lib/.git/info` a
/// nested checkout at `lib`, as in the CLI walk). An ignore file's patterns apply to paths under its
/// directory; nested files override shallower ones; a path under an ignored
/// directory is never re-included. The `.git`, `node_modules`, `vendor`,
/// `dist`, and `build` directories and nested git repositories (a directory
/// below the root containing a `.git` entry) are skipped at any depth below
/// the root, files larger than [`WalkOpts::max_file_bytes`] are skipped and
/// counted in [`Selection::skipped`], and entries deeper than
/// [`WalkOpts::max_depth`] are left out.
pub fn select(entries: &[Entry], ignores: &[(String, String)], opts: &WalkOpts) -> Selection {
    let ignores = compile_ignores(ignores);
    let nested = nested_repos(entries);
    let mut dirs = HashMap::new();
    let mut selection = Selection::default();
    for entry in entries {
        let path = entry.path.as_path();
        if is_directory_entry(path) {
            continue;
        }
        let components = path_components(path);
        if components.is_empty() {
            continue;
        }
        if components.len() > opts.max_depth {
            continue;
        }
        if components[..components.len() - 1]
            .iter()
            .any(|part| is_pruned_dir(part))
        {
            continue;
        }
        if skipped_by_ancestor(&ignores, &nested, &components, &mut dirs) {
            continue;
        }
        if matches_ignores(&ignores, path, false) == Some(true) {
            continue;
        }
        if entry.size > opts.max_file_bytes {
            selection.skipped.too_large += 1;
            continue;
        }
        selection.files.push(entry.path.clone());
    }
    selection.files.sort();
    selection
}

/// Classifies a file by its bytes: the same 8 KiB NUL sniff and 1000-char
/// line rule as the filesystem walk.
pub fn classify(bytes: &[u8]) -> Kind {
    if is_binary(bytes) {
        return Kind::Binary;
    }
    match std::str::from_utf8(bytes) {
        Err(_) => Kind::NotUtf8,
        Ok(text) if is_minified(text) => Kind::Minified,
        Ok(text) => Kind::Text(text.to_string()),
    }
}

/// First bytes inspected to classify a file as binary.
pub(crate) fn is_binary(bytes: &[u8]) -> bool {
    bytes[..bytes.len().min(BINARY_SNIFF_BYTES)].contains(&0)
}

/// True when any line is longer than [`MINIFIED_LINE_CHARS`] characters.
pub(crate) fn is_minified(content: &str) -> bool {
    content
        .lines()
        .any(|line| line.chars().count() > MINIFIED_LINE_CHARS)
}

/// True when `name` is a directory we always skip.
pub fn is_pruned_dir(name: &OsStr) -> bool {
    PRUNED_DIRS.iter().any(|dir| name == OsStr::new(dir))
}

/// Normal path components, ignoring `.` and any root.
fn path_components(path: &Path) -> Vec<&OsStr> {
    path.components()
        .filter_map(|component| match component {
            Component::Normal(part) => Some(part),
            _ => None,
        })
        .collect()
}

/// A trailing separator marks a directory entry in a listing; only files are
/// selected.
fn is_directory_entry(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    bytes.ends_with(b"/") || (cfg!(windows) && bytes.ends_with(b"\\"))
}

struct IgnoreFile {
    base: Vec<OsString>,
    exclude: bool,
    matcher: Gitignore,
}

fn compile_ignores(ignores: &[(String, String)]) -> Vec<IgnoreFile> {
    ignores
        .iter()
        .map(|(dir, text)| {
            let (base, exclude) = normalize_ignore_dir(dir);
            let matcher = build_matcher(&base, text);
            IgnoreFile {
                base: path_components(&base)
                    .into_iter()
                    .map(OsStr::to_os_string)
                    .collect(),
                exclude,
                matcher,
            }
        })
        .collect()
}

fn normalize_ignore_dir(dir: &str) -> (PathBuf, bool) {
    let trimmed = dir.strip_prefix("./").unwrap_or(dir);
    let trimmed = trimmed.trim_end_matches('/');
    let trimmed = if trimmed.ends_with(".git/info/exclude") {
        trimmed.trim_end_matches("/exclude")
    } else {
        trimmed
    };
    if trimmed == ".git/info" {
        return (PathBuf::new(), true);
    }
    if let Some(repo) = trimmed.strip_suffix("/.git/info") {
        return (PathBuf::from(repo), true);
    }
    if trimmed.is_empty() || trimmed == "." {
        return (PathBuf::new(), false);
    }
    let path = Path::new(trimmed);
    let base = if path.file_name() == Some(OsStr::new(".gitignore")) {
        path.parent().unwrap_or(Path::new(""))
    } else {
        path
    };
    let base = base.strip_prefix("./").unwrap_or(base);
    (base.to_path_buf(), false)
}

fn build_matcher(base: &Path, text: &str) -> Gitignore {
    let mut builder = GitignoreBuilder::new(base);
    for (index, raw) in text.lines().enumerate() {
        let line = if index == 0 {
            raw.trim_start_matches('\u{feff}')
        } else {
            raw
        };
        // Like git, an unparsable line is skipped; the rest still apply.
        let _ = builder.add_line(None, line);
    }
    builder.build().unwrap_or_else(|_| Gitignore::empty())
}

/// Directories below the root containing an entry named `.git` in the flat
/// listing, as the filesystem walk detects from a directory with a `.git`
/// entry.
fn nested_repos(entries: &[Entry]) -> HashSet<PathBuf> {
    let mut repos = HashSet::new();
    for entry in entries {
        let components = path_components(&entry.path);
        let Some(dot_git) = components
            .iter()
            .position(|part| *part == OsStr::new(".git"))
        else {
            continue;
        };
        if dot_git == 0 {
            continue;
        }
        let mut repo = PathBuf::new();
        for part in &components[..dot_git] {
            repo.push(part);
        }
        repos.insert(repo);
    }
    repos
}

/// True when an ancestor directory of `components` is ignored or belongs to
/// a nested repository. Nothing under an ignored directory can be re-included
/// by a negation. `dirs` caches the answer per directory, so each directory
/// is matched once per [`select`].
fn skipped_by_ancestor(
    ignores: &[IgnoreFile],
    nested: &HashSet<PathBuf>,
    components: &[&OsStr],
    dirs: &mut HashMap<PathBuf, bool>,
) -> bool {
    let mut dir = PathBuf::new();
    let mut skipped = false;
    for part in components.iter().take(components.len().saturating_sub(1)) {
        dir.push(part);
        skipped = match dirs.get(&dir) {
            Some(&known) => known,
            None => {
                let known = skipped
                    || nested.contains(&dir)
                    || matches_ignores(ignores, &dir, true) == Some(true);
                dirs.insert(dir.clone(), known);
                known
            }
        };
    }
    skipped
}

/// The deepest ignore file that matches `path` decides; `.gitignore` wins
/// over `.git/info/exclude` at the same directory. `Some(true)` means
/// ignored, `Some(false)` whitelisted, `None` no match.
fn matches_ignores(ignores: &[IgnoreFile], path: &Path, is_dir: bool) -> Option<bool> {
    let path_parts = path_components(path);
    let parent_parts = &path_parts[..path_parts.len().saturating_sub(1)];
    let mut best: Option<(usize, u8, bool)> = None;
    for ignore in ignores {
        let base_parts = &ignore.base;
        if base_parts.len() > parent_parts.len()
            || !base_parts
                .iter()
                .zip(parent_parts.iter())
                .all(|(a, b)| a == b)
        {
            continue;
        }
        let ignored = match ignore.matcher.matched(path, is_dir) {
            Match::Ignore(_) => true,
            Match::Whitelist(_) => false,
            Match::None => continue,
        };
        let rank = (base_parts.len(), u8::from(!ignore.exclude));
        if best.is_none_or(|(depth, kind, _)| rank >= (depth, kind)) {
            best = Some((rank.0, rank.1, ignored));
        }
    }
    best.map(|(_, _, ignored)| ignored)
}
