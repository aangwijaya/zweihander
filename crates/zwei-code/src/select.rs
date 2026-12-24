//! Walk rules without a filesystem: pick the files to scan from a listing.
//!
//! Shared by [`crate::walk`] (CLI) and the web build (M6W, ADR 0011), so a
//! repository scanned in the browser selects the same files as the CLI,
//! including nested git repositories and the root open-command files the walk
//! leaves out. Everything here is pure: paths, sizes and ignore-file texts in
//! memory.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

use ignore::Match;
use ignore::gitignore::{Gitignore, GitignoreBuilder};
use zwei_core::SkippedFiles;

pub use crate::gitmodules_paths;
use crate::open_commands::OPEN_COMMAND_PATHS;

/// Default maximum file size in bytes: 1 MiB.
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Default maximum number of entries (files and directories): 300,000.
pub const DEFAULT_MAX_ENTRIES: u64 = 300_000;
/// Default maximum directory depth below the root: 64.
pub const DEFAULT_MAX_DEPTH: usize = 64;
/// First bytes inspected to classify a file as binary.
pub const BINARY_SNIFF_BYTES: usize = 8 * 1024;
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
    /// A symbolic link, to a file or a directory.
    pub symlink: u64,
    /// Another path to a file already listed (same `(dev, ino)`, a hard link).
    pub duplicate: u64,
    /// Metadata or content could not be read, including non-UTF-8 files,
    /// folders that could not be opened, and files swapped during the walk.
    pub unreadable: u64,
}

impl From<Skipped> for SkippedFiles {
    fn from(s: Skipped) -> SkippedFiles {
        SkippedFiles {
            binary: s.binary,
            minified: s.minified,
            symlink: s.symlink,
            too_large: s.too_large,
            unreadable: s.unreadable,
            duplicate: s.duplicate,
            archive: 0,
        }
    }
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

/// What [`select`] chose, skipped, and left out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selection {
    /// Files to scan, relative to the root and sorted.
    pub files: Vec<PathBuf>,
    /// Reachable directory entries (a path with a trailing separator, e.g. a
    /// folder the page could not list), relative to the root without the
    /// separator and sorted. Never selected as files.
    pub dirs: Vec<PathBuf>,
    /// Selected files over the size limit, with their sizes and sorted by path.
    pub too_large: Vec<Entry>,
    /// True when a file that is not ignored, pruned or nested lies below the
    /// depth limit.
    pub depth_limit: bool,
    /// Nested git repositories below the root that were left out, relative to
    /// the root and sorted.
    pub nested_repos: Vec<PathBuf>,
    /// Root open-command files the selection left out, with their sizes and
    /// sorted by path.
    pub left_out: Vec<Entry>,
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
/// directory is never re-included. `gitmodules` is the text of the root
/// `.gitmodules`, if any: a folder it lists is walked as today. A directory
/// entry (a trailing separator on the path) is matched against ignore rules as
/// a directory, skipped when pruned or ignored, and otherwise listed in
/// [`Selection::dirs`] without the separator. The `.git`, `node_modules`,
/// `vendor`, `dist`, and `build` directories are skipped at any depth below
/// the root, files larger than [`WalkOpts::max_file_bytes`] are skipped and
/// listed in [`Selection::too_large`], and entries deeper than
/// [`WalkOpts::max_depth`] are left out and set [`Selection::depth_limit`]
/// when a reachable file lies below it.
///
/// A folder below the root with an entry named `.git` (a file `sub/.git`,
/// a path below `sub/.git/`, or a directory entry `sub/.git/`) is a nested
/// git repository: nothing in it is selected and only the outermost eligible
/// folder is reported in [`Selection::nested_repos`]. A folder that is
/// ignored, pruned, or too deep is not reported, and `.git` at the root is
/// this repository itself. Root open-command files that are not selected are
/// returned in [`Selection::left_out`].
pub fn select(
    entries: &[Entry],
    ignores: &[(String, String)],
    gitmodules: Option<&str>,
    opts: &WalkOpts,
) -> Selection {
    let ignores = compile_ignores(ignores);
    let mut dirs = HashMap::new();
    let tracked: HashSet<PathBuf> = gitmodules
        .map(crate::gitmodules_paths)
        .unwrap_or_default()
        .into_iter()
        .collect();
    let nested_repos = find_nested_repos(entries, &ignores, &tracked, opts, &mut dirs);
    let nested_set: HashSet<PathBuf> = nested_repos.iter().cloned().collect();
    let mut selection = Selection {
        nested_repos,
        ..Selection::default()
    };
    let mut left_out_seen: HashSet<PathBuf> = HashSet::new();
    for entry in entries {
        let path = entry.path.as_path();
        let directory = is_directory_entry(path);
        let components = path_components(path);
        if components.is_empty() {
            continue;
        }
        let mut normalized = PathBuf::new();
        for part in &components {
            normalized.push(part);
        }
        let open_command = !directory && is_open_command_path(path);
        let pruned = if directory {
            components.iter().any(|part| is_pruned_dir(part))
        } else {
            components[..components.len() - 1]
                .iter()
                .any(|part| is_pruned_dir(part))
        };
        let nested = has_ancestor(&components, &nested_set);
        let ignore_path = if directory {
            normalized.as_path()
        } else {
            path
        };
        let ignored = !pruned
            && !nested
            && (ignored_by_ancestor(&ignores, &components, &mut dirs)
                || matches_ignores(&ignores, ignore_path, directory) == Some(true));
        let reachable = !pruned && !nested && !ignored;
        if reachable && components.len() > opts.max_depth {
            selection.depth_limit = true;
        }
        let selected = reachable && components.len() <= opts.max_depth;
        if selected {
            if directory {
                selection.dirs.push(normalized);
                continue;
            }
            if entry.size > opts.max_file_bytes {
                selection.too_large.push(entry.clone());
                if open_command && left_out_seen.insert(entry.path.clone()) {
                    selection.left_out.push(entry.clone());
                }
            } else {
                selection.files.push(entry.path.clone());
                if open_command {
                    left_out_seen.insert(entry.path.clone());
                }
            }
            continue;
        }
        if open_command && left_out_seen.insert(entry.path.clone()) {
            selection.left_out.push(entry.clone());
        }
    }
    selection.files.sort();
    selection.dirs.sort();
    selection.too_large.sort_by(|a, b| a.path.cmp(&b.path));
    selection.left_out.sort_by(|a, b| a.path.cmp(&b.path));
    selection
}

/// True when `path` is one of the two root open-command files.
fn is_open_command_path(path: &Path) -> bool {
    OPEN_COMMAND_PATHS
        .iter()
        .any(|special| Path::new(special) == path)
}

/// Finds nested git repositories in a flat listing: a folder below the root
/// with an entry named `.git`, excluding tracked submodules and folders that
/// are pruned, too deep, or ignored. Only the outermost is kept.
fn find_nested_repos(
    entries: &[Entry],
    ignores: &[IgnoreFile],
    tracked: &HashSet<PathBuf>,
    opts: &WalkOpts,
    dirs: &mut HashMap<PathBuf, bool>,
) -> Vec<PathBuf> {
    let mut candidates: BTreeSet<PathBuf> = BTreeSet::new();
    for entry in entries {
        let components = path_components(&entry.path);
        let Some(git_index) = components
            .iter()
            .position(|part| *part == OsStr::new(".git"))
        else {
            continue;
        };
        if git_index == 0 || git_index > opts.max_depth {
            continue;
        }
        if components[..git_index]
            .iter()
            .any(|part| is_pruned_dir(part))
        {
            continue;
        }
        let mut folder = PathBuf::new();
        for part in &components[..git_index] {
            folder.push(part);
        }
        candidates.insert(folder);
    }
    let mut candidates: Vec<(usize, PathBuf)> = candidates
        .into_iter()
        .map(|path| (path_components(&path).len(), path))
        .collect();
    candidates.sort_by(|(da, a), (db, b)| da.cmp(db).then_with(|| a.cmp(b)));
    let mut reported: Vec<PathBuf> = Vec::new();
    let mut reported_set: HashSet<PathBuf> = HashSet::new();
    for (_, folder) in candidates {
        if tracked.contains(&folder) {
            continue;
        }
        let components = path_components(&folder);
        if has_ancestor(&components, &reported_set) {
            continue;
        }
        if ignored_by_ancestor(ignores, &components, dirs) {
            continue;
        }
        let mut path = PathBuf::new();
        for part in &components {
            path.push(part);
        }
        if matches_ignores(ignores, &path, true) == Some(true) {
            continue;
        }
        reported_set.insert(folder.clone());
        reported.push(folder);
    }
    reported.sort();
    reported
}

/// True when `path` or one of its ancestors is in `dirs`.
fn has_ancestor(components: &[&OsStr], dirs: &HashSet<PathBuf>) -> bool {
    let mut prefix = PathBuf::new();
    for part in components {
        prefix.push(part);
        if dirs.contains(&prefix) {
            return true;
        }
    }
    false
}

/// A path as Reports, Rules, suppressions and Fingerprints use it: with `/` on
/// every platform.
pub(crate) fn report_path(path: &Path) -> String {
    with_slashes(&path.to_string_lossy(), std::path::MAIN_SEPARATOR)
}

fn with_slashes(path: &str, separator: char) -> String {
    if separator == '/' {
        // On Unix a backslash is an ordinary character of a name.
        path.to_string()
    } else {
        path.replace(separator, "/")
    }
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
pub fn is_binary(bytes: &[u8]) -> bool {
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

/// A trailing separator marks a directory entry in a listing.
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

/// True when an ancestor directory of `components` is ignored. Nothing under
/// an ignored directory can be re-included by a negation. `dirs` caches the
/// answer per directory, so each directory is matched once per [`select`].
fn ignored_by_ancestor(
    ignores: &[IgnoreFile],
    components: &[&OsStr],
    dirs: &mut HashMap<PathBuf, bool>,
) -> bool {
    let mut dir = PathBuf::new();
    let mut ignored = false;
    for part in components.iter().take(components.len().saturating_sub(1)) {
        dir.push(part);
        ignored = match dirs.get(&dir) {
            Some(&known) => known,
            None => {
                let known = ignored || matches_ignores(ignores, &dir, true) == Some(true);
                dirs.insert(dir.clone(), known);
                known
            }
        };
    }
    ignored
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
