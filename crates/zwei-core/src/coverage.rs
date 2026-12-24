//! Coverage: which files a Code scan checked and which it missed.
//!
//! The Report always says when a scan did not see everything (`docs/SPEC.md`,
//! principle 6). Coverage never changes Findings, Fingerprints or exit codes.

use serde::{Deserialize, Serialize};

use crate::Lang;

/// Most missed files listed in one [`Coverage`]; the counts hold them all.
pub const MAX_MISSED: usize = 20;

/// [`MissedFile::reason`]: metadata or content could not be read.
pub const UNREADABLE: &str = "unreadable";
/// [`MissedFile::reason`]: the content or the name is not UTF-8.
pub const NOT_UTF8: &str = "not UTF-8";
/// [`MissedFile::reason`]: a text file over the size limit.
pub const TOO_LARGE: &str = "larger than 1 MiB";
/// [`MissedFile::reason`]: a hard-link name over the limit of 100.
pub const TOO_MANY_NAMES: &str = "over 100 names for one file";
/// [`MissedFile::reason`]: an archive entry that could not be read.
pub const ARCHIVE_UNREADABLE: &str = "unreadable in the archive";
/// [`MissedFile::reason`]: an archive entry hidden by another with the same name.
pub const ARCHIVE_DUPLICATE_NAME: &str = "another entry has the same name";

/// Whether a Code scan checked all text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CoverageState {
    /// No text was missed.
    Complete,
    /// Some text was missed.
    Partial,
    /// The Report does not record it, e.g. a Report of version 1.
    #[default]
    Unknown,
}

/// Number of files that were not checked, per reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SkippedFiles {
    /// A NUL byte within the first 8 KiB, at any size.
    pub binary: u64,
    /// A line longer than 1000 characters.
    pub minified: u64,
    /// A symbolic link; never followed.
    pub symlink: u64,
    /// A text file over 1 MiB.
    pub too_large: u64,
    /// A file or folder that could not be read, or a file that is not UTF-8.
    pub unreadable: u64,
    /// Hard-link names over the limit of 100 for one file.
    pub duplicate: u64,
    /// Archive entries that could not be read (web version only).
    pub archive: u64,
}

/// One file or folder that made a scan Partial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissedFile {
    /// Relative to the repo root.
    pub path: String,
    /// A fixed phrase, never file contents.
    pub reason: String,
}

impl MissedFile {
    /// The reason in `lang`. A phrase this version does not know (from a
    /// Report file) comes back as is, so callers must escape the result.
    pub fn reason_text(&self, lang: Lang) -> &str {
        match (lang, self.reason.as_str()) {
            (Lang::Id, UNREADABLE) => "tidak bisa dibaca",
            (Lang::Id, NOT_UTF8) => "bukan UTF-8",
            (Lang::Id, TOO_LARGE) => "lebih dari 1 MiB",
            (Lang::Id, TOO_MANY_NAMES) => "lebih dari 100 nama untuk satu file",
            (Lang::Id, ARCHIVE_UNREADABLE) => "tidak bisa dibaca di dalam arsip",
            (Lang::Id, ARCHIVE_DUPLICATE_NAME) => "entri lain memiliki nama yang sama",
            (_, reason) => reason,
        }
    }
}

/// What a Code scan checked and what it missed.
///
/// The default is [`CoverageState::Unknown`] with nothing counted.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Coverage {
    pub state: CoverageState,
    pub skipped: SkippedFiles,
    /// The walk stopped at the limit on the number of entries.
    pub entry_limit: bool,
    /// Entries below the depth limit were left out.
    pub depth_limit: bool,
    /// At most [`MAX_MISSED`] files that made the scan Partial, by path.
    pub missed: Vec<MissedFile>,
}

impl Coverage {
    /// Coverage of a finished scan. The only place that decides the state:
    /// Partial when text was missed or a limit was reached, else Complete.
    /// `missed` is sorted by path and cut to [`MAX_MISSED`].
    pub fn new(
        skipped: SkippedFiles,
        entry_limit: bool,
        depth_limit: bool,
        mut missed: Vec<MissedFile>,
    ) -> Coverage {
        let partial = skipped.too_large > 0
            || skipped.unreadable > 0
            || skipped.duplicate > 0
            || skipped.archive > 0
            || entry_limit
            || depth_limit;
        missed.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.reason.cmp(&b.reason)));
        missed.truncate(MAX_MISSED);
        Coverage {
            state: if partial {
                CoverageState::Partial
            } else {
                CoverageState::Complete
            },
            skipped,
            entry_limit,
            depth_limit,
            missed,
        }
    }

    /// The state and everything that was not checked, e.g. `partial (2
    /// larger than 1 MiB, depth limit reached, 1 binary)`. Shared by text,
    /// Markdown and the TUI. State names are fixed terms (GLOSSARY.md).
    pub fn describe(&self, lang: Lang) -> String {
        let state = match self.state {
            CoverageState::Complete => "complete",
            CoverageState::Partial => "partial",
            CoverageState::Unknown => "unknown",
        };
        let s = &self.skipped;
        let count = |n: u64, en: &str, id: &str| {
            let label = if lang == Lang::En { en } else { id };
            (n > 0).then(|| format!("{n} {label}"))
        };
        let limit = |reached: bool, en: &str, id: &str| {
            let label = if lang == Lang::En { en } else { id };
            reached.then(|| label.to_string())
        };
        // What makes a scan Partial comes first.
        let parts: Vec<String> = [
            count(s.too_large, "larger than 1 MiB", "lebih dari 1 MiB"),
            count(
                s.unreadable,
                "unreadable or not UTF-8",
                "tidak bisa dibaca atau bukan UTF-8",
            ),
            count(
                s.duplicate,
                "over 100 names for one file",
                "lebih dari 100 nama untuk satu file",
            ),
            count(
                s.archive,
                "unreadable in the archive",
                "tidak bisa dibaca di dalam arsip",
            ),
            limit(
                self.entry_limit,
                "entry limit reached",
                "batas entri tercapai",
            ),
            limit(
                self.depth_limit,
                "depth limit reached",
                "batas kedalaman tercapai",
            ),
            count(s.binary, "binary", "biner"),
            count(s.minified, "minified", "minified"),
            count(s.symlink, "symlink", "symlink"),
        ]
        .into_iter()
        .flatten()
        .collect();
        if parts.is_empty() {
            state.to_string()
        } else {
            format!("{state} ({})", parts.join(", "))
        }
    }
}

/// Label in front of a [`MissedFile`].
pub fn not_checked(lang: Lang) -> &'static str {
    match lang {
        Lang::En => "not checked",
        Lang::Id => "tidak diperiksa",
    }
}
