//! Repo checks: Rules about what is missing from a repo, which a regex over
//! one file cannot express. They are pure (file contents in, Findings out),
//! so they also run in builds without the `fs` feature.
//!
//! Source of the Coding Agent history file names: aider,
//! <https://aider.chat/docs/config/options.html>; SpecStory,
//! <https://docs.specstory.com/integrations/terminal-coding-agents>.

use ignore::gitignore::{Gitignore, GitignoreBuilder};
use zwei_core::fingerprint::Matched;
use zwei_core::{Area, Category, Exposure, Finding, Location, Severity};

use crate::rules::Lang;

/// Rule id: `.gitignore` does not ignore `.env`, `.env.local` or
/// `.env.production`.
pub const GITIGNORE_ENV_ID: &str = "ai_leak.gitignore_env";
/// Rule id: `.gitignore` does not ignore Coding Agent history files.
pub const GITIGNORE_AGENT_HISTORY_ID: &str = "ai_leak.gitignore_agent_history";
/// Ids of the Rules in this module.
pub const GITIGNORE_RULE_IDS: [&str; 2] = [GITIGNORE_ENV_ID, GITIGNORE_AGENT_HISTORY_ID];

/// Env files that must be ignored. `.env.example` may be committed.
const ENV_PATHS: [&str; 3] = [".env", ".env.local", ".env.production"];
/// History files that must be ignored (aider).
const HISTORY_FILES: [&str; 2] = [".aider.chat.history.md", ".aider.input.history"];
/// History directory that must be ignored (SpecStory).
const HISTORY_DIR: &str = ".specstory/history";

const ASSUMPTION: &str = "repo is public";
const CWE: &str = "CWE-538";

struct Texts {
    title: (&'static str, &'static str),
    description: (&'static str, &'static str),
    remediation: (&'static str, &'static str),
}

const ENV_TEXTS: Texts = Texts {
    title: (
        ".gitignore does not exclude .env files",
        ".gitignore tidak mengecualikan file .env",
    ),
    description: (
        "Env files usually hold secrets. Without an ignore rule they get committed and leak with the repo.",
        "File env biasanya berisi secret. Tanpa aturan ignore, file itu ikut ter-commit dan bocor bersama repo.",
    ),
    remediation: (
        "Add these lines to .gitignore: `.env*` and `!.env.example`.",
        "Tambahkan baris ini ke .gitignore: `.env*` dan `!.env.example`.",
    ),
};

const HISTORY_TEXTS: Texts = Texts {
    title: (
        ".gitignore does not exclude Coding Agent history files",
        ".gitignore tidak mengecualikan file riwayat Coding Agent",
    ),
    description: (
        "Coding Agent history files hold prompts and command output that can contain secrets.",
        "File riwayat Coding Agent berisi prompt dan keluaran perintah yang bisa memuat secret.",
    ),
    remediation: (
        "Add these lines to .gitignore: `.aider*` and `.specstory/`.",
        "Tambahkan baris ini ke .gitignore: `.aider*` dan `.specstory/`.",
    ),
};

fn pick(pair: (&'static str, &'static str), lang: Lang) -> &'static str {
    match lang {
        Lang::En => pair.0,
        Lang::Id => pair.1,
    }
}

/// Facts about the scanned root that the readable file list cannot always
/// show: a `.git` folder the walk prunes, or a trace path the walk skips.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RepoRootFacts {
    /// Whether the root is a git repository root; `None` infers it from
    /// `files` (a `.git` entry or a root `.gitignore`).
    pub is_git_root: Option<bool>,
    /// Whether the root has an aider or SpecStory trace path; `None` infers
    /// it from `files`.
    pub has_agent_history_trace: Option<bool>,
}

/// True when `path` (relative to the repo root) is a trace of aider or
/// SpecStory: it starts with `.aider` or `.specstory/`.
pub fn is_agent_history_trace(path: &str) -> bool {
    path.starts_with(".aider") || path.starts_with(".specstory/")
}

/// True when the pure input itself looks like the root of a git repository.
/// A browser cannot always see `.git`, so there a root `.gitignore` also
/// counts as a repo root. A `.git` entry below the root does not count.
fn input_is_git_root(files: &[(String, String)]) -> bool {
    files
        .iter()
        .any(|(path, _)| path == ".git" || path == ".gitignore" || path.starts_with(".git/"))
}

/// True when the repo has a trace of aider or SpecStory: a root path that
/// starts with `.aider` or `.specstory/`.
fn has_agent_history_trace(files: &[(String, String)]) -> bool {
    files.iter().any(|(path, _)| is_agent_history_trace(path))
}

/// Checks the root `.gitignore` in `files` (`(path relative to the repo
/// root, text)`; only the exact path `.gitignore` counts, not one in a
/// subfolder) for the pure/web input.
///
/// The checks only run when the input looks like the root of a git
/// repository: it has a `.git` entry or a root `.gitignore`. Returns one
/// Finding for [`GITIGNORE_ENV_ID`] when any of `.env`, `.env.local` or
/// `.env.production` is not ignored, and one for
/// [`GITIGNORE_AGENT_HISTORY_ID`] when any aider history file or
/// `.specstory/history` is not ignored. The history Finding fails (Medium)
/// only when the root has a trace of aider or SpecStory; without a trace its
/// status is `info`. Without a root `.gitignore` both carry no [`Location`].
/// Negation patterns are honoured.
pub fn check_gitignore(files: &[(String, String)], lang: Lang) -> Vec<Finding> {
    check_gitignore_with_facts(files, RepoRootFacts::default(), lang)
}

/// [`check_gitignore`] with an explicit `is_git_root` fact, for a filesystem
/// scan that can check whether the scanned folder itself holds `.git`.
pub fn check_gitignore_in_root(
    files: &[(String, String)],
    is_git_root: bool,
    lang: Lang,
) -> Vec<Finding> {
    check_gitignore_with_facts(
        files,
        RepoRootFacts {
            is_git_root: Some(is_git_root),
            ..RepoRootFacts::default()
        },
        lang,
    )
}

/// [`check_gitignore`] with explicit root facts from a filesystem walk or a
/// browser scan, which can see a pruned `.git` folder or a skipped trace path
/// that never reaches `files`. `None` fields are inferred from `files`.
pub fn check_gitignore_with_facts(
    files: &[(String, String)],
    facts: RepoRootFacts,
    lang: Lang,
) -> Vec<Finding> {
    let is_git_root = facts
        .is_git_root
        .unwrap_or_else(|| input_is_git_root(files));
    if !is_git_root {
        return Vec::new();
    }
    let text = files
        .iter()
        .find(|(path, _)| path == ".gitignore")
        .map(|(_, text)| text.as_str());
    let matcher = text.map(build_matcher);
    let ignored = |path: &str, is_dir: bool| {
        matcher
            .as_ref()
            .is_some_and(|m| m.matched_path_or_any_parents(path, is_dir).is_ignore())
    };

    let env_missing: Vec<&str> = ENV_PATHS
        .iter()
        .copied()
        .filter(|p| !ignored(p, false))
        .collect();
    let mut history_missing: Vec<&str> = HISTORY_FILES
        .iter()
        .copied()
        .filter(|p| !ignored(p, false))
        .collect();
    if !ignored(HISTORY_DIR, true) {
        history_missing.push(HISTORY_DIR);
    }
    let trace = facts.has_agent_history_trace.unwrap_or(false) || has_agent_history_trace(files);

    let mut out = Vec::new();
    if !env_missing.is_empty() {
        let line = text.map(|t| marker_line(t, GITIGNORE_ENV_ID));
        out.push(finding(
            GITIGNORE_ENV_ID,
            &ENV_TEXTS,
            &env_missing,
            line,
            lang,
            true,
        ));
    }
    if !history_missing.is_empty() {
        let line = text.map(|t| marker_line(t, GITIGNORE_AGENT_HISTORY_ID));
        out.push(finding(
            GITIGNORE_AGENT_HISTORY_ID,
            &HISTORY_TEXTS,
            &history_missing,
            line,
            lang,
            trace,
        ));
    }
    out
}

fn build_matcher(text: &str) -> Gitignore {
    let mut builder = GitignoreBuilder::new("");
    for line in text.lines() {
        // A line that does not parse is skipped, as git does.
        let _ = builder.add_line(None, line);
    }
    builder.build().unwrap_or_else(|_| Gitignore::empty())
}

/// The Finding points at the line of a `zwei-ignore: <id>` comment when the
/// `.gitignore` has one, so inline suppression works on any line; otherwise
/// at line 1.
fn marker_line(text: &str, id: &str) -> u32 {
    let marker = format!("zwei-ignore: {id}");
    text.lines()
        .position(|l| l.contains(&marker))
        .and_then(|i| u32::try_from(i + 1).ok())
        .unwrap_or(1)
}

fn finding(
    id: &str,
    texts: &Texts,
    missing: &[&str],
    line: Option<u32>,
    lang: Lang,
    failing: bool,
) -> Finding {
    let mut b = Finding::new(
        id,
        Area::Code,
        Category::AiLeak,
        Severity::Medium,
        Exposure::Internet,
        pick(texts.title, lang),
    )
    .describe(pick(texts.description, lang))
    .fix(pick(texts.remediation, lang))
    .confidence(zwei_core::Confidence::High)
    .assume(ASSUMPTION)
    .cwe(CWE)
    .matched(Matched::Plain(&missing.join(",")));
    for path in missing {
        b = b.evidence(&format!("{path} not ignored"));
    }
    if let Some(line) = line {
        b = b.place(Location {
            file: ".gitignore".to_string(),
            line,
            column: 1,
            snippet: Vec::new(),
        });
    } else {
        b = b.evidence(".gitignore missing");
    }
    if failing { b.fail() } else { b.info() }
}
