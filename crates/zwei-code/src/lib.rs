//! Area Code: scans an application repository for secrets and leaks.
//!
//! Runs as a regular user and rejects root, because the scanned repo is
//! untrusted. See `docs/SPEC.md`.
//!
//! The scan core, [`scan_files`], is pure: it takes file contents in memory
//! and never touches the filesystem, so the web build (M6W, ADR 0011) can call
//! it from WebAssembly. [`scan_codebase`] adds the filesystem side (root
//! check, walk, reading files, `.git`, and `.zweiignore`) behind the Cargo
//! feature `fs`, which is on by default.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use ignore::gitignore::{Gitignore, GitignoreBuilder};
use zwei_core::fingerprint::Matched;
use zwei_core::{
    Area, Category, Exposure, Finding, Location, REPORT_VERSION, Report, ScanEvent, Severity,
    Target,
};

use crate::rules::{Lang, Rule, RuleError, embedded_rules, ensure_unique_ids};

pub mod context;
pub mod dependencies;
pub mod dockerfile;
pub mod open_commands;
pub mod repo_checks;
pub mod rls;
pub mod rules;
pub mod sanitize;
pub mod secrets;
pub mod select;
mod service;
pub mod suppress;
#[cfg(feature = "fs")]
pub mod walk;
pub mod workflows;

/// `rule_id` of every [`ScanEvent::Progress`] from Area Code, which reports
/// progress per file rather than per Rule.
pub const FILE_PROGRESS_ID: &str = "code.file";

/// Rule id of the skipped notice for a nested git repository left out of the
/// walk.
pub const NESTED_GIT_REPOSITORY_ID: &str = "config.nested_git_repository";

const NESTED_GIT_REPOSITORY_EVIDENCE: &str = "nested git repository; scan it separately";

/// Fixed skip reason for a left-out open-command file larger than the walk
/// limit.
pub const TOO_LARGE_REASON: &str = "too large";
/// Fixed skip reason for a left-out open-command file that is not UTF-8.
pub const NOT_UTF8_REASON: &str = "not UTF-8";
/// Fixed skip reason for a left-out open-command file that could not be read.
pub const UNREADABLE_REASON: &str = "unreadable";

/// Options for [`scan_files`] and [`scan_codebase`].
#[derive(Debug, Clone, Default)]
pub struct ScanOpts {
    /// Run even when the effective uid is 0 (`--allow-root`).
    pub allow_root: bool,
    /// Language of Rule text in Findings.
    pub lang: Lang,
    /// Rules run in addition to [`embedded_rules`]. A Rule id that is already
    /// in use is an error.
    pub extra_rules: Vec<Rule>,
    /// Clock for the Report and scan events, in Unix seconds. `None` uses the
    /// system clock; `Some` is never mixed with it, so the web build can pass
    /// `Date.now()` without `SystemTime` on wasm32.
    pub clock: Option<fn() -> u64>,
    /// Limits for the file walk.
    #[cfg(feature = "fs")]
    pub walk: walk::WalkOpts,
}

/// Why a scan failed.
#[derive(Debug)]
pub enum ScanError {
    /// The effective uid is 0 and [`ScanOpts::allow_root`] is false.
    Root,
    /// A Rule failed to load, or two Rules share an id.
    Rules(RuleError),
    /// The repo root could not be walked.
    #[cfg(feature = "fs")]
    Walk(walk::WalkError),
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::Root => write!(
                f,
                "refusing to scan as root: the scanned repo is untrusted (use --allow-root to override)"
            ),
            ScanError::Rules(e) => write!(f, "rules: {e}"),
            #[cfg(feature = "fs")]
            ScanError::Walk(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ScanError {}

/// Locations where a secret is often assumed safe (scratch scripts, example
/// env files, test fixtures) and then committed with a real value. A secret
/// Finding in one of them is at least High.
pub const RISKY_SECRET_PATHS: &[&str] = &[
    "**/.env.example",
    "**/.env.sample",
    "**/.env.template",
    "**/test/**",
    "**/tests/**",
    "**/__tests__/**",
    "**/spec/**",
    "**/fixtures/**",
    "**/scratch/**",
    "**/playground/**",
    "**/sandbox/**",
    "**/tmp/**",
    "**/scratch.*",
    "**/try.*",
    "**/test.*",
    "**/*_test.*",
    "**/*.test.*",
    "**/*.spec.*",
    "**/*.ipynb",
];

/// Secret Rules whose severity stays as set in a risky location.
const LOW_IN_RISKY_PATHS: &[&str] = &["secrets.database_url_password_local"];

/// [`RISKY_SECRET_PATHS`] compiled once, one matcher per glob so the glob
/// that matched can be named.
fn risky_matchers() -> &'static [(&'static str, Gitignore)] {
    static MATCHERS: OnceLock<Vec<(&'static str, Gitignore)>> = OnceLock::new();
    MATCHERS.get_or_init(|| {
        RISKY_SECRET_PATHS
            .iter()
            .filter_map(|glob| {
                let mut builder = GitignoreBuilder::new("");
                builder.add_line(None, glob).ok()?;
                Some((*glob, builder.build().ok()?))
            })
            .collect()
    })
}

/// Raises every `secrets` Finding in a risky location to at least High and
/// notes the glob in its evidence. Runs before suppression.
fn raise_risky_secrets(found: &mut [Finding], path: &str) {
    if !found.iter().any(|f| f.category == Category::Secrets) {
        return;
    }
    let rel = Path::new(path);
    if rel.has_root() {
        return;
    }
    let Some(glob) = risky_matchers()
        .iter()
        .find(|(_, m)| m.matched_path_or_any_parents(rel, false).is_ignore())
        .map(|(g, _)| *g)
    else {
        return;
    };
    for f in found.iter_mut().filter(|f| f.category == Category::Secrets) {
        // A loopback database URL is Low by decision (#163): in a sample env
        // or a test file it is a local default, the very case this floor
        // would undo. The note is still added.
        if !LOW_IN_RISKY_PATHS.contains(&f.rule_id.as_str()) {
            f.severity = f.severity.max(Severity::High);
        }
        f.evidence
            .push(format!("location often assumed safe: {glob}"));
    }
}

/// Scans files held in memory and builds one [`Report`]. Pure: no filesystem
/// access.
///
/// `files` are `(path relative to the repo root, text)` pairs. `zweiignore`
/// is the content of the root `.zweiignore`, if any. Rules are
/// [`embedded_rules`] plus [`ScanOpts::extra_rules`]; a duplicate Rule id is
/// [`ScanError::Rules`]. Each file runs through [`secrets::scan_text`], then
/// [`suppress::apply`]; suppressed Findings go to [`Report::suppressed`].
///
/// When `target` is [`Target::Codebase`], its `files_scanned` is set to the
/// number of files given and its `coverage` is kept: only the caller knows
/// what it left out. Findings are sorted by severity (highest first),
/// then path, line, and column.
///
/// Events via `emit`: one [`ScanEvent::Started`] first, then per file one
/// [`ScanEvent::Progress`] followed by one [`ScanEvent::Finding`] per Finding
/// that is not suppressed, and one [`ScanEvent::Finished`] last.
///
/// Area Code scans per file, not per Rule, so the progress fields carry
/// files: `Started.total_rules` is the **number of files**, and each
/// `Progress` has `index` = the 1-based position of the file (so
/// `index / total_rules` is the ratio done once the file finishes),
/// `rule_id` = [`FILE_PROGRESS_ID`] (`"code.file"`), and `rule_name` = the
/// file's relative path.
pub fn scan_files(
    files: impl IntoIterator<Item = (String, String)>,
    target: Target,
    zweiignore: Option<&str>,
    opts: &ScanOpts,
    emit: &mut dyn FnMut(ScanEvent),
) -> Result<Report, ScanError> {
    scan_files_with(
        files,
        Vec::new(),
        Vec::new(),
        target,
        zweiignore,
        opts,
        emit,
    )
}

/// One of the two open-command files that the walk left out: `Ok(text)` when
/// it is readable UTF-8, `Err(reason)` when it cannot be read as a regular
/// UTF-8 file (the reason is a fixed phrase, never contents).
pub type LeftOut = (String, Result<String, &'static str>);

/// Target plus the explicit repo-root facts of a filesystem or browser scan.
pub(crate) struct ScanTarget {
    pub(crate) target: Target,
    pub(crate) is_git_root: Option<bool>,
    pub(crate) has_agent_history_trace: Option<bool>,
}

/// [`scan_files`] plus the open-command files that the walk left out and the
/// nested git repositories below the root, so their Findings are suppressed
/// and emitted like any other, before `Finished`. Left-out files and nested
/// repositories are not counted in `files_scanned`.
///
/// Every file text, left-out text, and `zweiignore` text has `\r\n` normalized
/// to `\n` before any Rule, check, or suppression sees it; a lone `\r` stays.
pub fn scan_files_with(
    files: impl IntoIterator<Item = (String, String)>,
    left_out: impl IntoIterator<Item = LeftOut>,
    nested_repos: impl IntoIterator<Item = PathBuf>,
    target: Target,
    zweiignore: Option<&str>,
    opts: &ScanOpts,
    emit: &mut dyn FnMut(ScanEvent),
) -> Result<Report, ScanError> {
    scan_files_with_facts(
        files,
        left_out,
        nested_repos,
        target,
        repo_checks::RepoRootFacts::default(),
        zweiignore,
        opts,
        emit,
    )
}

/// [`scan_files_with`] with explicit [`repo_checks::RepoRootFacts`] from a
/// filesystem or browser scan; `None` fields are inferred from `files`.
#[allow(clippy::too_many_arguments)]
pub fn scan_files_with_facts(
    files: impl IntoIterator<Item = (String, String)>,
    left_out: impl IntoIterator<Item = LeftOut>,
    nested_repos: impl IntoIterator<Item = PathBuf>,
    target: Target,
    facts: repo_checks::RepoRootFacts,
    zweiignore: Option<&str>,
    opts: &ScanOpts,
    emit: &mut dyn FnMut(ScanEvent),
) -> Result<Report, ScanError> {
    scan_files_with_dependency_facts(
        files,
        left_out,
        nested_repos,
        target,
        facts,
        dependencies::DependencyFacts::default(),
        zweiignore,
        opts,
        emit,
    )
}

/// [`scan_files_with_facts`] plus the names of files the walk or browser left
/// out and whether a walk limit was reached, for
/// [`dependencies::check_dependencies_with_facts`].
#[allow(clippy::too_many_arguments)]
pub fn scan_files_with_dependency_facts(
    files: impl IntoIterator<Item = (String, String)>,
    left_out: impl IntoIterator<Item = LeftOut>,
    nested_repos: impl IntoIterator<Item = PathBuf>,
    target: Target,
    facts: repo_checks::RepoRootFacts,
    dependency_facts: dependencies::DependencyFacts,
    zweiignore: Option<&str>,
    opts: &ScanOpts,
    emit: &mut dyn FnMut(ScanEvent),
) -> Result<Report, ScanError> {
    scan_files_with_repo_root(
        files,
        left_out,
        nested_repos,
        ScanTarget {
            target,
            is_git_root: facts.is_git_root,
            has_agent_history_trace: facts.has_agent_history_trace,
        },
        dependency_facts,
        zweiignore,
        opts,
        emit,
    )
}

/// [`scan_files_with`] with explicit repo-root facts from a filesystem scan.
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_files_with_repo_root(
    files: impl IntoIterator<Item = (String, String)>,
    left_out: impl IntoIterator<Item = LeftOut>,
    nested_repos: impl IntoIterator<Item = PathBuf>,
    scan_target: ScanTarget,
    mut dependency_facts: dependencies::DependencyFacts,
    zweiignore: Option<&str>,
    opts: &ScanOpts,
    emit: &mut dyn FnMut(ScanEvent),
) -> Result<Report, ScanError> {
    let ScanTarget {
        target,
        is_git_root,
        has_agent_history_trace,
    } = scan_target;
    let clock = || now(opts);
    let started_at = clock();
    let mut rules = embedded_rules().map_err(ScanError::Rules)?;
    rules.extend(opts.extra_rules.iter().cloned());
    ensure_unique_ids(&rules).map_err(ScanError::Rules)?;

    let files: Vec<(String, String)> = files
        .into_iter()
        .map(|(path, text)| (path, normalize_crlf(text)))
        .collect();
    let left_out: Vec<LeftOut> = left_out
        .into_iter()
        .map(|(path, read)| (path, read.map(normalize_crlf)))
        .collect();
    dependency_facts
        .left_out_paths
        .extend(left_out.iter().map(|(path, _)| path.clone()));
    let zweiignore = zweiignore.map(|text| normalize_crlf(text.to_string()));
    let zweiignore = zweiignore.as_deref();
    let nested_repos: Vec<PathBuf> = nested_repos.into_iter().collect();
    let target = match target {
        Target::Codebase {
            path,
            git_commit,
            coverage,
            ..
        } => Target::Codebase {
            path,
            git_commit,
            files_scanned: files.len(),
            coverage,
        },
        other => other,
    };
    let zwei_version = env!("CARGO_PKG_VERSION").to_string();

    emit(ScanEvent::Started {
        target: target.clone(),
        total_rules: files.len(),
        started_at,
        zwei_version: zwei_version.clone(),
    });

    let mut findings = Vec::new();
    let mut suppressed = Vec::new();
    for (index, (path, text)) in files.iter().enumerate() {
        emit(ScanEvent::Progress {
            index: index + 1,
            rule_id: FILE_PROGRESS_ID.to_string(),
            rule_name: path.clone(),
        });
        let mut found = secrets::scan_text(&rules, path, text, opts.lang);
        filter_dockerfile_user_root(&mut found, text);
        if found.is_empty() {
            continue;
        }
        raise_risky_secrets(&mut found, path);
        let (kept, dropped) = suppress::apply(
            found,
            |p: &str| (p == path).then(|| text.clone()),
            zweiignore,
        );
        for finding in &kept {
            emit(ScanEvent::Finding {
                finding: finding.clone(),
            });
        }
        findings.extend(kept);
        suppressed.extend(dropped);
    }

    let repo_found = repo_checks::check_gitignore_with_facts(
        &files,
        repo_checks::RepoRootFacts {
            is_git_root,
            has_agent_history_trace,
        },
        opts.lang,
    );
    if !repo_found.is_empty() {
        let gitignore = files
            .iter()
            .find(|(p, _)| p == ".gitignore")
            .map(|(_, t)| t.clone());
        let (kept, dropped) = suppress::apply(
            repo_found,
            |p: &str| {
                if p == ".gitignore" {
                    gitignore.clone()
                } else {
                    None
                }
            },
            zweiignore,
        );
        for finding in &kept {
            emit(ScanEvent::Finding {
                finding: finding.clone(),
            });
        }
        findings.extend(kept);
        suppressed.extend(dropped);
    }

    let open_found = open_commands::check_open_commands(&files, opts.lang);
    if !open_found.is_empty() {
        let (kept, dropped) = suppress::apply(
            open_found,
            |p: &str| files.iter().find(|(q, _)| q == p).map(|(_, t)| t.clone()),
            zweiignore,
        );
        for finding in &kept {
            emit(ScanEvent::Finding {
                finding: finding.clone(),
            });
        }
        findings.extend(kept);
        suppressed.extend(dropped);
    }

    let (workflow_found, workflow_dropped) = workflows::check_workflows_suppressed(
        &files,
        opts.lang,
        |p: &str| files.iter().find(|(q, _)| q == p).map(|(_, t)| t.clone()),
        zweiignore,
    );
    if !workflow_found.is_empty() || !workflow_dropped.is_empty() {
        for finding in &workflow_found {
            emit(ScanEvent::Finding {
                finding: finding.clone(),
            });
        }
        findings.extend(workflow_found);
        suppressed.extend(workflow_dropped);
    }

    let (dependency_found, dependency_dropped) = dependencies::check_dependencies_suppressed(
        &files,
        &dependency_facts,
        opts.lang,
        |p: &str| files.iter().find(|(q, _)| q == p).map(|(_, t)| t.clone()),
        zweiignore,
    );
    if !dependency_found.is_empty() || !dependency_dropped.is_empty() {
        for finding in &dependency_found {
            emit(ScanEvent::Finding {
                finding: finding.clone(),
            });
        }
        findings.extend(dependency_found);
        suppressed.extend(dependency_dropped);
    }

    let rls_found = rls::check_rls(&files, opts.lang);
    if !rls_found.is_empty() {
        let inline_texts: std::collections::HashMap<&str, &str> = files
            .iter()
            .filter(|(_, text)| text.contains("zwei-ignore:"))
            .map(|(path, text)| (path.as_str(), text.as_str()))
            .collect();
        let (kept, dropped) = suppress::apply(
            rls_found,
            |p: &str| inline_texts.get(p).map(|text| (*text).to_owned()),
            zweiignore,
        );
        for finding in &kept {
            emit(ScanEvent::Finding {
                finding: finding.clone(),
            });
        }
        findings.extend(kept);
        suppressed.extend(dropped);
    }

    let file_paths: HashSet<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
    let mut left_out_seen = HashSet::new();
    let mut left_found = Vec::new();
    for (path, read) in &left_out {
        if !open_commands::OPEN_COMMAND_PATHS.contains(&path.as_str())
            || file_paths.contains(path.as_str())
            || !left_out_seen.insert(path.as_str())
        {
            continue;
        }
        match read {
            Ok(text) => left_found.extend(open_commands::check_ignored_file(path, text, opts.lang)),
            Err(reason) => left_found.push(open_commands::skipped_file(path, reason, opts.lang)),
        }
    }
    if !left_found.is_empty() {
        let (kept, dropped) = suppress::apply(
            left_found,
            |p: &str| {
                left_out
                    .iter()
                    .find(|(q, _)| q == p)
                    .and_then(|(_, r)| r.as_ref().ok().cloned())
            },
            zweiignore,
        );
        for finding in &kept {
            emit(ScanEvent::Finding {
                finding: finding.clone(),
            });
        }
        findings.extend(kept);
        suppressed.extend(dropped);
    }

    let mut nested_seen = HashSet::new();
    let nested_found: Vec<Finding> = nested_repos
        .iter()
        .filter(|rel| nested_seen.insert(rel.as_path()))
        .map(|rel| nested_repository_finding(rel, opts.lang))
        .collect();
    if !nested_found.is_empty() {
        let (kept, dropped) = suppress::apply(nested_found, |_: &str| None, zweiignore);
        for finding in &kept {
            emit(ScanEvent::Finding {
                finding: finding.clone(),
            });
        }
        findings.extend(kept);
        suppressed.extend(dropped);
    }

    sort_findings(&mut findings);
    let finished_at = clock().max(started_at);
    emit(ScanEvent::Finished { finished_at });

    Ok(Report {
        version: REPORT_VERSION,
        zwei_version,
        targets: vec![target],
        started_at,
        finished_at,
        findings,
        attack_paths: Vec::new(),
        baseline_hidden: None,
        applied_context: Vec::new(),
        suppressed,
    })
}

/// Replaces every `\r\n` with `\n`; a lone `\r` stays.
fn normalize_crlf(text: String) -> String {
    if text.contains("\r\n") {
        text.replace("\r\n", "\n")
    } else {
        text
    }
}

/// Skipped notice for a nested git repository left out of the walk.
fn nested_repository_finding(rel: &Path, lang: Lang) -> Finding {
    let path = select::report_path(rel);
    let (title, description, remediation) = match lang {
        Lang::En => (
            "Nested git repository not scanned",
            "This folder has its own .git, so it is scanned separately and not as part of this repository.",
            format!("Scan it on its own: `zwei code {path}`."),
        ),
        Lang::Id => (
            "Repository git bersarang tidak dipindai",
            "Folder ini punya .git sendiri, jadi dipindai terpisah dan bukan bagian repo ini.",
            format!("Pindai terpisah: `zwei code {path}`."),
        ),
    };
    Finding::new(
        NESTED_GIT_REPOSITORY_ID,
        Area::Code,
        Category::Config,
        Severity::Info,
        Exposure::Repo,
        title,
    )
    .describe(description)
    .fix(&remediation)
    .place(Location {
        file: path.clone(),
        line: 1,
        column: 1,
        snippet: Vec::new(),
    })
    .matched(Matched::Plain(&path))
    .skipped(NESTED_GIT_REPOSITORY_EVIDENCE)
}

/// Keeps `config.dockerfile_user_root` only on the line of the last `USER` of
/// the last Dockerfile stage, when that value names root.
fn filter_dockerfile_user_root(found: &mut Vec<Finding>, text: &str) {
    const RULE_ID: &str = "config.dockerfile_user_root";
    if !found.iter().any(|f| f.rule_id == RULE_ID) {
        return;
    }
    let line = dockerfile::last_user(text)
        .filter(|user| dockerfile::is_root(&user.value))
        .map(|user| user.line);
    found.retain(|f| {
        f.rule_id != RULE_ID
            || line.is_some_and(|line| {
                f.location
                    .as_ref()
                    .is_some_and(|location| location.line == line)
            })
    });
}

/// Severity descending, then path, line, and column.
fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        let place = |f: &Finding| {
            f.location
                .as_ref()
                .map(|l| (l.file.clone(), l.line, l.column))
        };
        b.severity
            .cmp(&a.severity)
            .then_with(|| place(a).cmp(&place(b)))
    });
}

/// Unix seconds from [`ScanOpts::clock`], or the system clock when unset.
fn now(opts: &ScanOpts) -> u64 {
    match opts.clock {
        Some(clock) => clock(),
        None => system_now(),
    }
}

/// Unix seconds now; 0 if the clock is before 1970.
fn system_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The effective uid from the text of `/proc/self/status`: the second field
/// of the `Uid:` line (real, effective, saved, filesystem). `None` when the
/// line is missing or malformed.
pub fn euid_from_status(text: &str) -> Option<u32> {
    text.lines()
        .find_map(|line| line.strip_prefix("Uid:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// Rejects euid 0 with [`ScanError::Root`] unless `allow_root`. An unknown
/// euid (`None`, e.g. no `/proc`) counts as not root.
pub fn check_root(euid: Option<u32>, allow_root: bool) -> Result<(), ScanError> {
    if euid == Some(0) && !allow_root {
        return Err(ScanError::Root);
    }
    Ok(())
}

/// Relative `path` values in a `.gitmodules` file (git config format).
/// Lines that do not parse and paths that are not relative without `..`
/// are ignored.
pub fn gitmodules_paths(text: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let line = if index == 0 {
            raw.trim_start_matches('\u{feff}')
        } else {
            raw
        };
        let line = line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with('[')
        {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if !key.trim().eq_ignore_ascii_case("path") {
            continue;
        }
        let Some(value) = git_config_value(value) else {
            continue;
        };
        let mut normalized = PathBuf::new();
        let mut ok = true;
        for component in Path::new(&value).components() {
            match component {
                Component::Normal(part) => normalized.push(part),
                Component::CurDir => {}
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && !normalized.as_os_str().is_empty() {
            paths.push(normalized);
        }
    }
    paths
}

/// The value of one git config line: trimmed, unquoted when quoted, and
/// cut at an unquoted `#` or `;` comment.
fn git_config_value(raw: &str) -> Option<String> {
    let value = raw.trim_start();
    if value.is_empty() {
        return None;
    }
    if let Some(rest) = value.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    let escaped = chars.next()?;
                    match escaped {
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'b' => out.push('\u{8}'),
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                }
                '"' => {
                    closed = true;
                    break;
                }
                other => out.push(other),
            }
        }
        return closed.then_some(out);
    }
    let value: String = value
        .chars()
        .take_while(|c| *c != '#' && *c != ';')
        .collect();
    let value = value.trim_end();
    (!value.is_empty()).then(|| value.to_string())
}

#[cfg(feature = "fs")]
pub use fs::{git_commit, scan_codebase};

#[cfg(feature = "fs")]
mod fs {
    use std::path::Path;

    use zwei_core::{Report, ScanEvent, Target};

    use crate::walk::{self, read_file};
    use crate::{
        NOT_UTF8_REASON, ScanError, ScanOpts, ScanTarget, TOO_LARGE_REASON, check_root,
        euid_from_status, gitmodules_paths, scan_files_with_repo_root,
    };

    /// Maximum size of `.git/HEAD` and a loose ref file.
    const MAX_REF_BYTES: u64 = 4 * 1024;
    /// Maximum size of `.git/packed-refs`.
    const MAX_PACKED_REFS_BYTES: u64 = 32 * 1024 * 1024;
    /// Maximum size of `.zweiignore` and `.gitmodules`.
    const MAX_ZWEIIGNORE_BYTES: u64 = 1024 * 1024;

    /// Scans the repo at `root` and builds one [`Report`].
    ///
    /// Rejects euid 0 (read from `/proc/self/status`) unless
    /// [`ScanOpts::allow_root`]; without `/proc` the process counts as not
    /// root. Then [`walk::walk`] lists the files, [`walk::read_files`] reads
    /// them (files that are not UTF-8, or that changed or vanished since the
    /// walk, are not counted in `files_scanned` but as `unreadable` in the
    /// Coverage), `.git`, `.gitmodules`, and `.zweiignore` are read as data,
    /// and everything goes to [`scan_files`]. Nothing in the repo is executed.
    pub fn scan_codebase(
        root: &Path,
        opts: &ScanOpts,
        emit: &mut dyn FnMut(ScanEvent),
    ) -> Result<Report, ScanError> {
        check_root(current_euid(), opts.allow_root)?;

        // A path in the root `.gitmodules` is a tracked submodule and is
        // walked as today; a missing or unreadable `.gitmodules` means no
        // exceptions.
        let gitmodules = read_file(&root.join(".gitmodules"), MAX_ZWEIIGNORE_BYTES)
            .and_then(|b| String::from_utf8(b).ok());
        let tracked = gitmodules
            .as_deref()
            .map(gitmodules_paths)
            .unwrap_or_default();
        let mut walked =
            walk::walk_with_tracked(root, &opts.walk, &tracked).map_err(ScanError::Walk)?;
        let files = walk::read_files(root, &mut walked, opts.walk.max_file_bytes);
        let coverage = walked.coverage();
        let mut dependency_facts = crate::dependencies::DependencyFacts {
            left_out_paths: walked
                .missed
                .iter()
                .map(|(path, _)| crate::select::report_path(path))
                .collect(),
            limit_reached: walked.limit_reached || walked.depth_limit_reached,
        };
        if !dependency_facts.limit_reached {
            mark_present_lockfiles(root, &files, &mut dependency_facts.left_out_paths);
        }

        // The two files that run commands when opened must never look safe
        // when they could not be read: the walk leaves them out silently when
        // they are gitignored, not UTF-8, or oversized.
        // A file the repo gitignores is still checked out when it was
        // committed, so a readable one is checked like any other; one that
        // cannot be read safely is a skipped Finding, never "safe".
        let mut left_out: Vec<crate::LeftOut> = Vec::new();
        for special in crate::open_commands::OPEN_COMMAND_PATHS {
            if files.iter().any(|(p, _)| p == special) {
                continue;
            }
            if let Some(read) = left_out_file(root, special, opts.walk.max_file_bytes) {
                left_out.push((special.to_string(), read));
            }
        }

        let zweiignore = read_file(&root.join(".zweiignore"), MAX_ZWEIIGNORE_BYTES)
            .and_then(|b| String::from_utf8(b).ok());
        let target = Target::Codebase {
            path: root.display().to_string(),
            git_commit: git_commit(root),
            files_scanned: 0,
            coverage,
        };
        scan_files_with_repo_root(
            files,
            left_out,
            walked.nested_repos,
            ScanTarget {
                target,
                is_git_root: Some(root_is_git_repo(root)),
                has_agent_history_trace: Some(root_has_agent_history_trace(root)),
            },
            dependency_facts,
            zweiignore.as_deref(),
            opts,
            emit,
        )
    }

    /// Adds lockfile paths that exist in the folders above each scanned
    /// `package.json` but are absent from the readable files, for example a
    /// binary `bun.lockb`.
    fn mark_present_lockfiles(
        root: &Path,
        files: &[(String, String)],
        left_out_paths: &mut Vec<String>,
    ) {
        let mut seen: std::collections::HashSet<String> =
            files.iter().map(|(path, _)| path.clone()).collect();
        for (path, _) in files {
            if !crate::dependencies::is_package_json_path(path) {
                continue;
            }
            let mut directory = path.rfind(['/', '\\']).map_or("", |index| &path[..index]);
            loop {
                for name in crate::dependencies::LOCKFILE_NAMES {
                    let candidate = if directory.is_empty() {
                        name.to_string()
                    } else {
                        format!("{directory}/{name}")
                    };
                    if !seen.insert(candidate.clone()) {
                        continue;
                    }
                    if std::fs::symlink_metadata(root.join(&candidate))
                        .is_ok_and(|meta| meta.is_file() || meta.file_type().is_symlink())
                    {
                        left_out_paths.push(candidate);
                    }
                }
                if directory.is_empty() {
                    break;
                }
                directory = directory
                    .rfind(['/', '\\'])
                    .map_or("", |index| &directory[..index]);
            }
        }
    }

    /// True when `root` itself holds `.git` as a directory or a file (a
    /// worktree or submodule). A `.git` in a parent folder does not count,
    /// and `.git` is never followed or read here.
    fn root_is_git_repo(root: &Path) -> bool {
        std::fs::symlink_metadata(root.join(".git"))
            .map(|meta| meta.is_dir() || meta.is_file())
            .unwrap_or(false)
    }

    /// True when the root has an aider or SpecStory trace path, even when the
    /// walk skips the file (binary, minified, over 1 MiB, not UTF-8). Reads
    /// only the root directory names, never file contents or subfolders.
    fn root_has_agent_history_trace(root: &Path) -> bool {
        let Ok(entries) = std::fs::read_dir(root) else {
            return false;
        };
        entries.flatten().any(|entry| {
            let name = entry.file_name();
            if name
                .to_str()
                .is_some_and(crate::repo_checks::is_agent_history_trace)
            {
                return true;
            }
            name == std::ffi::OsStr::new(".specstory")
                && entry.file_type().is_ok_and(|kind| kind.is_dir())
        })
    }

    /// A repo-root open-command file that exists although the walk left it
    /// out. Its folder must be a real directory and the file a regular file:
    /// a symlink or FIFO is never followed, it is reported as unreadable.
    fn left_out_file(root: &Path, special: &str, max: u64) -> Option<Result<String, &'static str>> {
        let full = root.join(special);
        if let Some(parent) = Path::new(special).parent() {
            let dir = std::fs::symlink_metadata(root.join(parent)).ok()?;
            if !dir.is_dir() {
                return Some(Err("folder is not a regular directory"));
            }
        }
        let meta = std::fs::symlink_metadata(&full).ok()?;
        if !meta.is_file() {
            return Some(Err("not a regular file"));
        }
        if meta.len() > max {
            return Some(Err(TOO_LARGE_REASON));
        }
        Some(match read_file(&full, max) {
            Some(bytes) => String::from_utf8(bytes).map_err(|_| NOT_UTF8_REASON),
            None => Err("unreadable"),
        })
    }

    /// The commit at `HEAD` of the repo at `root`, read from `.git` as data:
    /// no git binary, no `gix`, no repo config, nothing executed.
    ///
    /// `ref: refs/…` resolves through the loose ref file, then
    /// `.git/packed-refs`; a detached `HEAD` is used as is. The result must be
    /// 40 or 64 hex characters. `None` otherwise, including when `.git` is
    /// missing, a symlink, or a file (a worktree).
    pub fn git_commit(root: &Path) -> Option<String> {
        let git = root.join(".git");
        if !std::fs::symlink_metadata(&git).ok()?.is_dir() {
            return None;
        }
        let head = read_text(&git.join("HEAD"), MAX_REF_BYTES)?;
        let head = head.trim();
        let Some(name) = head.strip_prefix("ref:") else {
            return object_id(head);
        };
        let name = name.trim();
        if !is_safe_ref(name) {
            return None;
        }
        if let Some(loose) = read_text(&git.join(name), MAX_REF_BYTES) {
            return object_id(loose.trim());
        }
        let packed = read_text(&git.join("packed-refs"), MAX_PACKED_REFS_BYTES)?;
        packed
            .lines()
            .filter(|line| !line.starts_with('#') && !line.starts_with('^'))
            .find_map(|line| {
                let (oid, refname) = line.split_once(' ')?;
                (refname.trim() == name).then(|| object_id(oid.trim()))?
            })
    }

    /// `refs/…` with plain components: no empty, `.`-leading, or `..`
    /// component, and only characters git allows in branch names that
    /// cannot escape `.git`.
    fn is_safe_ref(name: &str) -> bool {
        name.starts_with("refs/")
            && name.split('/').all(|part| {
                !part.is_empty()
                    && !part.starts_with('.')
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_.+@".contains(&b))
            })
    }

    /// A SHA-1 (40) or SHA-256 (64) object id in hex.
    fn object_id(s: &str) -> Option<String> {
        ((s.len() == 40 || s.len() == 64) && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| s.to_ascii_lowercase())
    }

    fn read_text(path: &Path, max: u64) -> Option<String> {
        String::from_utf8(read_file(path, max)?).ok()
    }

    /// Effective uid from `/proc/self/status`; `None` without `/proc`.
    fn current_euid() -> Option<u32> {
        let text = std::fs::read_to_string("/proc/self/status").ok()?;
        euid_from_status(&text)
    }
}
