//! Repo runs commands when opened: hooks in the repo's `.claude/settings.json`
//! and VS Code tasks in `.vscode/tasks.json` that run on `folderOpen`.
//!
//! Only the two files at the repo root count. Evidence names the file, the
//! event or task label, and the index; it never carries a command's text or
//! an http hook's URL (only its host). Unreadable or invalid JSON is a
//! `skipped` Finding, never "safe".
//!
//! Sources: Claude Code hooks, https://code.claude.com/docs/en/hooks
//! (`hooks.<Event>[]`, each entry `{ "type": "command"|"http", "command",
//! "args", "url" }`); VS Code tasks,
//! https://code.visualstudio.com/docs/debugtest/tasks and
//! https://code.visualstudio.com/docs/editing/workspaces/workspace-trust
//! (`runOptions.runOn: "folderOpen"`, platform overrides `linux`/`osx`/
//! `windows`; `task.allowAutomaticTasks` defaults to `off`).

use serde_json::Value;
use zwei_core::fingerprint::Matched;
use zwei_core::{Area, Category, Exposure, Finding, FindingBuilder, Location, Severity};

use crate::rules::Lang;

/// Rule id: a hook or task runs a command when the repo is opened (inventory).
pub const OPEN_COMMAND_ID: &str = "ai_leak.repo_open_command";
/// Rule id: that command reaches the network (a downloader, or an http hook).
pub const OPEN_NETWORK_ID: &str = "ai_leak.repo_open_network";
/// Rule id: that command downloads code and runs it.
pub const OPEN_DOWNLOAD_RUN_ID: &str = "ai_leak.repo_open_download_run";
/// Ids of the Rules in this module.
pub const OPEN_COMMAND_RULE_IDS: [&str; 3] =
    [OPEN_COMMAND_ID, OPEN_NETWORK_ID, OPEN_DOWNLOAD_RUN_ID];

const CLAUDE_SETTINGS: &str = ".claude/settings.json";
const VSCODE_TASKS: &str = ".vscode/tasks.json";

/// The two files this check reads, at the repo root only.
pub const OPEN_COMMAND_PATHS: [&str; 2] = [CLAUDE_SETTINGS, VSCODE_TASKS];

struct Def {
    id: &'static str,
    severity: Severity,
    cwe: &'static str,
    title: (&'static str, &'static str),
    description: (&'static str, &'static str),
    remediation: (&'static str, &'static str),
}

/// VS Code and Claude Code both ask before running a repo command; the note is
/// part of every remediation.
const TRUST_NOTE: (&str, &str) = (
    "VS Code asks before running an automatic task (task.allowAutomaticTasks defaults to off) and never runs one in an untrusted workspace; Claude Code shows a trust prompt for a new project.",
    "VS Code bertanya dulu sebelum menjalankan task otomatis (task.allowAutomaticTasks bawaan off) dan tidak pernah menjalankannya di workspace yang belum dipercaya; Claude Code menampilkan prompt kepercayaan untuk proyek baru.",
);

const OPEN_COMMAND: Def = Def {
    id: OPEN_COMMAND_ID,
    severity: Severity::Info,
    cwe: "CWE-829",
    title: (
        "Repo runs a command when opened",
        "Repo menjalankan perintah saat dibuka",
    ),
    description: (
        "A hook or task in the repo runs a command on a developer's machine when they open the project. Only the event or task label and its index are listed.",
        "Hook atau task di repo menjalankan perintah di mesin developer saat proyek dibuka. Yang didaftar hanya label event atau task beserta indeksnya.",
    ),
    remediation: (
        "Review every hook and task before opening the project.",
        "Tinjau setiap hook dan task sebelum membuka proyek.",
    ),
};

const OPEN_NETWORK: Def = Def {
    id: OPEN_NETWORK_ID,
    severity: Severity::Medium,
    cwe: "CWE-829",
    title: (
        "Repo-opened command reaches the network",
        "Perintah saat repo dibuka mengakses jaringan",
    ),
    description: (
        "The command downloads with curl or wget, or a hook posts to a remote host, each time the project is opened.",
        "Perintah mengunduh dengan curl atau wget, atau hook mengirim data ke host jauh, setiap kali proyek dibuka.",
    ),
    remediation: (
        "Keep only hooks and tasks you wrote or reviewed, and point any network call at a host you control.",
        "Pertahankan hanya hook dan task yang Anda tulis atau tinjau, dan arahkan panggilan jaringan ke host yang Anda kendalikan.",
    ),
};

const OPEN_DOWNLOAD_RUN: Def = Def {
    id: OPEN_DOWNLOAD_RUN_ID,
    severity: Severity::High,
    cwe: "CWE-506",
    title: (
        "Repo-opened command downloads and runs code",
        "Perintah saat repo dibuka mengunduh lalu menjalankan kode",
    ),
    description: (
        "The command runs whatever the remote server returns, without a check, each time the project is opened.",
        "Perintah menjalankan apa pun yang dikirim server jauh, tanpa pemeriksaan, setiap kali proyek dibuka.",
    ),
    remediation: (
        "Download the script once, review it, pin its checksum, and run the local copy.",
        "Unduh skrip sekali, tinjau, patok checksum-nya, lalu jalankan salinan lokal.",
    ),
};

fn pick(pair: (&'static str, &'static str), lang: Lang) -> &'static str {
    match lang {
        Lang::En => pair.0,
        Lang::Id => pair.1,
    }
}

/// Checks `.claude/settings.json` and `.vscode/tasks.json` at the repo root in
/// `files` (`(path relative to the repo root, text)`; only the exact paths
/// count, not a copy in a subfolder).
///
/// One [`OPEN_COMMAND_ID`] `info` Finding per hook or folder-open task, plus an
/// [`OPEN_NETWORK_ID`] Finding when the command runs a downloader or the hook
/// is `type: "http"`, and an [`OPEN_DOWNLOAD_RUN_ID`] Finding when it downloads
/// and runs. A file that is present but not valid JSON gives one `skipped`
/// Finding.
pub fn check_open_commands(files: &[(String, String)], lang: Lang) -> Vec<Finding> {
    let mut out = Vec::new();
    for (path, text) in files {
        match path.as_str() {
            CLAUDE_SETTINGS => out.extend(check_claude(text, lang)),
            VSCODE_TASKS => out.extend(check_vscode(text, lang)),
            _ => {}
        }
    }
    out
}

fn check_claude(text: &str, lang: Lang) -> Vec<Finding> {
    let value = match parse(text) {
        Ok(v) => v,
        Err(reason) => return vec![skipped(CLAUDE_SETTINGS, lang, reason)],
    };
    let Some(events) = value.get("hooks").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (event, groups) in events {
        let Some(groups) = groups.as_array() else {
            continue;
        };
        let mut index = 0usize;
        for group in groups {
            let Some(hooks) = group.get("hooks").and_then(Value::as_array) else {
                continue;
            };
            for hook in hooks {
                let action = match hook.get("type").and_then(Value::as_str) {
                    Some("command") => {
                        let Some(cmd) = command_value(hook) else {
                            continue;
                        };
                        Some(Action::Command(join_command(
                            cmd,
                            &arg_values(hook.get("args")),
                        )))
                    }
                    Some("http") => {
                        let Some(url) = hook.get("url").and_then(Value::as_str) else {
                            continue;
                        };
                        Some(Action::Http(url.to_string()))
                    }
                    _ => continue,
                };
                let Some(action) = action else {
                    continue;
                };
                index += 1;
                let key = format!("{event} #{index}");
                out.push(base(&OPEN_COMMAND, &key, lang, CLAUDE_SETTINGS).info());
                classify(&action, &key, lang, CLAUDE_SETTINGS, &mut out);
            }
        }
    }
    out
}

fn check_vscode(text: &str, lang: Lang) -> Vec<Finding> {
    let value = match parse(text) {
        Ok(v) => v,
        Err(reason) => return vec![skipped(VSCODE_TASKS, lang, reason)],
    };
    let Some(tasks) = value.get("tasks").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (index, task) in tasks.iter().enumerate() {
        if !is_folder_open(task) {
            continue;
        }
        let label = task.get("label").and_then(Value::as_str).unwrap_or("");
        let key = if label.is_empty() {
            format!("task #{}", index + 1)
        } else {
            format!("task \"{label}\"")
        };
        out.push(base(&OPEN_COMMAND, &key, lang, VSCODE_TASKS).info());

        let mut commands = Vec::new();
        if let Some(cmd) = task_command(task, None) {
            commands.push(cmd);
        }
        for platform in ["linux", "osx", "windows"] {
            if let Some(cmd) = task_command(task, Some(platform)) {
                commands.push(cmd);
            }
        }
        // One Finding per Rule and per task: the base and an override share
        // one key, so duplicates would collide on one Fingerprint.
        if commands
            .iter()
            .any(|c| zwei_core::command::runs_downloader(c))
        {
            out.push(base(&OPEN_NETWORK, &key, lang, VSCODE_TASKS).fail());
        }
        if let Some(form) = commands
            .iter()
            .find_map(|c| zwei_core::command::download_and_run(c))
        {
            out.push(
                base(&OPEN_DOWNLOAD_RUN, &key, lang, VSCODE_TASKS)
                    .evidence(form)
                    .fail(),
            );
        }
    }
    out
}

/// What a hook runs.
enum Action {
    Command(String),
    Http(String),
}

fn classify(action: &Action, key: &str, lang: Lang, file: &str, out: &mut Vec<Finding>) {
    match action {
        Action::Command(cmd) => {
            if zwei_core::command::runs_downloader(cmd) {
                out.push(base(&OPEN_NETWORK, key, lang, file).fail());
            }
            if let Some(form) = zwei_core::command::download_and_run(cmd) {
                out.push(
                    base(&OPEN_DOWNLOAD_RUN, key, lang, file)
                        .evidence(form)
                        .fail(),
                );
            }
        }
        Action::Http(url) => {
            let Some(host) = url_host(url) else {
                return;
            };
            // Loopback hosts never leave the machine: no network Finding, the
            // same call `coding_agents.hooks.sends_to_network` makes.
            if is_loopback_host(&host) {
                return;
            }
            out.push(
                base(&OPEN_NETWORK, key, lang, file)
                    .evidence(&format!("host {host}"))
                    .fail(),
            );
        }
    }
}

/// Parse a repo file into a JSON object. On any failure the `Err` is a fixed
/// reason phrase, never file contents: a parser error can quote a value.
fn parse(text: &str) -> Result<Value, &'static str> {
    match zwei_core::jsonc::parse(text) {
        Ok(v) if v.is_object() => Ok(v),
        Ok(_) => Err("not a JSON object"),
        Err(_) => Err("invalid JSON"),
    }
}

/// A `skipped` Finding for a file that could not be parsed. `reason` is a
/// fixed phrase, never file contents.
fn skipped(file: &str, lang: Lang, reason: &str) -> Finding {
    base(&OPEN_COMMAND, file, lang, file).skipped(reason)
}

/// Assumption on Findings from a file the repo's `.gitignore` lists: a
/// committed file is still checked out, a local-only one is not in the repo.
pub const IGNORED_ASSUMPTION: &str = "file is committed although .gitignore lists it";

/// [`check_open_commands`] for one of the two files when the walk left it out
/// because the repo gitignores it. Every Finding carries
/// [`IGNORED_ASSUMPTION`], which lowers its confidence one level.
pub fn check_ignored_file(path: &str, text: &str, lang: Lang) -> Vec<Finding> {
    let mut found = check_open_commands(&[(path.to_string(), text.to_string())], lang);
    for f in &mut found {
        if f.assumptions.is_empty() {
            f.confidence = f.confidence.downgrade();
        }
        f.assumptions.push(IGNORED_ASSUMPTION.to_string());
    }
    found
}

/// A `skipped` Finding for one of the two files that could not be read (not
/// UTF-8, too large, or skipped by the walk). `reason` is a fixed phrase,
/// never file contents.
pub fn skipped_file(path: &str, reason: &str, lang: Lang) -> Finding {
    skipped(path, lang, reason)
}

fn base(def: &Def, key: &str, lang: Lang, file: &str) -> FindingBuilder {
    Finding::new(
        def.id,
        Area::Code,
        Category::AiLeak,
        def.severity,
        Exposure::Repo,
        pick(def.title, lang),
    )
    .describe(pick(def.description, lang))
    .fix(&fix_text(def, lang))
    .cwe(def.cwe)
    .place(Location {
        file: file.to_string(),
        line: 1,
        column: 1,
        snippet: Vec::new(),
    })
    .matched(Matched::Plain(key))
    .evidence(key)
}

fn fix_text(def: &Def, lang: Lang) -> String {
    format!("{} {}", pick(def.remediation, lang), pick(TRUST_NOTE, lang))
}

fn is_folder_open(task: &Value) -> bool {
    task.get("runOptions")
        .and_then(Value::as_object)
        .and_then(|o| o.get("runOn"))
        .and_then(Value::as_str)
        == Some("folderOpen")
}

/// A task's `command` plus `args`, for the base task or a platform override.
fn task_command(task: &Value, platform: Option<&str>) -> Option<String> {
    let obj: &Value = match platform {
        None => task,
        Some(p) => task.get(p)?,
    };
    let command = command_value(obj)?;
    Some(join_command(command, &arg_values(obj.get("args"))))
}

/// A command's `command` field: a string, or VS Code's object form
/// `{ "value": …, "quoting": … }`.
fn command_value(obj: &Value) -> Option<&str> {
    value_str(obj.get("command")?)
}

/// The `value` of a string or of an object `{ "value": …, "quoting": … }`.
fn value_str(v: &Value) -> Option<&str> {
    match v {
        Value::String(s) => Some(s),
        Value::Object(o) => o.get("value").and_then(Value::as_str),
        _ => None,
    }
}

/// The args of a command: each element is a string or `{ "value": … }`.
fn arg_values(v: Option<&Value>) -> Vec<&str> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(value_str).collect())
        .unwrap_or_default()
}

/// `command` plus its args, joined so a shell reads each arg as one word. The
/// quoting keeps a `-c` script (for example) intact, so the classifier sees
/// the download it runs instead of the words split apart.
fn join_command(command: &str, args: &[&str]) -> String {
    let mut line = command.to_string();
    for arg in args {
        line.push(' ');
        line.push_str(&quote_arg(arg));
    }
    line
}

/// Double-quotes `arg` when the shell would otherwise split it or read it as
/// an operator; otherwise returns it unchanged.
fn quote_arg(arg: &str) -> String {
    if arg.is_empty()
        || arg
            .chars()
            .any(|c| c.is_whitespace() || "'\"`$&|;()<>\\".contains(c))
    {
        format!("\"{}\"", arg.replace('\\', "\\\\").replace('"', "\\\""))
    } else {
        arg.to_string()
    }
}

/// The host of a URL: scheme, userinfo, port, path and query are all dropped,
/// so no secret and no URL path ever reaches evidence.
fn url_host(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = match url.split_once("://") {
        Some((_, r)) => r,
        None => url,
    };
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let hostport = match authority.rfind('@') {
        Some(i) => &authority[i + 1..],
        None => authority,
    };
    if let Some(bracket) = hostport.find(']') {
        return Some(hostport[..=bracket].to_string());
    }
    let host = hostport.split(':').next()?;
    (!host.is_empty()).then(|| host.to_string())
}

/// True when `host` is a loopback address: `localhost`, `127.0.0.0/8`, or
/// `[::1]`. The same call `coding_agents.hooks.sends_to_network` makes.
fn is_loopback_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    if host == "localhost" || host == "[::1]" || host == "::1" {
        return true;
    }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts[0] == "127"
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
}
