//! Credential file checks (existence and permission only, never contents).
//!
//! Only [`Home::stat`] and a name-only listing of `.ssh` are used here; no
//! credential file is ever opened.

use zwei_core::{Category, Exposure, Finding, Lang, Severity};

use crate::home::{Home, MAX_LIST_ENTRIES};
use crate::ruledef::{Ctx, RuleDef};
use crate::tools::{Tool, catalog};

pub const PRESENT: RuleDef = RuleDef {
    id: "coding_agents.credentials.present",
    category: Category::Credentials,
    severity: Severity::Info,
    exposure: Exposure::Local,
    cwe: &["CWE-522"],
    owasp: &[],
    title: (
        "Credential files exist in the home",
        "File kredensial ada di home",
    ),
    description: (
        "A Coding Agent that is tricked by a prompt injection can read these files and send them out. Only their presence is checked, never their contents.",
        "Coding Agent yang tertipu prompt injection dapat membaca file ini lalu mengirimkannya keluar. Yang diperiksa hanya keberadaannya, bukan isinya.",
    ),
    remediation: (
        "Keep only the credentials you need, prefer short-lived ones, and keep them out of reach of Coding Agents.",
        "Simpan hanya kredensial yang diperlukan, utamakan yang berumur pendek, dan jauhkan dari jangkauan Coding Agent.",
    ),
};

pub const LOOSE_PERMISSIONS: RuleDef = RuleDef {
    id: "coding_agents.credentials.loose_permissions",
    category: Category::Credentials,
    severity: Severity::Medium,
    exposure: Exposure::Local,
    cwe: &["CWE-732"],
    owasp: &[],
    title: (
        "Credential file is readable by other users",
        "File kredensial dapat dibaca user lain",
    ),
    description: (
        "Group or other permission bits are set on a credential file, so other local accounts can read it.",
        "Bit permission group atau other aktif pada file kredensial, sehingga akun lokal lain dapat membacanya.",
    ),
    remediation: (
        "Run chmod 600 on the file.",
        "Jalankan chmod 600 pada file itu.",
    ),
};

pub const RULES: &[RuleDef] = &[PRESENT, LOOSE_PERMISSIONS];

/// Fixed credential paths, relative to home.
const FIXED: &[&str] = &[
    ".aws/credentials",
    ".config/gcloud/application_default_credentials.json",
    ".config/gcloud/credentials.db",
    ".kube/config",
    ".docker/config.json",
    ".npmrc",
    ".git-credentials",
];

/// Files that may or may not hold a credential. Their contents are never
/// read, so the Finding carries an Assumption and is only Low.
const MAY_HOLD_CREDENTIAL: &[&str] = &[".npmrc", ".docker/config.json", ".kube/config"];

/// Names of `.ssh/id_*` (not `.pub`) as paths relative to home, sorted.
/// Reads entry names only; at most 100 entries of the folder are looked at.
/// A missing `.ssh`, or one reached through a symlink, gives an empty list.
pub fn list_ssh_keys(home: &Home) -> Vec<String> {
    match home.stat(".ssh") {
        Some(s) if s.is_dir && !s.is_symlink => {}
        _ => return Vec::new(),
    }
    let Ok(entries) = std::fs::read_dir(home.root().join(".ssh")) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    names.truncate(MAX_LIST_ENTRIES);
    names
        .into_iter()
        .filter(|n| n.starts_with("id_") && !n.ends_with(".pub"))
        .map(|n| format!(".ssh/{n}"))
        .collect()
}

/// The first parent directory of `rel` that is a symlink, if any.
fn symlinked_parent<'a>(home: &Home, rel: &'a str) -> Option<&'a str> {
    rel.match_indices('/')
        .map(|(i, _)| &rel[..i])
        .find(|dir| home.stat(dir).is_some_and(|s| s.is_symlink))
}

/// Findings, and the sensitive paths that exist (for the trifecta check).
pub fn check(home: &Home, ctx: &Ctx<'_>, _installed: &[Tool]) -> (Vec<Finding>, Vec<String>) {
    let ssh = list_ssh_keys(home);
    let mut paths: Vec<String> = ssh.clone();
    paths.extend(FIXED.iter().map(|s| s.to_string()));
    for tool in &catalog().tools {
        paths.extend(tool.credentials.iter().cloned());
    }
    let mut seen = std::collections::HashSet::new();
    paths.retain(|p| seen.insert(p.clone()));

    let mut present = Vec::new();
    let mut findings = Vec::new();

    // Nothing behind a symlinked directory is examined: it can lead outside
    // home. `.ssh/id_` stands for the keys, which are then not listed.
    let mut linked: Vec<&str> = std::iter::once(".ssh/id_")
        .chain(paths.iter().map(String::as_str))
        .filter_map(|rel| symlinked_parent(home, rel))
        .collect();
    let mut seen = std::collections::HashSet::new();
    linked.retain(|dir| seen.insert(*dir));
    for dir in linked {
        let reason = match ctx.lang {
            Lang::En => "symlinked directory: files behind it are not checked",
            Lang::Id => "direktori symlink: file di dalamnya tidak diperiksa",
        };
        let b = LOOSE_PERMISSIONS.finding(ctx, None, dir).evidence(dir);
        findings.push(b.skipped(reason));
    }

    for rel in &paths {
        if symlinked_parent(home, rel).is_some() {
            continue;
        }
        let Some(stat) = home.stat(rel) else { continue };
        if stat.is_dir {
            continue;
        }
        present.push(rel.clone());
        let unsure = MAY_HOLD_CREDENTIAL.contains(&rel.as_str());
        let mut b = LOOSE_PERMISSIONS.finding(ctx, unsure.then_some(Severity::Low), rel);
        if unsure {
            b = b.assume("the file holds a credential");
        }
        if stat.is_symlink {
            let reason = match ctx.lang {
                Lang::En => "symlink: permission of the target is not checked",
                Lang::Id => "symlink: permission target tidak diperiksa",
            };
            findings.push(b.evidence(rel).skipped(reason));
        } else {
            let mode = format!("mode {:04o}", stat.mode & 0o777);
            let b = b.evidence(rel).evidence(&mode);
            findings.push(if stat.mode & 0o077 != 0 {
                b.fail()
            } else {
                b.pass()
            });
        }
    }

    if !present.is_empty() {
        let mut b = PRESENT.finding(ctx, None, "credentials");
        for rel in &present {
            b = b.evidence(rel);
        }
        if present.iter().any(|p| ssh.contains(p)) {
            b = b.assume("key has no passphrase");
        }
        findings.insert(0, b.info());
    }
    (findings, present)
}
