//! Area Coding Agents: reviews the Coding Agents installed on a machine.
//!
//! Checks how dangerous a prompt injection would be given the Coding Agent's
//! sandbox, permissions, MCP servers, hooks, and credentials. See
//! `docs/SPEC.md`.
//!
//! [`scan_home`] reads one user's home through [`home::Home`], which only
//! opens the files `rules/coding-agents.toml` lists; credential files are
//! never read. Each later M4 node fills exactly one of the stub modules
//! (`claude`, `codex`, `gemini`, `opencode`, `jcode`, `mcp`, `hooks`,
//! `credentials`, `shell`, `trifecta`) and does not touch this file.

#![forbid(unsafe_code)]

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use zwei_core::{Finding, Lang, REPORT_VERSION, Report, ScanEvent, Target};

pub mod claude;
pub mod codex;
pub mod credentials;
pub mod gemini;
pub mod home;
pub mod hooks;
pub mod inventory;
pub mod jcode;
pub use zwei_core::jsonc;
pub mod mcp;
pub mod opencode;
pub mod platform;
pub mod profile;
pub mod ruledef;
pub mod shell;
pub mod tools;
pub mod trifecta;

use home::Home;
use profile::{Approval, Loaded};
use ruledef::{Ctx, RuleDef};
use tools::{Tool, catalog};

/// Options for [`scan_home`].
#[derive(Debug, Clone, Default)]
pub struct ScanOpts {
    /// Name of the user whose home is scanned.
    pub user: Option<String>,
    /// `linux`, `macos`, or `wsl` (see [`platform::platform_from`]).
    pub platform: String,
    /// Running inside a container.
    pub container: bool,
    pub lang: Lang,
    /// Also read shell history files (`--shell-history`).
    pub shell_history: bool,
}

/// Every Rule of Area Coding Agents.
pub fn all_rules() -> Vec<RuleDef> {
    [
        inventory::RULES,
        claude::RULES,
        codex::RULES,
        gemini::RULES,
        opencode::RULES,
        jcode::RULES,
        mcp::RULES,
        hooks::RULES,
        credentials::RULES,
        shell::RULES,
        trifecta::RULES,
    ]
    .concat()
}

/// Scan the home at `root`, owned by uid `owner`, with the binary search
/// path of `coding-agents.toml`.
///
/// Order: Inventory, the `load` of each installed Tool, `mcp`, `hooks`,
/// `credentials`, `shell`, `trifecta`. Events: `Started`, one `Finding` per
/// Finding, `Finished`.
pub fn scan_home(
    root: &Path,
    owner: u32,
    opts: &ScanOpts,
    emit: &mut dyn FnMut(ScanEvent),
) -> Report {
    scan_home_with(root, owner, opts, &catalog().bin_dirs, emit)
}

/// Like [`scan_home`], with an explicit list of directories searched for
/// Coding Agent binaries (relative entries are under `root`).
pub fn scan_home_with(
    root: &Path,
    owner: u32,
    opts: &ScanOpts,
    bin_dirs: &[String],
    emit: &mut dyn FnMut(ScanEvent),
) -> Report {
    let started_at = now();
    let zwei_version = env!("CARGO_PKG_VERSION").to_string();
    let target = Target::CodingAgents {
        users: opts.user.iter().cloned().collect(),
        platform: opts.platform.clone(),
    };
    emit(ScanEvent::Started {
        target: target.clone(),
        total_rules: all_rules().len(),
        started_at,
        zwei_version: zwei_version.clone(),
    });

    let home = Home::new(root, owner);
    let ctx = Ctx {
        user: opts.user.as_deref(),
        lang: opts.lang,
    };
    let mut findings: Vec<Finding> = Vec::new();

    let detected = inventory::detect(&home, bin_dirs);
    findings.extend(inventory::check(&detected, &opts.platform, &ctx));
    let installed: Vec<Tool> = detected.iter().map(|d| d.tool).collect();

    let mut profiles = Vec::new();
    for tool in &installed {
        let Loaded {
            profile,
            findings: found,
        } = match tool {
            Tool::ClaudeCode => claude::load(&home, &ctx),
            Tool::Codex => codex::load(&home, &ctx),
            Tool::Gemini => gemini::load(&home, &ctx),
            Tool::OpenCode => opencode::load(&home, &ctx),
            Tool::Jcode => jcode::load(&home, &ctx),
        };
        findings.extend(found);
        profiles.push(profile);
    }

    findings.extend(mcp::check(&profiles, &home, &ctx));
    findings.extend(hooks::check(&profiles, &ctx));
    let (found, sensitive) = credentials::check(&home, &ctx, &installed);
    findings.extend(found);
    let (found, unapproved) = shell::check(&home, &ctx, opts, &installed);
    findings.extend(found);
    for profile in &mut profiles {
        if unapproved.contains(&profile.tool) {
            profile.approval = Approval::None;
        }
    }
    findings.extend(trifecta::check(&profiles, &sensitive, opts, &ctx));

    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    for finding in &findings {
        emit(ScanEvent::Finding {
            finding: finding.clone(),
        });
    }
    let finished_at = now().max(started_at);
    emit(ScanEvent::Finished { finished_at });

    Report {
        version: REPORT_VERSION,
        zwei_version,
        targets: vec![target],
        started_at,
        finished_at,
        findings,
        attack_paths: Vec::new(),
        baseline_hidden: None,
        applied_context: Vec::new(),
        suppressed: Vec::new(),
    }
}

/// Unix seconds now; 0 if the clock is before 1970.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
