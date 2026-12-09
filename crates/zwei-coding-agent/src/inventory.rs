//! Inventory: which Coding Agents are installed for a user.

use std::path::{Path, PathBuf};

use zwei_core::{Category, Exposure, Finding, Severity};

use crate::home::Home;
use crate::ruledef::{Ctx, RuleDef};
use crate::tools::Tool;

pub const INVENTORY: RuleDef = RuleDef {
    id: "coding_agents.inventory",
    category: Category::Inventory,
    severity: Severity::Info,
    exposure: Exposure::Local,
    cwe: &["CWE-1188"],
    owasp: &[],
    title: ("Coding Agent installed", "Coding Agent terpasang"),
    description: (
        "This Coding Agent can read files and run commands for the user, so it is part of the attack surface when it reads untrusted content.",
        "Coding Agent ini dapat membaca file dan menjalankan perintah atas nama user, sehingga menjadi bagian dari permukaan serangan saat membaca konten yang tidak tepercaya.",
    ),
    remediation: (
        "Review its approval mode, sandbox, MCP servers, and hooks.",
        "Tinjau mode persetujuan, sandbox, server MCP, dan hook-nya.",
    ),
};

pub const WINDOWS_SIDE: RuleDef = RuleDef {
    id: "coding_agents.windows_side",
    category: Category::Inventory,
    severity: Severity::Info,
    exposure: Exposure::Local,
    cwe: &["CWE-1188"],
    owasp: &[],
    title: (
        "Windows-side Coding Agent config not checked",
        "Config Coding Agent sisi Windows tidak diperiksa",
    ),
    description: (
        "Under WSL, Coding Agents installed on the Windows side keep their config outside this Linux home.",
        "Di WSL, Coding Agent yang terpasang di sisi Windows menyimpan config di luar home Linux ini.",
    ),
    remediation: (
        "Run Zweihander on Windows too, or review those config files by hand.",
        "Jalankan Zweihander di Windows juga, atau tinjau file config itu secara manual.",
    ),
};

pub const CONFIG_UNREADABLE: RuleDef = RuleDef {
    id: "coding_agents.config_unreadable",
    category: Category::Inventory,
    severity: Severity::Info,
    exposure: Exposure::Local,
    cwe: &["CWE-755"],
    owasp: &[],
    title: (
        "Coding Agent config could not be read",
        "Config Coding Agent tidak dapat dibaca",
    ),
    description: (
        "The file was skipped, so the settings in it are not part of this review.",
        "File dilewati, sehingga pengaturan di dalamnya tidak ikut ditinjau.",
    ),
    remediation: (
        "Make it a regular file owned by the user, under 4 MiB and valid, then scan again.",
        "Jadikan file biasa milik user, di bawah 4 MiB dan valid, lalu pindai ulang.",
    ),
};

pub const RULES: &[RuleDef] = &[INVENTORY, WINDOWS_SIDE, CONFIG_UNREADABLE];

/// A Tool found on the machine and the paths that showed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detected {
    pub tool: Tool,
    pub evidence: Vec<String>,
}

/// Find installed Tools: a `detect` path exists under home, or the Tool's
/// binary exists in one of `bin_dirs`. A relative entry of `bin_dirs` is
/// under home; an absolute one is used as is.
pub fn detect(home: &Home, bin_dirs: &[String]) -> Vec<Detected> {
    let mut found = Vec::new();
    for tool in Tool::ALL {
        let def = tool.def();
        let mut evidence: Vec<String> = def
            .detect
            .iter()
            .filter(|rel| home.stat(rel).is_some())
            .cloned()
            .collect();
        for dir in bin_dirs {
            let path = bin_path(home.root(), dir, &def.binary);
            if std::fs::symlink_metadata(&path).is_ok() {
                evidence.push(match dir.starts_with('/') {
                    true => path.display().to_string(),
                    false => format!("{dir}/{}", def.binary),
                });
            }
        }
        if !evidence.is_empty() {
            found.push(Detected { tool, evidence });
        }
    }
    found
}

fn bin_path(root: &Path, dir: &str, binary: &str) -> PathBuf {
    let base = if dir.starts_with('/') {
        PathBuf::from(dir)
    } else {
        root.join(dir)
    };
    base.join(binary)
}

/// One `info` Finding per detected Tool, plus a `skipped` Finding on WSL.
pub fn check(detected: &[Detected], platform: &str, ctx: &Ctx<'_>) -> Vec<Finding> {
    let mut findings: Vec<Finding> = detected
        .iter()
        .map(|d| {
            let mut b = INVENTORY
                .finding(ctx, None, d.tool.id())
                .evidence(d.tool.name());
            for path in &d.evidence {
                b = b.evidence(path);
            }
            b.info()
        })
        .collect();
    if platform == "wsl" {
        let reason = match ctx.lang {
            zwei_core::Lang::En => "WSL: config on the Windows side is not supported yet",
            zwei_core::Lang::Id => "WSL: config di sisi Windows belum didukung",
        };
        findings.push(WINDOWS_SIDE.finding(ctx, None, "windows").skipped(reason));
    }
    findings
}

/// A `skipped` Finding for a config file that could not be read or parsed.
///
/// `reason` must not hold file contents: use the `Display` of a
/// `SafeReadError` or a fixed phrase, not the text of a parser error that
/// quotes a value.
pub fn unreadable(ctx: &Ctx<'_>, tool: Tool, rel: &str, reason: &str) -> Finding {
    CONFIG_UNREADABLE
        .finding(ctx, None, rel)
        .evidence(tool.name())
        .evidence(rel)
        .skipped(reason)
}
