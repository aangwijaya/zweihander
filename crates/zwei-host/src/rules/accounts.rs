//! Group `accounts`: local accounts and their privileges.

use std::path::Path;

use zwei_core::{Category, Exposure, Finding, Severity};

use crate::ctx::Ctx;
use crate::engine::{Rule, RuleDef};

/// The Rules of this group.
pub fn rules() -> Vec<Rule> {
    vec![Rule {
        def: &UID0,
        run: uid0,
    }]
}

/// One account line of `/etc/passwd`. The password field is not kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    /// 1-based line number in the file.
    pub line: usize,
}

/// Parse `/etc/passwd`. Blank lines, `#` comments, NIS `+`/`-` lines and
/// lines without a numeric uid are skipped.
pub fn parse_passwd(text: &str) -> Vec<PasswdEntry> {
    text.lines()
        .enumerate()
        .filter_map(|(i, raw)| {
            let l = raw.trim_end_matches('\r');
            if l.trim().is_empty() || l.starts_with('#') || l.starts_with(['+', '-']) {
                return None;
            }
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 || f[0].is_empty() {
                return None;
            }
            Some(PasswdEntry {
                name: f[0].to_string(),
                uid: f[2].trim().parse().ok()?,
                gid: f[3].trim().parse().ok()?,
                home: f[5].to_string(),
                shell: f[6].to_string(),
                line: i + 1,
            })
        })
        .collect()
}

const PASSWD: &str = "/etc/passwd";

static UID0: RuleDef = RuleDef {
    id: "accounts.uid0",
    category: Category::Accounts,
    severity: Severity::Critical,
    exposure: Exposure::Local,
    cwe: &["CWE-269"],
    owasp: &[],
    title: ("Only root has UID 0", "Hanya root yang ber-UID 0"),
    description: (
        "Every account with UID 0 is root. An extra UID 0 account is a common backdoor and bypasses audits that look for `root` by name.",
        "Setiap akun ber-UID 0 adalah root. Akun UID 0 tambahan adalah backdoor yang umum dan lolos dari audit yang mencari `root` berdasarkan nama.",
    ),
    remediation: (
        "Remove the extra account or give it its own non-zero UID (`usermod -u <uid> <name>`), and check how it was created.",
        "Hapus akun tambahan itu atau beri UID sendiri yang bukan nol (`usermod -u <uid> <nama>`), lalu periksa bagaimana akun itu dibuat.",
    ),
};

fn uid0(ctx: &Ctx<'_>) -> Vec<Finding> {
    let path = Path::new(PASSWD);
    let text = match ctx.read_text(path) {
        Ok(t) => t,
        Err(e) => return vec![UID0.unreadable(ctx, path, &e)],
    };
    let extra: Vec<PasswdEntry> = parse_passwd(&text)
        .into_iter()
        .filter(|e| e.uid == 0 && e.name != "root")
        .collect();
    if extra.is_empty() {
        return vec![
            UID0.finding(ctx, None, None, PASSWD)
                .evidence(&format!("{PASSWD}: only root has UID 0"))
                .pass(),
        ];
    }
    extra
        .iter()
        .map(|e| {
            UID0.finding(ctx, None, Some(&e.name), PASSWD)
                .evidence(&format!(
                    "{PASSWD}:{}: account `{}` has UID 0",
                    e.line,
                    zwei_core::text::escape_invisible(&e.name)
                ))
                .fail()
        })
        .collect()
}
