//! Group `accounts`: local accounts and their privileges.

use std::collections::{BTreeSet, VecDeque};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use zwei_core::text::escape_invisible;
use zwei_core::{Category, Exposure, Finding, Severity};

use crate::ctx::{Ctx, ReadError, WalkLimits};
use crate::engine::{Rule, RuleDef};
use crate::parse::accounts::{
    PasswordState, SudoersEntry, parse_group, parse_shadow, parse_sudoers,
};
use crate::rules::ssh;

pub use crate::parse::accounts::{PasswdEntry, parse_passwd};

/// The Rules of this group.
pub fn rules() -> Vec<Rule> {
    vec![
        Rule {
            def: &UID0,
            run: uid0,
        },
        Rule {
            def: &EMPTY_PASSWORD,
            run: empty_password,
        },
        Rule {
            def: &FILE_PERMISSIONS,
            run: file_permissions,
        },
        Rule {
            def: &SUDO_NOPASSWD,
            run: sudo_nopasswd,
        },
        Rule {
            def: &DOCKER_GROUP,
            run: docker_group,
        },
        Rule {
            def: &LOGIN_SHELLS,
            run: login_shells,
        },
    ]
}

const PASSWD: &str = "/etc/passwd";
const GROUP: &str = "/etc/group";
const SHADOW: &str = "/etc/shadow";
const SUDOERS: &str = "/etc/sudoers";
const SUDOERS_D: &str = "/etc/sudoers.d";
const ACCOUNT_FILES: [&str; 5] = [
    "/etc/passwd",
    "/etc/group",
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
];
const SUDOERS_WALK: WalkLimits = WalkLimits {
    max_entries: 1024,
    max_depth: 1,
};
const MAX_SUDOERS_FILES: usize = 1024;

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

static EMPTY_PASSWORD: RuleDef = RuleDef {
    id: "accounts.empty_password",
    category: Category::Accounts,
    severity: Severity::Critical,
    exposure: Exposure::Local,
    cwe: &["CWE-258"],
    owasp: &[],
    title: (
        "Account has an empty password",
        "Akun memiliki password kosong",
    ),
    description: (
        "An empty hash in /etc/shadow lets anyone log in as that account without a password. Only the empty and locked states are shown; hashes never enter the report.",
        "Hash kosong di /etc/shadow membuat siapa pun bisa masuk sebagai akun itu tanpa password. Hanya status empty dan locked yang ditampilkan; hash tidak pernah masuk laporan.",
    ),
    remediation: (
        "Set a strong password for the account or lock it (`passwd -l <name>`).",
        "Pasang password kuat untuk akun itu atau kunci akunnya (`passwd -l <nama>`).",
    ),
};

static FILE_PERMISSIONS: RuleDef = RuleDef {
    id: "accounts.file_permissions",
    category: Category::Accounts,
    severity: Severity::High,
    exposure: Exposure::Local,
    cwe: &["CWE-732"],
    owasp: &[],
    title: (
        "Account files have unsafe permissions",
        "File akun memiliki izin yang tidak aman",
    ),
    description: (
        "When /etc/passwd or /etc/group is writable by group or other, or /etc/shadow, /etc/gshadow or /etc/sudoers is accessible by other, or any of them is not owned by root, a local user can take over accounts or escalate privileges.",
        "Jika /etc/passwd atau /etc/group bisa ditulis group atau other, atau /etc/shadow, /etc/gshadow, atau /etc/sudoers bisa diakses other, atau salah satunya bukan milik root, user lokal bisa mengambil alih akun atau menaikkan hak.",
    ),
    remediation: (
        "Set ownership to root and modes 0644 for passwd/group, 0640 for shadow/gshadow and 0440 for sudoers.",
        "Atur pemilik ke root dan mode 0644 untuk passwd/group, 0640 untuk shadow/gshadow, dan 0440 untuk sudoers.",
    ),
};

static SUDO_NOPASSWD: RuleDef = RuleDef {
    id: "accounts.sudo_nopasswd",
    category: Category::Accounts,
    severity: Severity::Medium,
    exposure: Exposure::Local,
    cwe: &["CWE-250"],
    owasp: &[],
    title: ("sudoers grants NOPASSWD", "sudoers memberi NOPASSWD"),
    description: (
        "A sudoers rule with NOPASSWD lets a user run privileged commands without re-entering their password. Only paths, line numbers and user names are reported; command lines and secrets are not copied.",
        "Aturan sudoers dengan NOPASSWD membuat user menjalankan perintah berhak tinggi tanpa memasukkan password lagi. Yang dilaporkan hanya path, nomor baris, dan nama user; baris perintah dan secret tidak disalin.",
    ),
    remediation: (
        "Remove NOPASSWD or limit it to specific commands and users; require a password with PASSWD.",
        "Hapus NOPASSWD atau batasi ke perintah dan user tertentu; wajibkan password dengan PASSWD.",
    ),
};

static DOCKER_GROUP: RuleDef = RuleDef {
    id: "accounts.docker_group",
    category: Category::Accounts,
    severity: Severity::High,
    exposure: Exposure::Local,
    cwe: &["CWE-250"],
    owasp: &[],
    title: (
        "Non-root user is in the docker group",
        "User non-root ada di grup docker",
    ),
    description: (
        "Membership in the docker group is equivalent to root on the host because a container can mount the host filesystem and run privileged work.",
        "Keanggotaan di grup docker setara dengan root di host karena container bisa me-mount filesystem host dan menjalankan pekerjaan berhak tinggi.",
    ),
    remediation: (
        "Remove the user from the docker group (`gpasswd -d <user> docker`) and use rootless Docker or a restricted sudo wrapper instead.",
        "Keluarkan user dari grup docker (`gpasswd -d <user> docker`) dan pakai Docker rootless atau pembungkus sudo yang dibatasi.",
    ),
};

static LOGIN_SHELLS: RuleDef = RuleDef {
    id: "accounts.login_shells",
    category: Category::Accounts,
    severity: Severity::Info,
    exposure: Exposure::Local,
    cwe: &["CWE-269"],
    owasp: &[],
    title: ("Accounts with a login shell", "Akun dengan shell login"),
    description: (
        "These accounts can open an interactive shell. The list is informational and helps review which accounts can log in.",
        "Akun-akun ini bisa membuka shell interaktif. Daftar ini bersifat informasi dan membantu meninjau akun mana yang bisa login.",
    ),
    remediation: (
        "Give service accounts a non-login shell such as /usr/sbin/nologin and remove unused accounts.",
        "Beri akun layanan shell non-login seperti /usr/sbin/nologin dan hapus akun yang tidak dipakai.",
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
                    escape_invisible(&e.name)
                ))
                .fail()
        })
        .collect()
}

fn empty_password(ctx: &Ctx<'_>) -> Vec<Finding> {
    let path = Path::new(SHADOW);
    let text = match ctx.read_text(path) {
        Ok(t) => t,
        Err(e) => return vec![EMPTY_PASSWORD.unreadable(ctx, path, &e)],
    };
    let entries = parse_shadow(&text);
    let empty: Vec<_> = entries
        .iter()
        .filter(|e| e.state == PasswordState::Empty)
        .collect();
    if empty.is_empty() {
        let locked = entries
            .iter()
            .filter(|e| e.state == PasswordState::Locked)
            .count();
        return vec![
            EMPTY_PASSWORD
                .finding(ctx, None, None, SHADOW)
                .evidence(&format!(
                    "{SHADOW}: no account has an empty password ({locked} locked)"
                ))
                .pass(),
        ];
    }
    let reachable = ssh::empty_passwords_reachable_from_internet(ctx);
    empty
        .iter()
        .map(|e| {
            let mut b = EMPTY_PASSWORD
                .finding(ctx, None, Some(&e.name), SHADOW)
                .evidence(&format!(
                    "{SHADOW}:{}: account `{}` has state empty",
                    e.line,
                    escape_invisible(&e.name)
                ));
            if reachable {
                b = b.assume(ssh::NO_CLOUD_FIREWALL_ASSUMPTION);
                let mut f = b.fail();
                f.exposure = Exposure::Internet;
                f
            } else {
                b.fail()
            }
        })
        .collect()
}

/// Check one account file's permission bits and owner. `root_uid` is the owner
/// of the scan root: 0 on a real host, the fixture owner under `Ctx::for_test`.
pub fn file_permission_issue(path: &str, mode: u32, uid: u32, root_uid: u32) -> Vec<String> {
    let mut issues = Vec::new();
    if uid != 0 && uid != root_uid {
        issues.push(format!("owner uid {uid} is not root"));
    }
    let perm = mode & 0o7777;
    let bad = match path {
        "/etc/passwd" | "/etc/group" => (perm & 0o022 != 0, "writable by group or other"),
        "/etc/shadow" | "/etc/gshadow" | "/etc/sudoers" => {
            (perm & 0o007 != 0, "accessible by other")
        }
        _ => (false, ""),
    };
    if bad.0 {
        issues.push(format!("mode {perm:04o} is {}", bad.1));
    }
    issues
}

fn file_permissions(ctx: &Ctx<'_>) -> Vec<Finding> {
    let root_uid = ctx.lstat(Path::new("/")).map(|m| m.uid()).unwrap_or(0);
    let mut out = Vec::new();
    for path_str in ACCOUNT_FILES {
        let path = Path::new(path_str);
        let meta = match ctx.lstat(path) {
            Ok(m) => m,
            Err(e) => {
                out.push(FILE_PERMISSIONS.unreadable(ctx, path, &e));
                continue;
            }
        };
        let perm = meta.mode() & 0o7777;
        let mut issues = Vec::new();
        if !meta.file_type().is_file() {
            issues.push("not a regular file".to_string());
        } else {
            issues.extend(file_permission_issue(
                path_str,
                meta.mode(),
                meta.uid(),
                root_uid,
            ));
        }
        let mut b = FILE_PERMISSIONS
            .finding(ctx, None, None, path_str)
            .evidence(&format!(
                "{path_str}: mode {perm:04o}, owner uid {}",
                meta.uid()
            ));
        if issues.is_empty() {
            out.push(b.pass());
        } else {
            for issue in issues {
                b = b.evidence(&format!("{path_str}: {issue}"));
            }
            out.push(b.fail());
        }
    }
    out
}

/// sudo skips files in an include directory whose name ends in `~` or
/// contains a `.` (sudoers(5), "Including other files from within sudoers"),
/// so backups such as `90-users.dpkg-old` are not active rules.
fn sudo_reads(name: &str) -> bool {
    !name.ends_with('~') && !name.contains('.')
}

/// A relative include path is relative to the directory of the file that
/// includes it (sudo 1.9.1 and later).
fn include_path(from: &Path, target: &str) -> PathBuf {
    let t = Path::new(target);
    if t.is_absolute() {
        return t.to_path_buf();
    }
    from.parent().unwrap_or(Path::new("/")).join(t)
}

fn sudo_nopasswd(ctx: &Ctx<'_>) -> Vec<Finding> {
    let mut pending_files: VecDeque<PathBuf> = VecDeque::new();
    let mut pending_dirs: VecDeque<PathBuf> = VecDeque::new();
    pending_files.push_back(PathBuf::from(SUDOERS));
    pending_dirs.push_back(PathBuf::from(SUDOERS_D));
    let mut files_seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut dirs_seen: BTreeSet<PathBuf> = BTreeSet::new();
    let mut nopasswd: Vec<(String, String, usize)> = Vec::new();
    let mut files_read = 0usize;
    // Files or directories that could not be read. They make the Rule
    // `skipped` when nothing failed, and are reported next to any failure
    // instead of hiding NOPASSWD rules already found elsewhere.
    let mut unread: Vec<Finding> = Vec::new();

    while !pending_files.is_empty() || !pending_dirs.is_empty() {
        if let Some(path) = pending_files.pop_front() {
            if !files_seen.insert(path.clone()) {
                continue;
            }
            if files_seen.len() > MAX_SUDOERS_FILES {
                return vec![
                    SUDO_NOPASSWD
                        .finding(ctx, None, None, SUDOERS)
                        .evidence(&format!("{SUDOERS}: too many included files"))
                        .skipped("too many included sudoers files"),
                ];
            }
            let text = match ctx.read_text(&path) {
                Ok(t) => t,
                Err(ReadError::NotFound) => continue,
                Err(e) => {
                    unread.push(SUDO_NOPASSWD.unreadable(ctx, &path, &e));
                    continue;
                }
            };
            files_read += 1;
            let path_str = path.display().to_string();
            for entry in parse_sudoers(&text) {
                match entry {
                    SudoersEntry::Include { path: p, .. } => {
                        pending_files.push_back(include_path(&path, &p));
                    }
                    SudoersEntry::IncludeDir { path: p, .. } => {
                        pending_dirs.push_back(include_path(&path, &p));
                    }
                    SudoersEntry::NoAuthenticate { scope, line } => {
                        nopasswd.push((
                            path_str.clone(),
                            format!("{scope} (Defaults !authenticate)"),
                            line,
                        ));
                    }
                    SudoersEntry::UserSpec {
                        user,
                        nopasswd: true,
                        line,
                    } => nopasswd.push((path_str.clone(), user, line)),
                    SudoersEntry::UserSpec {
                        nopasswd: false, ..
                    } => {}
                }
            }
            continue;
        }
        let dir = pending_dirs.pop_front().expect("pending dir");
        if !dirs_seen.insert(dir.clone()) {
            continue;
        }
        let walk = ctx.walk(&dir, &SUDOERS_WALK);
        if let Some(denied) = walk.denied.first() {
            let key = denied.display().to_string();
            let b = SUDO_NOPASSWD.finding(ctx, None, None, &key);
            unread.push(if ctx.is_root() {
                b.skipped(&format!("cannot list {key}: permission denied"))
            } else {
                b.root().skipped(&format!("needs root: cannot list {key}"))
            });
            continue;
        }
        if walk.truncated {
            return vec![
                SUDO_NOPASSWD
                    .finding(ctx, None, None, SUDOERS)
                    .evidence(&format!("{SUDOERS_D}: too many entries"))
                    .skipped("sudoers directory has too many entries"),
            ];
        }
        let mut found: Vec<PathBuf> = walk
            .entries
            .into_iter()
            .filter(|e| e.meta.file_type().is_file() && e.path.parent() == Some(dir.as_path()))
            .filter(|e| {
                e.path
                    .file_name()
                    .is_some_and(|n| sudo_reads(&n.to_string_lossy()))
            })
            .map(|e| e.path)
            .collect();
        found.sort();
        for file in found {
            pending_files.push_back(file);
        }
    }

    if nopasswd.is_empty() && !unread.is_empty() {
        return unread;
    }
    if nopasswd.is_empty() {
        let evidence = if files_read == 0 {
            format!("{SUDOERS}: no sudoers files found; no NOPASSWD rules")
        } else {
            format!("{SUDOERS}: no NOPASSWD rules ({files_read} files checked)")
        };
        return vec![
            SUDO_NOPASSWD
                .finding(ctx, None, None, SUDOERS)
                .evidence(&evidence)
                .pass(),
        ];
    }
    let mut out: Vec<Finding> = nopasswd
        .into_iter()
        .map(|(path, user, line)| {
            SUDO_NOPASSWD
                .finding(ctx, None, Some(&user), &path)
                .evidence(&format!(
                    "{}:{}: user `{}` has NOPASSWD",
                    escape_invisible(&path),
                    line,
                    escape_invisible(&user)
                ))
                .fail()
        })
        .collect();
    out.extend(unread);
    out
}

fn docker_group(ctx: &Ctx<'_>) -> Vec<Finding> {
    let path = Path::new(GROUP);
    let text = match ctx.read_text(path) {
        Ok(t) => t,
        Err(e) => return vec![DOCKER_GROUP.unreadable(ctx, path, &e)],
    };
    let groups = parse_group(&text);
    let mut users: Vec<(usize, String)> = Vec::new();
    for group in groups.iter().filter(|g| g.name == "docker") {
        for member in &group.members {
            if member != "root" {
                users.push((group.line, member.clone()));
            }
        }
        // A user whose primary group is docker is a member too, without being
        // listed in /etc/group.
        if let Ok(pw) = ctx.read_text(Path::new(PASSWD)) {
            for e in parse_passwd(&pw) {
                if e.gid == group.gid
                    && e.name != "root"
                    && !users.iter().any(|(_, u)| *u == e.name)
                {
                    users.push((group.line, e.name));
                }
            }
        }
    }
    if users.is_empty() {
        return vec![
            DOCKER_GROUP
                .finding(ctx, None, None, GROUP)
                .evidence(&format!("{GROUP}: no non-root user in group `docker`"))
                .pass(),
        ];
    }
    users
        .into_iter()
        .map(|(line, user)| {
            DOCKER_GROUP
                .finding(ctx, None, Some(&user), GROUP)
                .evidence(&format!(
                    "{GROUP}:{line}: user `{}` is in group `docker` (root-equivalent)",
                    escape_invisible(&user)
                ))
                .fail()
        })
        .collect()
}

fn is_login_shell(shell: &str) -> bool {
    let s = shell.trim();
    if s.is_empty() {
        // passwd(5): an empty shell field means /bin/sh.
        return true;
    }
    let base = s.rsplit('/').next().unwrap_or(s);
    !matches!(
        base,
        "nologin" | "false" | "sync" | "shutdown" | "halt" | "reboot"
    )
}

fn login_shells(ctx: &Ctx<'_>) -> Vec<Finding> {
    let path = Path::new(PASSWD);
    let text = match ctx.read_text(path) {
        Ok(t) => t,
        Err(e) => return vec![LOGIN_SHELLS.unreadable(ctx, path, &e)],
    };
    let accounts: Vec<PasswdEntry> = parse_passwd(&text)
        .into_iter()
        .filter(|e| is_login_shell(&e.shell))
        .collect();
    let mut b = LOGIN_SHELLS.finding(ctx, None, None, PASSWD);
    if accounts.is_empty() {
        return vec![
            b.evidence(&format!("{PASSWD}: no account has a login shell"))
                .info(),
        ];
    }
    for e in &accounts {
        b = b.evidence(&format!(
            "{PASSWD}:{}: account `{}` uses shell `{}`",
            e.line,
            escape_invisible(&e.name),
            escape_invisible(&e.shell)
        ));
    }
    vec![b.info()]
}
