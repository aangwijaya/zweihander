//! Group `fs`: setuid/setgid binaries, `/etc` permissions and temp dirs.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use zwei_core::{Category, Exposure, Finding, Severity};

use crate::ctx::{Ctx, WalkEntry, WalkLimits};
use crate::engine::{Rule, RuleDef};

/// The Rules of this group.
pub fn rules() -> Vec<Rule> {
    vec![
        Rule {
            def: &SUID_DANGEROUS,
            run: suid_dangerous,
        },
        Rule {
            def: &SUID_UNKNOWN,
            run: suid_unknown,
        },
        Rule {
            def: &WORLD_WRITABLE_ETC,
            run: world_writable_etc,
        },
        Rule {
            def: &TMP_STICKY,
            run: tmp_sticky,
        },
    ]
}

const SUID_WALK_DIRS: [&str; 7] = [
    "/usr", "/opt", "/home", "/srv", "/tmp", "/var/tmp", "/dev/shm",
];
const TEMP_DIRS: [&str; 3] = ["/tmp", "/var/tmp", "/dev/shm"];
const ETC_DIR: &str = "/etc";
const WALK_KEY: &str = "/";
const FS_WALK: WalkLimits = WalkLimits {
    max_entries: 300_000,
    max_depth: 128,
};

/// Shells and interpreters with a documented privilege-escalation shell in
/// GTFOBins (https://gtfobins.github.io/). This is a subset limited to shells
/// and interpreters; other GTFOBins utilities are handled by the allowlist.
const GTFOBINS_SHELLS: &[&str] = &[
    "ash", "awk", "bash", "busybox", "csh", "dash", "ed", "emacs", "env", "expect", "fish", "gawk",
    "ksh", "less", "lua", "man", "mawk", "mksh", "more", "nawk", "node", "nodejs", "nvim", "perl",
    "php", "python", "python2", "python3", "ruby", "sash", "sh", "tcsh", "tclsh", "vi", "vim",
    "wish", "zsh",
];

/// Shell and interpreter names can carry a version suffix (`python3.12`,
/// `lua5.4`, `perl5.36`); treat those as the same GTFOBins binary.
fn is_gtfobins_shell(name: &str) -> bool {
    if GTFOBINS_SHELLS.contains(&name) {
        return true;
    }
    for base in [
        "python", "perl", "ruby", "php", "lua", "expect", "tclsh", "wish",
    ] {
        if let Some(rest) = name.strip_prefix(base)
            && rest.starts_with(|c: char| c.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

/// Standard SUID/SGID system binaries allowed by `fs.suid_unknown`.
///
/// Source: default setuid/setgid binaries shipped by Debian 12 and Ubuntu
/// 24.04 (shadow, sudo, util-linux, iputils, polkit, OpenSSH and dbus) plus
/// the equivalent tools on other common Linux distributions. Allowlisted
/// names are only accepted from the distribution binary and library
/// directories (`/usr/bin`, `/usr/sbin`, `/usr/lib`, `/usr/lib64`,
/// `/usr/libexec`, `/bin`, `/sbin`, `/lib`, `/lib64`); a copy in `/usr/local`,
/// `/home`, `/opt`, `/srv` or a temp directory is still reported. Seen on
/// Ubuntu 26.04 (2026-12-17): `sudo.ws` (sudo next to sudo-rs),
/// `pam_extrausers_chkpwd` (libpam-extrausers) and landscape's `apt-update`;
/// `utempter`, `dotlockfile` and `plocate` are setgid helpers of libutempter0,
/// liblockfile-bin and plocate on Debian and Ubuntu.
const SUID_ALLOWLIST: &[&str] = &[
    "Xorg",
    "apt-update",
    "at",
    "bsd-write",
    "chage",
    "chfn",
    "chsh",
    "chrome-sandbox",
    "crontab",
    "dotlockfile",
    "dbus-daemon-launch-helper",
    "ecryptfs-mount-private",
    "expiry",
    "fusermount",
    "fusermount3",
    "gpasswd",
    "kdesu",
    "ksu",
    "lppasswd",
    "lxc-user-nic",
    "mount",
    "mount.cifs",
    "mount.ecryptfs",
    "mount.fuse",
    "mount.nfs",
    "mount.nfs4",
    "newgidmap",
    "newgrp",
    "newuidmap",
    "ntfs-3g",
    "pam_extrausers_chkpwd",
    "passwd",
    "ping",
    "ping6",
    "pkexec",
    "plocate",
    "polkit-agent-helper-1",
    "pppd",
    "qemu-bridge-helper",
    "screen",
    "sg",
    "snap-confine",
    "ssh-agent",
    "ssh-keysign",
    "staprun",
    "su",
    "sudo",
    "sudo.ws",
    "traceroute",
    "traceroute6",
    "umount",
    "unix_chkpwd",
    "unix2_chkpwd",
    "utempter",
    "wall",
    "write",
];

static SUID_DANGEROUS: RuleDef = RuleDef {
    id: "fs.suid_dangerous",
    category: Category::Filesystem,
    severity: Severity::Critical,
    exposure: Exposure::Local,
    cwe: &["CWE-269"],
    owasp: &[],
    title: (
        "Dangerous SUID or SGID binary",
        "Binary SUID atau SGID berbahaya",
    ),
    description: (
        "A setuid binary that is a shell or interpreter, or any setuid/setgid file in a temporary directory, lets a local user gain the owner's privileges, usually root. The shell and interpreter names come from the GTFOBins subset of binaries with a documented privilege-escalation shell.",
        "Binary setuid yang berupa shell atau interpreter, atau file setuid/setgid apa pun di direktori sementara, membuat user lokal mendapatkan hak pemiliknya, biasanya root. Nama shell dan interpreter diambil dari subset GTFOBins, yaitu binary dengan shell eskalasi hak yang terdokumentasi.",
    ),
    remediation: (
        "Remove the setuid/setgid bit (`chmod ug-s <file>`) or delete the binary, and install shells and interpreters with normal modes.",
        "Hapus bit setuid/setgid (`chmod ug-s <file>`) atau hapus binary-nya, dan pasang shell serta interpreter dengan mode biasa.",
    ),
};

static SUID_UNKNOWN: RuleDef = RuleDef {
    id: "fs.suid_unknown",
    category: Category::Filesystem,
    severity: Severity::Medium,
    exposure: Exposure::Local,
    cwe: &["CWE-732"],
    owasp: &[],
    title: (
        "Unknown SUID or SGID binary",
        "Binary SUID atau SGID tidak dikenal",
    ),
    description: (
        "A setuid or setgid binary outside the allowlist of standard system binaries can be an unintended privilege-escalation path. The allowlist is kept in this Rule file with its source.",
        "Binary setuid atau setgid di luar allowlist binary sistem standar bisa menjadi jalur eskalasi hak yang tidak disengaja. Allowlist disimpan di file Rule ini beserta sumbernya.",
    ),
    remediation: (
        "Confirm the binary needs the setuid/setgid bit; otherwise remove it (`chmod ug-s <file>`). If it is legitimate, add it to the Rule allowlist with its source.",
        "Pastikan binary itu memang butuh bit setuid/setgid; jika tidak, hapus (`chmod ug-s <file>`). Jika sah, tambahkan ke allowlist Rule beserta sumbernya.",
    ),
};

static WORLD_WRITABLE_ETC: RuleDef = RuleDef {
    id: "fs.world_writable_etc",
    category: Category::Filesystem,
    severity: Severity::High,
    exposure: Exposure::Local,
    cwe: &["CWE-732"],
    owasp: &[],
    title: ("World-writable file in /etc", "File world-writable di /etc"),
    description: (
        "A world-writable file in /etc lets any local user change system configuration, including account and service settings, and gain root.",
        "File world-writable di /etc membuat user lokal mana pun bisa mengubah konfigurasi sistem, termasuk pengaturan akun dan layanan, lalu mendapatkan root.",
    ),
    remediation: (
        "Remove the world-write bit (`chmod o-w <file>`) and check who changed it.",
        "Hapus bit tulis untuk other (`chmod o-w <file>`) dan periksa siapa yang mengubahnya.",
    ),
};

static TMP_STICKY: RuleDef = RuleDef {
    id: "fs.tmp_sticky",
    category: Category::Filesystem,
    severity: Severity::Medium,
    exposure: Exposure::Local,
    cwe: &["CWE-377"],
    owasp: &[],
    title: (
        "Temporary directory lacks the sticky bit",
        "Direktori sementara tidak punya sticky bit",
    ),
    description: (
        "Without the sticky bit on a shared temporary directory, any user can rename or delete files owned by other users, which can lead to denial of service or hijacking of predictable file names.",
        "Tanpa sticky bit di direktori sementara bersama, user mana pun bisa mengganti nama atau menghapus file milik user lain, yang bisa menyebabkan layanan terganggu atau pembajakan nama file yang mudah ditebak.",
    ),
    remediation: (
        "Set the sticky bit (`chmod +t <dir>` or mode 1777) on /tmp, /var/tmp and /dev/shm.",
        "Pasang sticky bit (`chmod +t <dir>` atau mode 1777) di /tmp, /var/tmp, dan /dev/shm.",
    ),
};

struct WalkOutcome {
    entries: Vec<WalkEntry>,
    incomplete: Vec<Finding>,
}

const SYSTEM_BIN_DIRS: [&str; 9] = [
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/lib/",
    "/usr/lib64/",
    "/usr/libexec/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
];

fn relative_depth(path: &Path, dir: &str) -> usize {
    path.strip_prefix(dir)
        .map(|rel| rel.components().count())
        .unwrap_or(usize::MAX)
}

fn root_uid(ctx: &Ctx<'_>) -> u32 {
    ctx.lstat(Path::new("/")).map(|m| m.uid()).unwrap_or(0)
}

fn walk_dirs(def: &RuleDef, ctx: &Ctx<'_>, dirs: &[&str], limits: WalkLimits) -> WalkOutcome {
    let mut entries = Vec::new();
    let mut incomplete = Vec::new();
    for dir in dirs {
        let walk = ctx.walk(Path::new(dir), &limits);
        // A locked work dir inside rootless container storage hides nothing
        // the SUID Rules report, so it does not make the walk incomplete.
        let denied: Vec<&std::path::PathBuf> = walk
            .denied
            .iter()
            .filter(|d| !in_rootless_storage(d))
            .collect();
        if let Some(first) = denied.first() {
            let key = first.display().to_string();
            let mut b = def.finding(ctx, None, None, &key);
            for denied in &denied {
                b = b.evidence(&format!("{}: cannot list directory", denied.display()));
            }
            incomplete.push(if ctx.is_root() {
                b.skipped(&format!("{key}: permission denied"))
            } else {
                b.root().skipped(&format!("needs root: cannot list {key}"))
            });
        }
        if walk.truncated {
            incomplete.push(
                def.finding(ctx, None, None, dir)
                    .evidence(&format!("{dir}: walk stopped at entry cap"))
                    .skipped("directory walk truncated at entry cap"),
            );
        }
        let depth_limited = walk
            .entries
            .iter()
            .filter(|entry| {
                entry.meta.file_type().is_dir()
                    && relative_depth(&entry.path, dir) >= limits.max_depth
            })
            .count();
        if depth_limited > 0 {
            incomplete.push(
                def.finding(ctx, None, None, dir)
                    .evidence(&format!(
                        "{dir}: {depth_limited} directories at depth limit {} were not walked",
                        limits.max_depth
                    ))
                    .skipped("directory walk truncated at depth limit"),
            );
        }
        entries.extend(walk.entries);
    }
    WalkOutcome {
        entries,
        incomplete,
    }
}

fn is_temp(path: &Path) -> bool {
    TEMP_DIRS.iter().any(|dir| path.starts_with(dir))
}

/// Image layers of rootless Podman and Docker under a home directory. They
/// hold copies of every distribution's setuid binaries (`chfn`, `su`, ...)
/// owned by the user's subordinate uids, which grant no extra privilege on the
/// host, so they are not reported as host binaries.
const ROOTLESS_STORAGE: [&str; 2] = ["/.local/share/containers/storage/", "/.local/share/docker/"];

fn in_rootless_storage(path: &Path) -> bool {
    path.starts_with("/home")
        && path
            .to_str()
            .is_some_and(|p| ROOTLESS_STORAGE.iter().any(|d| p.contains(d)))
}

fn allowlisted_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if !SUID_ALLOWLIST.contains(&name) {
        return false;
    }
    let Some(text) = path.to_str() else {
        return false;
    };
    SYSTEM_BIN_DIRS
        .iter()
        .any(|prefix| text.starts_with(prefix))
}

fn bit_label(suid: bool, sgid: bool) -> &'static str {
    match (suid, sgid) {
        (true, true) => "SUID and SGID",
        (true, false) => "SUID",
        (false, true) => "SGID",
        (false, false) => "",
    }
}

/// Decide whether a walked entry is a dangerous SUID/SGID file. `root_uid` is
/// the owner of the scan root: 0 on a real host, the fixture owner under
/// `Ctx::for_test`.
pub fn suid_dangerous_reason(
    name: &str,
    is_file: bool,
    is_temp: bool,
    mode: u32,
    uid: u32,
    root_uid: u32,
) -> Option<String> {
    if !is_file {
        return None;
    }
    let suid = mode & 0o4000 != 0;
    let sgid = mode & 0o2000 != 0;
    if !suid && !sgid {
        return None;
    }
    if is_temp {
        return Some(format!("{} in temporary directory", bit_label(suid, sgid)));
    }
    if suid && is_gtfobins_shell(name) && (uid == 0 || uid == root_uid) {
        return Some(format!(
            "SUID shell/interpreter `{name}` owned by root (GTFOBins)"
        ));
    }
    None
}

fn suid_dangerous(ctx: &Ctx<'_>) -> Vec<Finding> {
    suid_dangerous_with_limits(ctx, FS_WALK)
}

/// Run `fs.suid_dangerous` with explicit walk limits.
pub fn suid_dangerous_with_limits(ctx: &Ctx<'_>, limits: WalkLimits) -> Vec<Finding> {
    let walked = walk_dirs(&SUID_DANGEROUS, ctx, &SUID_WALK_DIRS, limits);
    let root = root_uid(ctx);
    let mut out = Vec::new();
    for entry in &walked.entries {
        if in_rootless_storage(&entry.path) {
            continue;
        }
        let meta = &entry.meta;
        let mode = meta.mode() & 0o7777;
        let name = entry
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        let Some(reason) = suid_dangerous_reason(
            name,
            meta.file_type().is_file(),
            is_temp(&entry.path),
            mode,
            meta.uid(),
            root,
        ) else {
            continue;
        };
        let key = entry.path.display().to_string();
        out.push(
            SUID_DANGEROUS
                .finding(ctx, None, None, &key)
                .evidence(&format!("{key}: mode {mode:04o}: {reason}"))
                .fail(),
        );
    }
    if out.is_empty() {
        if !walked.incomplete.is_empty() {
            return walked.incomplete;
        }
        return vec![
            SUID_DANGEROUS
                .finding(ctx, None, None, WALK_KEY)
                .evidence(&format!(
                    "no dangerous SUID/SGID binaries found in {}",
                    SUID_WALK_DIRS.join(", ")
                ))
                .pass(),
        ];
    }
    out.extend(walked.incomplete);
    out
}

fn suid_unknown(ctx: &Ctx<'_>) -> Vec<Finding> {
    let walked = walk_dirs(&SUID_UNKNOWN, ctx, &SUID_WALK_DIRS, FS_WALK);
    let mut out = Vec::new();
    for entry in &walked.entries {
        if in_rootless_storage(&entry.path) {
            continue;
        }
        let meta = &entry.meta;
        if !meta.file_type().is_file() {
            continue;
        }
        let mode = meta.mode() & 0o7777;
        let suid = mode & 0o4000 != 0;
        let sgid = mode & 0o2000 != 0;
        if !suid && !sgid {
            continue;
        }
        if allowlisted_path(&entry.path) {
            continue;
        }
        let key = entry.path.display().to_string();
        out.push(
            SUID_UNKNOWN
                .finding(ctx, None, None, &key)
                .evidence(&format!(
                    "{key}: mode {mode:04o}: {} binary is not in the allowlist",
                    bit_label(suid, sgid)
                ))
                .fail(),
        );
    }
    if out.is_empty() {
        if !walked.incomplete.is_empty() {
            return walked.incomplete;
        }
        return vec![
            SUID_UNKNOWN
                .finding(ctx, None, None, WALK_KEY)
                .evidence(&format!(
                    "all SUID/SGID binaries in {} are in the allowlist ({} entries checked)",
                    SUID_WALK_DIRS.join(", "),
                    walked.entries.len()
                ))
                .pass(),
        ];
    }
    out.extend(walked.incomplete);
    out
}

fn world_writable_etc(ctx: &Ctx<'_>) -> Vec<Finding> {
    let walked = walk_dirs(&WORLD_WRITABLE_ETC, ctx, &[ETC_DIR], FS_WALK);
    let mut out = Vec::new();
    for entry in &walked.entries {
        let meta = &entry.meta;
        if meta.file_type().is_symlink() {
            continue;
        }
        let mode = meta.mode() & 0o7777;
        if mode & 0o002 == 0 {
            continue;
        }
        let key = entry.path.display().to_string();
        out.push(
            WORLD_WRITABLE_ETC
                .finding(ctx, None, None, &key)
                .evidence(&format!("{key}: mode {mode:04o} is world-writable"))
                .fail(),
        );
    }
    if out.is_empty() {
        if !walked.incomplete.is_empty() {
            return walked.incomplete;
        }
        return vec![
            WORLD_WRITABLE_ETC
                .finding(ctx, None, None, ETC_DIR)
                .evidence(&format!(
                    "{ETC_DIR}: no world-writable files found ({} entries checked)",
                    walked.entries.len()
                ))
                .pass(),
        ];
    }
    out.extend(walked.incomplete);
    out
}

fn tmp_sticky(ctx: &Ctx<'_>) -> Vec<Finding> {
    let mut out = Vec::new();
    for dir in TEMP_DIRS {
        let path = Path::new(dir);
        let full = match ctx.resolve(path) {
            Ok(full) => full,
            Err(e) => {
                out.push(TMP_STICKY.unreadable(ctx, path, &e));
                continue;
            }
        };
        let meta = match fs::metadata(&full) {
            Ok(meta) => meta,
            Err(e) => {
                let b = TMP_STICKY.finding(ctx, None, None, dir);
                out.push(if e.kind() == io::ErrorKind::PermissionDenied {
                    b.root().skipped(&format!("needs root: cannot stat {dir}"))
                } else if e.kind() == io::ErrorKind::NotFound {
                    b.skipped(&format!("{dir}: not found"))
                } else {
                    b.skipped(&format!("{dir}: {e}"))
                });
                continue;
            }
        };
        let mode = meta.mode() & 0o7777;
        let b = TMP_STICKY
            .finding(ctx, None, None, dir)
            .evidence(&format!("{dir}: mode {mode:04o}"));
        if !meta.file_type().is_dir() {
            out.push(b.evidence(&format!("{dir}: not a directory")).fail());
        } else if mode & 0o1000 != 0 {
            out.push(b.evidence(&format!("{dir}: sticky bit is set")).pass());
        } else {
            out.push(b.evidence(&format!("{dir}: sticky bit is missing")).fail());
        }
    }
    out
}
