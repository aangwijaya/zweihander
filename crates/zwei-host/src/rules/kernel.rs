//! Group `kernel`: kernel and network sysctl baseline checks.

use std::path::Path;

use zwei_core::text::escape_invisible;
use zwei_core::{Area, Category, Exposure, Finding, FindingBuilder, Lang, Severity};

use crate::ctx::{Ctx, ReadError};
use crate::engine::{Rule, RuleDef};

/// The Rules of this group.
pub fn rules() -> Vec<Rule> {
    vec![Rule {
        def: &KERNEL_SYSCTL,
        run: sysctl,
    }]
}

static KERNEL_SYSCTL: RuleDef = RuleDef {
    id: "kernel.sysctl",
    category: Category::Kernel,
    severity: Severity::High,
    exposure: Exposure::Local,
    cwe: &["CWE-284"],
    owasp: &[],
    title: ("Kernel sysctl baseline", "Baseline sysctl kernel"),
    description: (
        "Checks kernel and network sysctl parameters against a hardening baseline so local users cannot read kernel memory, abuse ptrace or eBPF, spoof or redirect network traffic, or weaken memory and link protections. Each key becomes its own Finding.",
        "Memeriksa parameter sysctl kernel dan jaringan terhadap baseline hardening agar user lokal tidak bisa membaca memori kernel, menyalahgunakan ptrace atau eBPF, memalsukan atau mengalihkan lalu lintas jaringan, atau melemahkan proteksi memori dan link. Setiap key menjadi Finding sendiri.",
    ),
    remediation: (
        "Set the failing sysctl keys to the baseline values in /etc/sysctl.d/ and apply them with `sysctl --system`; review any exception for a Docker host or a router.",
        "Atur key sysctl yang gagal ke nilai baseline di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`; tinjau pengecualian untuk host Docker atau router.",
    ),
};

#[derive(Clone, Copy)]
enum Check {
    Eq(u32),
    AtLeast(u32),
}

struct SysctlSpec {
    path: &'static str,
    key: &'static str,
    check: Check,
    severity: Severity,
    cwe: &'static str,
    title: (&'static str, &'static str),
    description: (&'static str, &'static str),
    remediation: (&'static str, &'static str),
}

const SYSCTL_SPECS: [SysctlSpec; 14] = [
    SysctlSpec {
        path: "/proc/sys/kernel/randomize_va_space",
        key: "kernel.randomize_va_space",
        check: Check::Eq(2),
        severity: Severity::High,
        cwe: "CWE-693",
        title: (
            "Address space layout randomization is disabled or partial",
            "Randomisasi tata letak ruang alamat nonaktif atau sebagian",
        ),
        description: (
            "kernel.randomize_va_space must be 2 so the stack, heap and shared libraries are randomized. A value of 0 disables ASLR and 1 leaves some regions predictable, making local memory-corruption exploits easier.",
            "kernel.randomize_va_space harus 2 agar stack, heap, dan library bersama diacak. Nilai 0 menonaktifkan ASLR dan 1 membuat sebagian area mudah ditebak, sehingga eksploitasi korupsi memori lokal lebih mudah.",
        ),
        remediation: (
            "Set kernel.randomize_va_space = 2 in /etc/sysctl.d/ and apply it with `sysctl --system`.",
            "Atur kernel.randomize_va_space = 2 di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`.",
        ),
    },
    SysctlSpec {
        path: "/proc/sys/kernel/kptr_restrict",
        key: "kernel.kptr_restrict",
        check: Check::AtLeast(1),
        severity: Severity::Medium,
        cwe: "CWE-200",
        title: (
            "Kernel pointers are exposed to local users",
            "Pointer kernel terekspos ke user lokal",
        ),
        description: (
            "kernel.kptr_restrict below 1 lets local users read kernel pointers from /proc and logs, which weakens kernel address randomization and exposes addresses that help exploits.",
            "kernel.kptr_restrict di bawah 1 membuat user lokal bisa membaca pointer kernel dari /proc dan log, yang melemahkan randomisasi alamat kernel dan membuka alamat yang membantu eksploitasi.",
        ),
        remediation: (
            "Set kernel.kptr_restrict = 1 or 2 in /etc/sysctl.d/ and apply it with `sysctl --system`.",
            "Atur kernel.kptr_restrict = 1 atau 2 di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`.",
        ),
    },
    SysctlSpec {
        path: "/proc/sys/kernel/dmesg_restrict",
        key: "kernel.dmesg_restrict",
        check: Check::Eq(1),
        severity: Severity::Low,
        cwe: "CWE-200",
        title: (
            "Kernel ring buffer is readable by local users",
            "Buffer ring kernel bisa dibaca user lokal",
        ),
        description: (
            "kernel.dmesg_restrict must be 1 so unprivileged users cannot read the kernel ring buffer, which can leak pointer addresses, hardware details and boot-time secrets.",
            "kernel.dmesg_restrict harus 1 agar user tanpa hak khusus tidak bisa membaca buffer ring kernel, yang dapat membocorkan alamat pointer, detail perangkat keras, dan rahasia saat boot.",
        ),
        remediation: (
            "Set kernel.dmesg_restrict = 1 in /etc/sysctl.d/ and apply it with `sysctl --system`.",
            "Atur kernel.dmesg_restrict = 1 di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`.",
        ),
    },
    SysctlSpec {
        path: "/proc/sys/kernel/yama/ptrace_scope",
        key: "kernel.yama.ptrace_scope",
        check: Check::AtLeast(1),
        severity: Severity::Medium,
        cwe: "CWE-269",
        title: (
            "Unprivileged ptrace can attach to any process",
            "Ptrace tanpa hak khusus bisa menempel ke proses mana pun",
        ),
        description: (
            "kernel.yama.ptrace_scope must be at least 1 so a local user cannot ptrace unrelated processes and read or modify their memory; 1 restricts ptrace to descendants or privileged processes.",
            "kernel.yama.ptrace_scope harus minimal 1 agar user lokal tidak bisa melakukan ptrace ke proses lain dan membaca atau mengubah memorinya; 1 membatasi ptrace ke keturunan proses atau proses berhak khusus.",
        ),
        remediation: (
            "Set kernel.yama.ptrace_scope = 1 or higher in /etc/sysctl.d/ and apply it with `sysctl --system`.",
            "Atur kernel.yama.ptrace_scope = 1 atau lebih tinggi di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`.",
        ),
    },
    SysctlSpec {
        path: "/proc/sys/fs/protected_symlinks",
        key: "fs.protected_symlinks",
        check: Check::Eq(1),
        severity: Severity::Medium,
        cwe: "CWE-59",
        title: (
            "Protected symlinks are disabled",
            "Perlindungan symlink dinonaktifkan",
        ),
        description: (
            "fs.protected_symlinks must be 1 so a local user cannot follow a symlink it owns in a sticky world-writable directory, a classic time-of-check/time-of-use attack against privileged programs.",
            "fs.protected_symlinks harus 1 agar user lokal tidak bisa mengikuti symlink miliknya di direktori sticky world-writable, serangan time-of-check/time-of-use klasik terhadap program berhak khusus.",
        ),
        remediation: (
            "Set fs.protected_symlinks = 1 in /etc/sysctl.d/ and apply it with `sysctl --system`.",
            "Atur fs.protected_symlinks = 1 di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`.",
        ),
    },
    SysctlSpec {
        path: "/proc/sys/fs/protected_hardlinks",
        key: "fs.protected_hardlinks",
        check: Check::Eq(1),
        severity: Severity::Medium,
        cwe: "CWE-59",
        title: (
            "Protected hardlinks are disabled",
            "Perlindungan hardlink dinonaktifkan",
        ),
        description: (
            "fs.protected_hardlinks must be 1 so a local user cannot hard-link files it does not own, which can preserve write access to setuid binaries or privileged configuration files.",
            "fs.protected_hardlinks harus 1 agar user lokal tidak bisa membuat hardlink ke file yang bukan miliknya, yang dapat mempertahankan akses tulis ke binary setuid atau file konfigurasi berhak khusus.",
        ),
        remediation: (
            "Set fs.protected_hardlinks = 1 in /etc/sysctl.d/ and apply it with `sysctl --system`.",
            "Atur fs.protected_hardlinks = 1 di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`.",
        ),
    },
    SysctlSpec {
        path: "/proc/sys/fs/suid_dumpable",
        key: "fs.suid_dumpable",
        check: Check::Eq(0),
        severity: Severity::High,
        cwe: "CWE-200",
        title: (
            "Setuid programs may create memory dumps",
            "Program setuid bisa membuat dump memori",
        ),
        description: (
            "fs.suid_dumpable must be 0 so setuid and setgid programs cannot write core dumps, which can expose process memory or create files with elevated ownership.",
            "fs.suid_dumpable harus 0 agar program setuid dan setgid tidak bisa menulis core dump, yang dapat membocorkan memori proses atau membuat file dengan kepemilikan berhak tinggi.",
        ),
        remediation: (
            "Set fs.suid_dumpable = 0 in /etc/sysctl.d/ and apply it with `sysctl --system`.",
            "Atur fs.suid_dumpable = 0 di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`.",
        ),
    },
    SysctlSpec {
        path: "/proc/sys/net/ipv4/tcp_syncookies",
        key: "net.ipv4.tcp_syncookies",
        check: Check::Eq(1),
        severity: Severity::Medium,
        cwe: "CWE-400",
        title: (
            "TCP SYN cookies are disabled",
            "SYN cookie TCP dinonaktifkan",
        ),
        description: (
            "net.ipv4.tcp_syncookies must be 1 so the host keeps accepting legitimate connections under a SYN flood instead of exhausting its SYN backlog.",
            "net.ipv4.tcp_syncookies harus 1 agar host tetap menerima koneksi sah saat dibanjiri SYN dan tidak kehabisan antrean SYN.",
        ),
        remediation: (
            "Set net.ipv4.tcp_syncookies = 1 in /etc/sysctl.d/ and apply it with `sysctl --system`.",
            "Atur net.ipv4.tcp_syncookies = 1 di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`.",
        ),
    },
    SysctlSpec {
        path: "/proc/sys/net/ipv4/conf/all/accept_redirects",
        key: "net.ipv4.conf.all.accept_redirects",
        check: Check::Eq(0),
        severity: Severity::Medium,
        cwe: "CWE-346",
        title: ("ICMP redirects are accepted", "ICMP redirect diterima"),
        description: (
            "net.ipv4.conf.all.accept_redirects must be 0; accepting ICMP redirects lets an attacker on the same network change the routing table and intercept or redirect traffic.",
            "net.ipv4.conf.all.accept_redirects harus 0; menerima ICMP redirect membuat penyerang di jaringan yang sama bisa mengubah tabel rute dan mencegat atau mengalihkan lalu lintas.",
        ),
        remediation: (
            "Set net.ipv4.conf.all.accept_redirects = 0 in /etc/sysctl.d/ and apply it with `sysctl --system`.",
            "Atur net.ipv4.conf.all.accept_redirects = 0 di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`.",
        ),
    },
    SysctlSpec {
        path: "/proc/sys/net/ipv4/conf/all/send_redirects",
        key: "net.ipv4.conf.all.send_redirects",
        check: Check::Eq(0),
        severity: Severity::Medium,
        cwe: "CWE-346",
        title: ("ICMP redirects are sent", "ICMP redirect dikirim"),
        description: (
            "net.ipv4.conf.all.send_redirects should be 0; sending ICMP redirects can alter routes for other hosts. A value of 1 is normal on a Docker host or a router, where forwarding and redirects are part of routing.",
            "net.ipv4.conf.all.send_redirects sebaiknya 0; mengirim ICMP redirect dapat mengubah rute host lain. Nilai 1 wajar di host Docker atau router, tempat forwarding dan redirect adalah bagian dari routing.",
        ),
        remediation: (
            "If this is not a Docker host or a router, set net.ipv4.conf.all.send_redirects = 0 in /etc/sysctl.d/ and apply it with `sysctl --system`.",
            "Jika ini bukan host Docker atau router, atur net.ipv4.conf.all.send_redirects = 0 di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`.",
        ),
    },
    SysctlSpec {
        path: "/proc/sys/net/ipv4/conf/all/accept_source_route",
        key: "net.ipv4.conf.all.accept_source_route",
        check: Check::Eq(0),
        severity: Severity::High,
        cwe: "CWE-346",
        title: (
            "Source-routed packets are accepted",
            "Paket source-routed diterima",
        ),
        description: (
            "net.ipv4.conf.all.accept_source_route must be 0 so the host does not accept packets with source-routed next hops, which attackers can use to bypass routing and spoof source addresses.",
            "net.ipv4.conf.all.accept_source_route harus 0 agar host tidak menerima paket dengan next hop source-routed, yang bisa dipakai penyerang untuk melewati routing dan memalsukan alamat sumber.",
        ),
        remediation: (
            "Set net.ipv4.conf.all.accept_source_route = 0 in /etc/sysctl.d/ and apply it with `sysctl --system`.",
            "Atur net.ipv4.conf.all.accept_source_route = 0 di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`.",
        ),
    },
    SysctlSpec {
        path: "/proc/sys/net/ipv4/conf/all/rp_filter",
        key: "net.ipv4.conf.all.rp_filter",
        check: Check::AtLeast(1),
        severity: Severity::Medium,
        cwe: "CWE-346",
        title: (
            "Reverse path filtering is disabled",
            "Filter jalur balik dinonaktifkan",
        ),
        description: (
            "net.ipv4.conf.all.rp_filter must be at least 1 so the kernel drops packets whose source address is not reachable through the interface they arrived on, limiting source-address spoofing.",
            "net.ipv4.conf.all.rp_filter harus minimal 1 agar kernel membuang paket yang alamat sumbernya tidak bisa dijangkau lewat antarmuka asalnya, sehingga pemalsuan alamat sumber dibatasi.",
        ),
        remediation: (
            "Set net.ipv4.conf.all.rp_filter = 1 or 2 in /etc/sysctl.d/ and apply it with `sysctl --system`.",
            "Atur net.ipv4.conf.all.rp_filter = 1 atau 2 di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`.",
        ),
    },
    SysctlSpec {
        path: "/proc/sys/net/ipv4/ip_forward",
        key: "net.ipv4.ip_forward",
        check: Check::Eq(0),
        severity: Severity::Low,
        cwe: "CWE-284",
        title: ("IPv4 forwarding is enabled", "Forwarding IPv4 diaktifkan"),
        description: (
            "net.ipv4.ip_forward lets the host route packets between interfaces and can expose networks behind it. A value of 1 is normal on a Docker host or a router, where forwarding is required; otherwise it should be 0.",
            "net.ipv4.ip_forward membuat host merutekan paket antar antarmuka dan bisa memaparkan jaringan di belakangnya. Nilai 1 wajar di host Docker atau router, tempat forwarding dibutuhkan; selain itu harus 0.",
        ),
        remediation: (
            "If this is not a Docker host or a router, set net.ipv4.ip_forward = 0 in /etc/sysctl.d/ and apply it with `sysctl --system`.",
            "Jika ini bukan host Docker atau router, atur net.ipv4.ip_forward = 0 di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`.",
        ),
    },
    SysctlSpec {
        path: "/proc/sys/kernel/unprivileged_bpf_disabled",
        key: "kernel.unprivileged_bpf_disabled",
        check: Check::AtLeast(1),
        severity: Severity::High,
        cwe: "CWE-269",
        title: (
            "Unprivileged eBPF is enabled",
            "eBPF tanpa hak khusus diaktifkan",
        ),
        description: (
            "kernel.unprivileged_bpf_disabled must be at least 1 so unprivileged local users cannot load eBPF programs, which have been a source of kernel privilege-escalation bugs and can inspect kernel memory.",
            "kernel.unprivileged_bpf_disabled harus minimal 1 agar user lokal tanpa hak khusus tidak bisa memuat program eBPF, yang pernah menjadi sumber bug eskalasi hak kernel dan bisa memeriksa memori kernel.",
        ),
        remediation: (
            "Set kernel.unprivileged_bpf_disabled = 1 or 2 in /etc/sysctl.d/ and apply it with `sysctl --system`.",
            "Atur kernel.unprivileged_bpf_disabled = 1 atau 2 di /etc/sysctl.d/ dan terapkan dengan `sysctl --system`.",
        ),
    },
];

fn pick(lang: Lang, text: (&'static str, &'static str)) -> &'static str {
    match lang {
        Lang::En => text.0,
        Lang::Id => text.1,
    }
}

fn builder(ctx: &Ctx<'_>, spec: &SysctlSpec) -> FindingBuilder {
    Finding::new(
        KERNEL_SYSCTL.id,
        Area::Host,
        Category::Kernel,
        spec.severity,
        Exposure::Local,
        pick(ctx.lang, spec.title),
    )
    .describe(pick(ctx.lang, spec.description))
    .fix(pick(ctx.lang, spec.remediation))
    .cwe(spec.cwe)
    .subject(None, spec.path)
}

fn baseline_label(check: Check) -> String {
    match check {
        Check::Eq(value) => format!("baseline = {value}"),
        Check::AtLeast(value) => format!("baseline >= {value}"),
    }
}

fn passes(check: Check, value: &str) -> bool {
    let Some(number) = value.trim().parse::<u32>().ok() else {
        return false;
    };
    match check {
        Check::Eq(expected) => number == expected,
        Check::AtLeast(minimum) => number >= minimum,
    }
}

fn sysctl(ctx: &Ctx<'_>) -> Vec<Finding> {
    SYSCTL_SPECS
        .iter()
        .map(|spec| {
            let path = Path::new(spec.path);
            match ctx.read_text(path) {
                Ok(raw) => {
                    let value = raw.trim();
                    let shown: String = value.chars().take(64).collect();
                    let b = builder(ctx, spec).evidence(&format!(
                        "{}: {} = {}; {}",
                        spec.path,
                        spec.key,
                        escape_invisible(&shown),
                        baseline_label(spec.check)
                    ));
                    if passes(spec.check, value) {
                        b.pass()
                    } else {
                        b.fail()
                    }
                }
                Err(ReadError::NeedsRoot) => builder(ctx, spec)
                    .root()
                    .skipped(&format!("needs root: cannot read {}", spec.path)),
                Err(other) => builder(ctx, spec).skipped(&format!("{}: {other}", spec.path)),
            }
        })
        .collect()
}
