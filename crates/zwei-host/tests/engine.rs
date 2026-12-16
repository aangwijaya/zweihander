//! M7.1 acceptance: the Rule engine, `Ctx`, the command runner and `HostInfo`.

mod common;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use common::{copy_fixture, fixture, my_uid, temp_dir};
use zwei_core::{Area, Category, Exposure, Finding, ScanEvent, Severity, Status, Target};
use zwei_host::engine::{self, Rule, RuleDef};
use zwei_host::runner::{ALLOWED_COMMANDS, CannedRunner, CmdError, CommandRunner, SystemRunner};
use zwei_host::{Ctx, ReadError, WalkLimits, host_info, rules};

static PANIC_DEF: RuleDef = RuleDef {
    id: "kernel.test_panic",
    category: Category::Kernel,
    severity: Severity::Low,
    exposure: Exposure::Local,
    cwe: &["CWE-703"],
    owasp: &[],
    title: ("Rule that panics", "Rule yang panic"),
    description: ("Test only.", "Hanya untuk test."),
    remediation: ("None.", "Tidak ada."),
};

fn panics(_: &Ctx<'_>) -> Vec<Finding> {
    panic!("boom from a test Rule near root:$6$FAKEsalt$FAKEhash")
}

fn uid0() -> Rule {
    rules::all()
        .into_iter()
        .find(|r| r.def.id == "accounts.uid0")
        .expect("accounts.uid0 is registered")
}

fn run_uid0(root: &Path) -> Vec<Finding> {
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root.to_path_buf(), my_uid(), &runner);
    engine::run_rule(&uid0(), &ctx)
}

#[test]
fn a_panicking_rule_becomes_error_and_the_scan_continues() {
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(fixture("uid0_pass"), my_uid(), &runner);
    let rules = vec![
        Rule {
            def: &PANIC_DEF,
            run: panics,
        },
        uid0(),
    ];
    let mut events = Vec::new();
    let report = engine::scan(&ctx, &rules, |e| {
        events.push(e.clone());
        Ok(())
    })
    .expect("scan");

    assert_eq!(report.findings.len(), 2, "{:#?}", report.findings);
    let err = &report.findings[0];
    assert_eq!(err.rule_id, "kernel.test_panic");
    assert_eq!(err.status, Status::Error);
    assert_eq!(err.area, Area::Host);
    // The panic message may quote parsed data (here a fake shadow hash), so it
    // stays on stderr and never reaches the Report.
    let json = serde_json::to_string(err).expect("finding json");
    assert!(!json.contains("FAKEhash"), "{json}");
    assert!(!json.contains("boom from a test Rule"), "{json}");
    assert!(
        err.evidence.iter().any(|e| e.contains("rule panicked")),
        "{:?}",
        err.evidence
    );
    let ok = &report.findings[1];
    assert_eq!(ok.rule_id, "accounts.uid0");
    assert_eq!(ok.status, Status::Pass);

    assert!(matches!(
        events.first(),
        Some(ScanEvent::Started { total_rules: 2, .. })
    ));
    assert!(matches!(events.last(), Some(ScanEvent::Finished { .. })));
    let progress = events
        .iter()
        .filter(|e| matches!(e, ScanEvent::Progress { .. }))
        .count();
    assert_eq!(progress, 2);
    assert!(matches!(report.targets.as_slice(), [Target::Host(_)]));
    assert_eq!(report.version, zwei_core::REPORT_VERSION);
}

#[test]
fn uid0_passes_on_a_passwd_with_only_root() {
    let findings = run_uid0(&fixture("uid0_pass"));
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Pass);
    assert_eq!(f.severity, Severity::Critical);
    assert_eq!(f.exposure, Exposure::Local);
    assert_eq!(f.category, Category::Accounts);
    assert!(!f.cwe.is_empty());
}

#[test]
fn uid0_fails_on_a_second_uid0_account() {
    let findings = run_uid0(&fixture("uid0_fail"));
    let failed: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.status == Status::Fail)
        .collect();
    assert_eq!(failed.len(), 1, "{findings:#?}");
    let f = failed[0];
    assert_eq!(f.severity, Severity::Critical);
    assert!(f.evidence.iter().any(|e| e.contains("toor")), "{f:#?}");
    // The password field is never copied into evidence.
    assert!(!f.evidence.iter().any(|e| e.contains(":x:")), "{f:#?}");
    assert!(!f.needs_root);
}

#[test]
fn uid0_text_follows_lang() {
    let runner = CannedRunner::new();
    let ctx_en = Ctx::for_test(fixture("uid0_fail"), my_uid(), &runner);
    let ctx_id =
        Ctx::for_test(fixture("uid0_fail"), my_uid(), &runner).with_lang(zwei_core::Lang::Id);
    let en = engine::run_rule(&uid0(), &ctx_en);
    let id = engine::run_rule(&uid0(), &ctx_id);
    assert_eq!(en[0].title, uid0().def.title.0);
    assert_eq!(id[0].title, uid0().def.title.1);
    assert_ne!(en[0].title, id[0].title);
    // Fingerprints do not depend on the language.
    assert_eq!(en[0].fingerprint, id[0].fingerprint);
}

/// True when the process can read a mode-000 file (root, CAP_DAC_OVERRIDE).
fn bypasses_permissions(path: &Path) -> bool {
    fs::read(path).is_ok()
}

#[test]
fn unreadable_data_gives_skipped_needs_root() {
    let root = copy_fixture("uid0_pass");
    let passwd = root.join("etc/passwd");
    fs::set_permissions(&passwd, fs::Permissions::from_mode(0o000)).expect("chmod");
    if bypasses_permissions(&passwd) {
        eprintln!("skipping: running with permission override (root)");
        return;
    }

    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root.clone(), my_uid(), &runner);
    assert_eq!(
        ctx.read(Path::new("/etc/passwd")),
        Err(ReadError::NeedsRoot)
    );

    let findings = engine::run_rule(&uid0(), &ctx);
    assert_eq!(findings.len(), 1, "{findings:#?}");
    let f = &findings[0];
    assert_eq!(f.status, Status::Skipped);
    assert!(f.needs_root);
    assert!(
        f.evidence.iter().any(|e| e.contains("needs root")),
        "{:?}",
        f.evidence
    );
}

#[test]
fn ctx_read_stays_under_root_and_refuses_symlinks() {
    let root = temp_dir("read");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/real"), "data\n").unwrap();
    symlink(root.join("etc/real"), root.join("etc/link")).unwrap();
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root.clone(), my_uid(), &runner);

    assert_eq!(ctx.read(Path::new("/etc/real")).unwrap(), b"data\n");
    assert!(matches!(
        ctx.read(Path::new("/etc/link")),
        Err(ReadError::Refused(_))
    ));
    assert_eq!(
        ctx.read(Path::new("/etc/missing")),
        Err(ReadError::NotFound)
    );
    // `..` never leaves the root.
    assert!(ctx.read(Path::new("/../../../../etc/passwd")).is_err());
}

#[test]
fn ctx_root_defaults_to_slash() {
    let runner = CannedRunner::new();
    let ctx = Ctx::new(&runner);
    assert_eq!(ctx.root(), Path::new("/"));
}

#[test]
fn walk_does_not_follow_symlinks_and_caps_entries() {
    let root = temp_dir("walk");
    let outside = temp_dir("walk-outside");
    fs::write(outside.join("secret.txt"), "outside\n").unwrap();
    fs::create_dir_all(root.join("srv/app/sub")).unwrap();
    fs::write(root.join("srv/app/a.txt"), "a").unwrap();
    fs::write(root.join("srv/app/sub/b.txt"), "b").unwrap();
    symlink(&outside, root.join("srv/app/escape")).unwrap();

    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(root.clone(), my_uid(), &runner);
    let walk = ctx.walk(Path::new("/srv"), &WalkLimits::default());
    let paths: Vec<String> = walk
        .entries
        .iter()
        .map(|e| e.path.display().to_string())
        .collect();
    assert!(paths.contains(&"/srv/app/a.txt".to_string()), "{paths:?}");
    assert!(
        paths.contains(&"/srv/app/sub/b.txt".to_string()),
        "{paths:?}"
    );
    // The symlink is reported as itself, never descended into.
    assert!(paths.contains(&"/srv/app/escape".to_string()), "{paths:?}");
    assert!(!paths.iter().any(|p| p.contains("secret.txt")), "{paths:?}");
    let escape = walk
        .entries
        .iter()
        .find(|e| e.path.ends_with("escape"))
        .unwrap();
    assert!(escape.meta.file_type().is_symlink());
    assert!(!walk.truncated);

    let capped = ctx.walk(
        Path::new("/srv"),
        &WalkLimits {
            max_entries: 2,
            ..WalkLimits::default()
        },
    );
    assert_eq!(capped.entries.len(), 2);
    assert!(capped.truncated);
}

#[test]
fn the_runner_refuses_a_path_outside_the_allowlist() {
    let runner = SystemRunner::new();
    for program in ["/bin/sh", "sh", "nft", "/usr/sbin/../../bin/sh", "/tmp/nft"] {
        assert_eq!(
            runner.run(program, &["-c", "true"]).map(|_| ()),
            Err(CmdError::NotAllowed),
            "{program}"
        );
    }
    assert_eq!(
        ALLOWED_COMMANDS,
        [
            "/usr/sbin/nft",
            "/usr/sbin/iptables",
            "/usr/sbin/ufw",
            "/usr/sbin/sshd",
            "/usr/bin/ssh",
        ]
    );
}

#[test]
fn canned_runner_returns_canned_output_and_honours_the_allowlist() {
    let runner = CannedRunner::new()
        .with(
            "/usr/sbin/nft",
            &["-j", "list", "ruleset"],
            b"{\"nftables\":[]}",
        )
        .with("/bin/sh", &["-c", "true"], b"never");
    let out = runner
        .run("/usr/sbin/nft", &["-j", "list", "ruleset"])
        .expect("canned");
    assert_eq!(out.stdout, b"{\"nftables\":[]}");
    assert_eq!(out.status, Some(0));
    assert_eq!(
        runner.run("/bin/sh", &["-c", "true"]).map(|_| ()),
        Err(CmdError::NotAllowed)
    );
    assert_eq!(
        runner.run("/usr/sbin/ufw", &["status"]).map(|_| ()),
        Err(CmdError::NotFound)
    );
}

#[test]
fn host_info_reads_proc_and_os_release() {
    let runner = CannedRunner::new();
    let ctx = Ctx::for_test(fixture("host"), my_uid(), &runner);
    let info = host_info(&ctx);
    assert_eq!(info.hostname, "fixture-host");
    assert_eq!(info.os, "Ubuntu 24.04 LTS");
    assert_eq!(info.kernel, "6.8.0-fixture");
    assert_eq!(info.euid, 0);
}

#[test]
fn rule_modules_and_ids() {
    let all = rules::all();
    assert!(all.iter().any(|r| r.def.id == "accounts.uid0"));
    for r in &all {
        let group = r.def.id.split('.').next().unwrap();
        assert!(rules::GROUPS.contains(&group), "{}", r.def.id);
        assert!(!r.def.cwe.is_empty(), "{} has no CWE", r.def.id);
        assert!(!r.def.title.0.is_empty() && !r.def.title.1.is_empty());
    }
    assert_eq!(
        rules::GROUPS,
        [
            "accounts", "ssh", "fs", "network", "kernel", "firewall", "deploy"
        ]
    );
}

#[test]
fn select_filters_by_group() {
    let rules = vec![
        Rule {
            def: &PANIC_DEF,
            run: panics,
        },
        uid0(),
    ];
    let only = engine::select(&rules, &["accounts".to_string()]);
    assert_eq!(only.len(), 1);
    assert_eq!(only[0].def.id, "accounts.uid0");
    let k = engine::select(&rules, &["kernel".to_string()]);
    assert_eq!(k.len(), 1);
    assert_eq!(k[0].def.id, "kernel.test_panic");
}

/// `catch_unwind` per Rule needs unwinding: no `panic = "abort"` anywhere.
#[test]
fn no_profile_sets_panic_abort() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    for manifest in [
        crate_dir.join("Cargo.toml"),
        crate_dir.join("../../Cargo.toml"),
    ] {
        let text = fs::read_to_string(&manifest).expect("read Cargo.toml");
        for line in text.lines() {
            let l = line.split('#').next().unwrap_or("").replace(' ', "");
            assert!(
                !(l.starts_with("panic=") && l.contains("abort")),
                "{} sets panic = \"abort\": {line}",
                manifest.display()
            );
        }
    }
}

/// Later M7 nodes put their parsers in `zwei_host::parse::<name>` without
/// touching `lib.rs`, which is outside their fence.
#[test]
fn parse_modules_exist_for_the_rule_nodes() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/parse");
    for m in ["accounts", "nft", "proc_net", "sshd"] {
        assert!(src.join(format!("{m}.rs")).is_file(), "src/parse/{m}.rs");
    }
    let lib = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/lib.rs"),
    )
    .unwrap();
    assert!(lib.contains("pub mod parse;"));
}

/// The real runner clears the environment and never goes through a shell
/// (SPEC, external commands). Checked in the source: no allowlisted program
/// prints its environment.
#[test]
fn system_runner_clears_the_environment_and_uses_no_shell() {
    let src = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/runner.rs"),
    )
    .unwrap();
    let run = src
        .split("impl CommandRunner for SystemRunner")
        .nth(1)
        .expect("SystemRunner impl");
    let run = run
        .split("impl CommandRunner for CannedRunner")
        .next()
        .unwrap();
    let guard = run
        .find("if !is_allowed(program)")
        .expect("allowlist check");
    let spawn = run.find("Command::new(program)").expect("spawn");
    assert!(guard < spawn, "the allowlist is checked before spawning");
    for needed in [".env_clear()", ".stdin(Stdio::null())"] {
        assert!(run.contains(needed), "SystemRunner::run must call {needed}");
    }
    for shell in ["\"sh\"", "\"/bin/sh\"", "\"-c\""] {
        assert!(
            !run.contains(shell),
            "no shell in SystemRunner::run ({shell})"
        );
    }
}
