//! M6.4: policy checks over `.github/workflows/` and `deny.toml`. Plain string checks, no YAML parser.

use std::fs;
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn workflows() -> Vec<(String, String)> {
    let dir = root().join(".github/workflows");
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir).expect("workflows dir") {
        let path = entry.unwrap().path();
        let ext = path.extension().and_then(|e| e.to_str());
        if matches!(ext, Some("yml" | "yaml")) {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            out.push((name, fs::read_to_string(&path).unwrap()));
        }
    }
    assert!(!out.is_empty(), "no workflow files found");
    out
}

fn ci() -> String {
    fs::read_to_string(root().join(".github/workflows/ci.yml")).expect("ci.yml")
}

/// The line without a trailing ` # comment`.
fn code(line: &str) -> &str {
    line.split(" #").next().unwrap_or(line).trim_end()
}

/// Split the `jobs:` section into (job name, body) by the two-space-indented keys.
fn jobs(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut in_jobs = false;
    for line in text.lines() {
        if line.starts_with("jobs:") {
            in_jobs = true;
            continue;
        }
        if !in_jobs {
            continue;
        }
        let is_key = line.starts_with("  ")
            && !line.starts_with("   ")
            && line.trim_end().ends_with(':')
            && !line.trim_start().starts_with('#');
        if is_key {
            out.push((line.trim().trim_end_matches(':').to_string(), String::new()));
        } else if let Some((_, body)) = out.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    out
}

#[test]
fn every_uses_is_pinned_to_a_commit_sha() {
    for (name, text) in workflows() {
        for line in text.lines() {
            let line = code(line);
            let t = line.trim_start().trim_start_matches("- ");
            let Some(rest) = t.strip_prefix("uses:") else {
                continue;
            };
            let spec = rest.trim().trim_matches(['"', '\'']);
            let (_, r) = spec
                .split_once('@')
                .unwrap_or_else(|| panic!("{name}: `uses: {spec}` has no @ref"));
            assert!(
                r.len() == 40 && r.chars().all(|c| c.is_ascii_hexdigit()),
                "{name}: `uses: {spec}` is not pinned to a 40-hex commit SHA"
            );
        }
    }
}

#[test]
fn every_checkout_disables_persisted_credentials() {
    for (name, text) in workflows() {
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            if !code(line).contains("uses: actions/checkout@") {
                continue;
            }
            let ok = lines[i + 1..]
                .iter()
                .take_while(|l| !l.trim_start().starts_with("- "))
                .any(|l| code(l).trim() == "persist-credentials: false");
            assert!(
                ok,
                "{name}: checkout at line {} lacks persist-credentials: false",
                i + 1
            );
        }
    }
}

#[test]
fn ci_runs_deny_audit_self_scan_and_uploads_sarif() {
    let text = ci();
    assert!(
        text.contains("cargo deny check"),
        "missing cargo deny check"
    );
    assert!(text.contains("cargo audit"), "missing cargo audit");
    assert!(
        text.lines()
            .any(|l| l.contains("zwei code .") && l.contains("--fail-on high")),
        "missing `zwei code . ... --fail-on high`"
    );
    assert!(text.contains("upload-sarif@"), "missing upload-sarif");
}

#[test]
fn security_events_write_only_in_self_scan() {
    for (name, text) in workflows() {
        if name == "ci.yml" {
            continue;
        }
        assert!(
            !text.contains("security-events: write"),
            "{name} grants security-events: write"
        );
    }
    let text = ci();
    let top: Vec<&str> = text
        .lines()
        .take_while(|l| !l.starts_with("jobs:"))
        .collect();
    let top_perms: Vec<&str> = top
        .iter()
        .skip_while(|l| !l.starts_with("permissions:"))
        .skip(1)
        .take_while(|l| l.starts_with(' '))
        .map(|l| l.trim())
        .collect();
    assert_eq!(top_perms, ["contents: read"], "top-level permissions");
    let js = jobs(&text);
    assert!(js.iter().any(|(j, _)| j == "self-scan"), "no self-scan job");
    for (job, body) in &js {
        let has = body.contains("security-events: write");
        assert_eq!(
            has,
            job == "self-scan",
            "security-events: write in job `{job}`"
        );
    }
}

#[test]
fn deny_toml_has_the_four_sections() {
    let text = fs::read_to_string(root().join("deny.toml")).expect("deny.toml");
    for s in ["[licenses]", "[bans]", "[sources]", "[advisories]"] {
        assert!(text.lines().any(|l| l.trim() == s), "deny.toml lacks {s}");
    }
}

#[test]
fn a_macos_job_runs_cargo_install_locked() {
    let text = ci();
    let ok = jobs(&text)
        .iter()
        .any(|(_, b)| b.contains("runs-on: macos-") && b.contains("cargo install --locked"));
    assert!(ok, "no macos- job running `cargo install --locked`");
}

/// The self-scan job keeps going after the scan so the SARIF is uploaded, then
/// fails on the saved exit code: a failing scan can never turn the job green.
#[test]
fn self_scan_fails_the_job_when_the_scan_fails() {
    let text = ci();
    let js = jobs(&text);
    let (_, body) = js
        .iter()
        .find(|(j, _)| j == "self-scan")
        .expect("self-scan job");
    assert!(
        body.contains("echo \"code=$?\" >> \"$GITHUB_OUTPUT\""),
        "the scan's exit code must be saved"
    );
    let last = body.split("      - ").last().expect("self-scan has steps");
    assert!(
        last.contains("if: always()")
            && last.contains("steps.scan.outputs.code")
            && last.contains("exit 1"),
        "the last self-scan step must fail on a non-zero scan code: {last}"
    );
}

/// The SARIF upload needs a token that can write security events, which
/// pull requests from forks never have.
#[test]
fn sarif_upload_skips_pull_requests_from_forks() {
    let text = ci();
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|l| l.contains("upload-sarif@"))
        .expect("upload-sarif step");
    let step_start = (0..at)
        .rev()
        .find(|&i| lines[i].trim_start().starts_with("- "))
        .expect("step start");
    let step = lines[step_start..=at].join("\n");
    assert!(
        step.contains("github.event.pull_request.head.repo.full_name == github.repository"),
        "upload must be guarded against fork pull requests: {step}"
    );
}

/// cargo-deny must deny, not warn, and no advisory may be silenced: a
/// vulnerable dependency is fixed by upgrading, never by an ignore list.
#[test]
fn deny_toml_denies_and_ignores_no_advisory() {
    let text = fs::read_to_string(root().join("deny.toml")).expect("deny.toml");
    let keys: Vec<String> = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").replace(' ', ""))
        .filter(|l| !l.is_empty())
        .collect();
    assert!(
        keys.iter().any(|l| l == "wildcards=\"deny\""),
        "wildcards must be deny"
    );
    assert!(
        !keys.iter().any(|l| l.starts_with("ignore=")),
        "deny.toml must not ignore advisories"
    );
}

/// The macOS job runs on pushes to dev and main, not on pull requests, so a
/// full macOS queue cannot fail a pull request's CI.
#[test]
fn macos_job_skips_pull_requests() {
    let text = ci();
    let js = jobs(&text);
    let (_, body) = js
        .iter()
        .find(|(_, b)| b.contains("runs-on: macos-"))
        .expect("macos job");
    assert!(
        body.lines()
            .any(|l| code(l).trim() == "if: github.event_name != 'pull_request'"),
        "the macOS job must skip pull requests"
    );
    assert!(
        text.lines()
            .any(|l| code(l).trim() == "branches: [dev, main]"),
        "pushes to dev and main must still run CI"
    );
}

// ---- M6.5: release.yml ----

fn release() -> String {
    fs::read_to_string(root().join(".github/workflows/release.yml")).expect("release.yml")
}

fn job(text: &str, name: &str) -> String {
    jobs(text)
        .into_iter()
        .find(|(j, _)| j == name)
        .unwrap_or_else(|| panic!("no `{name}` job"))
        .1
}

const WRITE_PERMS: [&str; 4] = [
    "contents: write",
    "id-token: write",
    "attestations: write",
    "artifact-metadata: write",
];

#[test]
fn release_triggers_only_on_version_tags() {
    let text = release();
    let on: Vec<&str> = text
        .lines()
        .map(code)
        .skip_while(|l| *l != "on:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' '))
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(on, ["push:", "tags: ['v*']"], "release.yml triggers");
    assert!(!text.contains("pull_request"), "no pull_request trigger");
    assert!(!text.contains("branches"), "no branch trigger");
}

#[test]
fn release_builds_both_musl_targets_locked() {
    let text = release();
    let build = job(&text, "build");
    assert!(
        build.contains("runs-on: ${{ matrix.runner }}"),
        "matrix runner"
    );
    let lines: Vec<&str> = build.lines().map(|l| code(l).trim()).collect();
    for (runner, target) in [
        ("ubuntu-24.04", "x86_64-unknown-linux-musl"),
        ("ubuntu-24.04-arm", "aarch64-unknown-linux-musl"),
    ] {
        let at = lines
            .iter()
            .position(|l| *l == format!("target: {target}"))
            .unwrap_or_else(|| panic!("target {target} not in the matrix"));
        assert_eq!(
            lines[at - 1],
            format!("- runner: {runner}"),
            "{target} must run on {runner}"
        );
    }
    let cmd = build
        .lines()
        .map(code)
        .find(|l| l.contains("cargo build"))
        .expect("cargo build step");
    for want in ["--release", "--locked", "-p zwei-tui", "--target"] {
        assert!(cmd.contains(want), "build command lacks {want}: {cmd}");
    }
}

#[test]
fn release_publishes_checksums_and_attests_archives() {
    let text = release();
    let rel = job(&text, "release");
    assert!(rel.contains("needs: build"), "release needs build");
    assert!(
        rel.lines()
            .any(|l| l.contains("sha256sum zwei-*.tar.gz") && l.contains("> SHA256SUMS")),
        "SHA256SUMS must be produced from the archives"
    );
    let create = rel
        .lines()
        .map(code)
        .find(|l| l.contains("gh release create"))
        .expect("gh release create");
    for want in [
        "\"$GITHUB_REF_NAME\"",
        "--verify-tag",
        "--notes-file notes.md",
        "zwei-*.tar.gz",
        "SHA256SUMS",
    ] {
        assert!(create.contains(want), "release command lacks {want}");
    }
    let lines: Vec<&str> = rel.lines().map(code).collect();
    let at = lines
        .iter()
        .position(|l| l.contains("uses: actions/attest@"))
        .expect("actions/attest step");
    assert!(
        lines[at + 1..]
            .iter()
            .take_while(|l| !l.trim_start().starts_with("- "))
            .any(|l| l.trim() == "subject-path: zwei-*.tar.gz"),
        "attest must cover the archives"
    );
}

#[test]
fn release_write_permissions_only_in_release_job() {
    let text = release();
    let top: Vec<&str> = text
        .lines()
        .take_while(|l| !l.starts_with("jobs:"))
        .skip_while(|l| !l.starts_with("permissions:"))
        .skip(1)
        .take_while(|l| l.starts_with(' '))
        .map(|l| l.trim())
        .collect();
    assert_eq!(top, ["contents: read"], "top-level permissions");
    let js = jobs(&text);
    let names: Vec<&str> = js.iter().map(|(j, _)| j.as_str()).collect();
    assert_eq!(names, ["build", "release"]);
    for (job, body) in &js {
        for p in WRITE_PERMS {
            assert_eq!(body.contains(p), job == "release", "`{p}` in job `{job}`");
        }
    }
    assert!(
        !text.contains("secrets."),
        "no secrets other than the token"
    );
}

#[test]
fn release_checks_tag_against_version_before_building() {
    let text = release();
    let build = job(&text, "build");
    let check = build
        .find("workspace version")
        .expect("tag/version check step");
    let cargo = build.find("cargo build").expect("cargo build");
    assert!(check < cargo, "the tag check must come before the build");
    assert!(
        build.contains("\"$TAG\" != \"v$version\""),
        "the check compares the tag with v + version"
    );
    let cmp = build.find("\"$TAG\" != \"v$version\"").unwrap();
    let then = build[cmp..].find("then").expect("then") + cmp;
    let fi = build[then..].find("\n          fi").expect("fi") + then;
    let body = &build[then..fi];
    assert!(
        body.contains("exit 1") && !body.contains("exit 0"),
        "a mismatching tag must fail the step with a non-zero exit"
    );
}

/// The files the Archive step copies next to the binary, joining `\` continuation lines.
fn archived_files(build: &str) -> Vec<String> {
    let mut cmd = String::new();
    let mut lines = build
        .lines()
        .map(code)
        .skip_while(|l| !l.trim_start().starts_with("cp \"target/"));
    for l in lines.by_ref() {
        let l = l.trim();
        cmd.push(' ');
        cmd.push_str(l.trim_end_matches('\\'));
        if !l.ends_with('\\') {
            break;
        }
    }
    let words: Vec<&str> = cmd.split_whitespace().collect();
    assert!(
        words.len() > 3,
        "no `cp \"target/...\"` in the Archive step"
    );
    assert_eq!(words[0], "cp");
    assert_eq!(
        words[words.len() - 1],
        "\"$dir/\"",
        "cp must copy into the archive folder"
    );
    words[2..words.len() - 1]
        .iter()
        .map(|w| w.to_string())
        .collect()
}

#[test]
fn release_archive_ships_existing_license_and_notices() {
    let build = job(&release(), "build");
    let files = archived_files(&build);
    for f in &files {
        assert!(
            root().join(f).is_file(),
            "the Archive step copies `{f}`, which is not in the repo"
        );
    }
    for want in [
        "LICENSE",
        "NOTICE",
        "crates/zwei-code/rules/NOTICE-gitleaks",
        "README.md",
        "CHANGELOG.md",
    ] {
        assert!(
            files.iter().any(|f| f == want),
            "the archive must ship {want}"
        );
    }
}
