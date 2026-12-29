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

/// The `- run:` commands of a job body, without comments.
fn run_cmds(body: &str) -> Vec<String> {
    body.lines()
        .map(|l| code(l).trim())
        .filter_map(|l| l.strip_prefix("- run:"))
        .map(|c| c.trim().to_string())
        .collect()
}

#[test]
fn ci_runs_deny_audit_self_scan_and_uploads_sarif() {
    let text = ci();
    let sc = run_cmds(&job(&text, "supply-chain"));
    assert!(
        sc.iter().any(|c| c == "cargo deny check"),
        "supply-chain must run cargo deny check: {sc:?}"
    );
    assert!(
        sc.iter().any(|c| c == "cargo audit"),
        "supply-chain must run cargo audit: {sc:?}"
    );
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

/// ADR 0015: the static build of `zwei-web`, with the C code of aws-lc, runs on
/// every pull request for both architectures of a release.
#[test]
fn ci_builds_a_static_zwei_web_for_both_musl_targets() {
    let web = job(&ci(), "web-scanner");
    for part in [
        "runner: ubuntu-24.04\n",
        "runner: ubuntu-24.04-arm\n",
        "target: x86_64-unknown-linux-musl\n",
        "target: aarch64-unknown-linux-musl\n",
        "cargo build --release --locked -p zwei-web --target \"$TARGET\"",
        "readelf -l \"$exe\" | grep -q INTERP",
        "cargo test --locked -p zwei-web --test tls_facts --target \"$TARGET\"",
    ] {
        assert!(web.contains(part), "web-scanner job misses `{part}`");
    }
    for skip in ["\n    if:", "continue-on-error", "|| true"] {
        assert!(!web.contains(skip), "web-scanner job must not use `{skip}`");
    }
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

#[test]
fn windows_job_runs_the_tests_outside_pull_requests() {
    let text = ci();
    let js = jobs(&text);
    let (_, body) = js
        .iter()
        .find(|(_, b)| b.contains("runs-on: windows-"))
        .expect("windows job");
    let has = |want: &str| body.lines().any(|l| code(l).trim() == want);
    assert!(
        has("if: github.event_name != 'pull_request'"),
        "the Windows job must skip pull requests"
    );
    assert!(has(
        "- run: cargo test --locked -p zwei-core -p zwei-code -p zwei-tui"
    ));
    assert!(has("run: git config --global core.autocrlf false"));
    assert!(has("rustup toolchain install 1.98.1 --profile minimal"));
}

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
    for want in [
        "--release",
        "--locked",
        "-p zwei-tui",
        "-p zwei-host",
        "--target",
    ] {
        assert!(cmd.contains(want), "build command lacks {want}: {cmd}");
    }
}

#[test]
fn release_publishes_checksums_and_attests_archives() {
    let text = release();
    let rel = job(&text, "release");
    assert!(
        rel.contains("needs: [build, build-windows]"),
        "release needs every archive"
    );
    assert!(
        rel.lines().any(|l| code(l).trim()
            == "sha256sum zwei-*.tar.gz zwei-*.zip install.sh install.ps1 > SHA256SUMS"),
        "SHA256SUMS must be produced from the archives and the install scripts"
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
        "zwei-*.zip",
        "install.sh",
        "install.ps1",
        "SHA256SUMS",
    ] {
        assert!(create.contains(want), "release command lacks {want}");
    }
    let lines: Vec<&str> = rel.lines().map(code).collect();
    let at = lines
        .iter()
        .position(|l| l.contains("uses: actions/attest@"))
        .expect("actions/attest step");
    let step: Vec<&str> = lines[at + 1..]
        .iter()
        .take_while(|l| !l.trim_start().starts_with("- "))
        .map(|l| l.trim())
        .collect();
    assert_eq!(
        step,
        [
            "with:",
            "subject-path: |",
            "zwei-*.tar.gz",
            "zwei-*.zip",
            "install.sh",
            "install.ps1"
        ],
        "attest must cover the archives and the install scripts"
    );
    let at = |needle: &str| rel.find(needle).unwrap_or_else(|| panic!("no {needle}"));
    assert!(
        at("- name: Install scripts") < at("- name: Checksums"),
        "the tag is written before the hashes are taken"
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
    assert_eq!(names, ["build", "build-windows", "release"]);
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
    for name in ["build", "build-windows"] {
        checks_tag_before_building(&job(&release(), name));
    }
}

fn checks_tag_before_building(build: &str) {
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

/// Everything the Archive step's `cp` copies (binaries and files), joining `\` continuation lines.
fn archived_sources(build: &str) -> Vec<String> {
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
    words[1..words.len() - 1]
        .iter()
        .map(|w| w.to_string())
        .collect()
}

/// The repo files the Archive step copies next to the binaries.
fn archived_files(build: &str) -> Vec<String> {
    archived_sources(build)
        .into_iter()
        .filter(|w| !w.starts_with("\"target/"))
        .collect()
}

/// M7W.4: the Windows archive holds `zwei.exe` with a static C runtime and the
/// same documents as the Linux archives; no Host Scanner (ADR 0012).
#[test]
fn release_builds_a_windows_archive_that_needs_no_runtime() {
    let build = job(&release(), "build-windows");
    let lines: Vec<&str> = build.lines().map(|l| code(l).trim()).collect();
    for want in [
        "runs-on: windows-2025",
        "run: git config --global core.autocrlf false",
        "RUSTFLAGS: -C target-feature=+crt-static",
        "run: cargo build --release --locked -p zwei-tui --target x86_64-pc-windows-msvc",
        "if grep -qia vcruntime \"$exe\"; then",
        "dir=\"zwei-$TAG-x86_64-pc-windows-msvc\"",
        "path: zwei-*.zip",
        "if-no-files-found: error",
    ] {
        assert!(lines.contains(&want), "build-windows lacks `{want}`");
    }
    assert!(!build.contains("zwei-host"), "no Host Scanner for Windows");

    let at = |needle: &str| build.find(needle).unwrap_or_else(|| panic!("no {needle}"));
    assert!(at("cargo build") < at("grep -qia vcruntime"));
    assert!(at("grep -qia vcruntime") < at("7z a -tzip"));

    let sources = archived_sources(&build);
    assert_eq!(
        sources[0],
        "\"target/x86_64-pc-windows-msvc/release/zwei.exe\""
    );
    assert_eq!(
        archived_files(&build),
        archived_files(&job(&release(), "build")),
        "both archives ship the same documents"
    );
}

#[test]
fn readme_windows_section_states_scope_and_warning() {
    let text = fs::read_to_string(root().join("README.md")).expect("README.md");
    let section = text
        .split("\n## Windows\n")
        .nth(1)
        .and_then(|rest| rest.split("\n## ").next())
        .expect("README has a Windows section");
    for want in [
        "x86_64-pc-windows-msvc.zip",
        "SHA256SUMS",
        "Get-FileHash",
        "SmartScreen",
        "`zwei coding-agents` and `zwei host` are not available",
        "WSL",
    ] {
        assert!(section.contains(want), "README Windows section: {want}");
    }
}

/// M7.10: every archive holds both `zwei` and the Host Scanner `zwei-host`.
#[test]
fn release_archive_ships_zwei_and_zwei_host() {
    let build = job(&release(), "build");
    let bins: Vec<String> = archived_sources(&build)
        .into_iter()
        .filter(|w| w.starts_with("\"target/"))
        .collect();
    assert_eq!(
        bins,
        [
            "\"target/$TARGET/release/zwei\"",
            "\"target/$TARGET/release/zwei-host\"",
        ],
        "the archive must ship both binaries built for the matrix target"
    );
}

// ---- M7.10: README "Host" section and scripts/m7-acceptance.sh ----

/// The README section under `## Host`, up to the next `## ` heading.
fn readme_host_section() -> String {
    let text = fs::read_to_string(root().join("README.md")).expect("README.md");
    let mut out = String::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with("## ") {
            inside = line.trim() == "## Host";
            continue;
        }
        if inside {
            out.push_str(line);
            out.push('\n');
        }
    }
    assert!(!out.trim().is_empty(), "README.md has no `## Host` section");
    out
}

#[test]
fn readme_host_section_installs_as_root_and_states_limits() {
    let host = readme_host_section();
    for want in [
        "sudo install -o root -g root -m 0755",
        "/usr/local/bin/",
        "zwei host",
        "WSL is not a server",
        "Linux VM or VPS",
    ] {
        assert!(host.contains(want), "README `## Host` lacks `{want}`");
    }
}

/// The code line right after the line equal to `cond` (the branch it takes).
fn line_after<'a>(lines: &'a [String], cond: &str) -> &'a str {
    let i = lines
        .iter()
        .position(|l| l == cond)
        .unwrap_or_else(|| panic!("scripts/m7-acceptance.sh lacks the line `{cond}`"));
    lines.get(i + 1).map(String::as_str).unwrap_or("")
}

#[test]
fn acceptance_script_checks_have_the_right_direction_and_limits() {
    let text = fs::read_to_string(root().join("scripts/m7-acceptance.sh"))
        .expect("scripts/m7-acceptance.sh");
    let lines = code_lines(&text);
    // Step 2: the 10 s limit.
    assert!(
        lines
            .iter()
            .any(|l| l == r#"if [ "$rc" = 0 ] && lt "$total" 10; then"#),
        "step 2 must require exit 0 and under 10 s"
    );
    // Step 6: a scan without sudo.
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with(r#""$HOST_BIN" scan --format json >"$WORK/user.json""#)),
        "step 6 must run zwei-host without sudo"
    );
    // Step 7: the real command pipes jsonl into head -1.
    assert!(
        lines.iter().any(
            |l| l.starts_with(r#""$HOST_BIN" scan "#) && l.contains("--format jsonl | head -1")
        ),
        "step 7 must run zwei-host --format jsonl | head -1"
    );
    assert!(
        lines.iter().any(|l| l == "rc=${PIPESTATUS[0]}"),
        "step 7 must check the exit of zwei-host, not of head"
    );
    // Step 8: 8080 and HOST_IP:8443 must fail, 5432 must not.
    let fw = r#""$WORK/fw.json" >/dev/null"#;
    assert!(
        line_after(
            &lines,
            &format!(r#"if report status firewall.docker_bypass fail ":8080 " {fw}; then"#)
        )
        .starts_with(r#"record PASS "8 docker_bypass fails for -p 8080:80""#),
        "step 8: a failing docker_bypass for 8080 is a PASS"
    );
    assert!(
        line_after(
            &lines,
            &format!(r#"if report status firewall.docker_bypass fail "$HOST_IP:8443 " {fw} ||"#)
        ) == format!(r#"report status firewall.docker_bypass fail "$HOST_IP/32:8443 " {fw}; then"#),
        "step 8: HOST_IP:8443 must also match the iptables `<ip>/32` evidence"
    );
    assert!(
        line_after(
            &lines,
            &format!(r#"report status firewall.docker_bypass fail "$HOST_IP/32:8443 " {fw}; then"#)
        )
        .starts_with("record PASS "),
        "step 8: a failing docker_bypass for HOST_IP:8443 is a PASS"
    );
    assert!(
        line_after(
            &lines,
            &format!(r#"if report status firewall.docker_bypass fail ":5432 " {fw}; then"#)
        )
        .starts_with("record FAIL "),
        "step 8: a failing docker_bypass for 127.0.0.1:5432 is a FAIL"
    );
    // Step 8 is required and must not false-SKIP.
    assert!(
        !lines.iter().any(|l| l.contains(r#"record SKIP "8"#)),
        "step 8 is required: missing setup must FAIL, not SKIP"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("ufw status") && l.contains("| grep")),
        "capture `ufw status` before grep; a pipe under pipefail can SIGPIPE"
    );
}

#[test]
fn acceptance_script_checks_each_step_and_cleans_up() {
    let path = root().join("scripts/m7-acceptance.sh");
    let text = fs::read_to_string(&path).expect("scripts/m7-acceptance.sh");
    assert!(text.starts_with("#!/usr/bin/env bash\n"), "bash shebang");
    let lines = code_lines(&text);
    assert!(
        lines
            .iter()
            .any(|l| l == "set -uo pipefail" || l == "set -euo pipefail"),
        "the script must run with -u and pipefail"
    );
    assert!(
        lines.iter().any(|l| l.starts_with("trap cleanup EXIT")),
        "the script must undo its changes on exit (trap cleanup EXIT)"
    );
    for want in [
        "zwei-host scan --format json",
        "--format jsonl | head -1",
        "--only",
        "firewall.docker_bypass",
        "firewall.active",
        "deploy.app_root",
        "fs.suid_dangerous",
        "deploy.env_readable",
        "needs root",
        "-p 8080:80",
        "-p 127.0.0.1:5432:5432",
        ":8443:443",
        "docker rm -f",
        "chmod g+w /usr/local/bin/zwei-host",
        "chmod g-w /usr/local/bin/zwei-host",
        "unprivileged",
    ] {
        assert!(
            text.contains(want),
            "scripts/m7-acceptance.sh lacks `{want}`"
        );
    }
    for bad in [
        "curl ",
        "wget ",
        "apt-get install",
        "apt install",
        "ufw enable",
        "ufw disable",
    ] {
        assert!(
            !lines.iter().any(|l| l.contains(bad)),
            "scripts/m7-acceptance.sh must not run `{bad}`"
        );
    }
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

// ---- M6W.7: web job in ci.yml, pages.yml ----

fn pages() -> String {
    fs::read_to_string(root().join(".github/workflows/pages.yml")).expect("pages.yml")
}

/// Code lines of a job body, trimmed, comments dropped.
fn code_lines(body: &str) -> Vec<String> {
    body.lines()
        .map(|l| code(l).trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// A step line without the leading `- ` and `run: `.
fn cmd(line: &str) -> &str {
    line.trim_start_matches("- ").trim_start_matches("run: ")
}

fn top_permissions(text: &str) -> Vec<String> {
    text.lines()
        .take_while(|l| !l.starts_with("jobs:"))
        .skip_while(|l| !l.starts_with("permissions:"))
        .skip(1)
        .take_while(|l| l.starts_with(' '))
        .map(|l| l.trim().to_string())
        .collect()
}

/// The `=x.y.z` requirement on `wasm-bindgen` in crates/zwei-wasm/Cargo.toml.
fn wasm_bindgen_pin() -> String {
    let text = fs::read_to_string(root().join("crates/zwei-wasm/Cargo.toml")).expect("Cargo.toml");
    let line = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .find(|l| l.starts_with("wasm-bindgen ") || l.starts_with("wasm-bindgen="))
        .expect("wasm-bindgen dependency in crates/zwei-wasm/Cargo.toml");
    let value = line.split_once('=').expect("key = value").1.trim();
    let pin = value.trim_matches('"');
    assert!(
        pin.starts_with('=') && pin[1..].split('.').count() == 3,
        "wasm-bindgen must be pinned exactly (=x.y.z), found {value}"
    );
    pin.to_string()
}

/// The steps a site build needs, in order: wasm target, wasm-bindgen-cli at the crate pin,
/// npm ci without scripts, the build, then web_policy over the built files.
fn assert_builds_the_site(name: &str, body: &str) {
    let lines = code_lines(body);
    let find = |pred: &dyn Fn(&str) -> bool, what: &str| -> usize {
        lines
            .iter()
            .position(|l| pred(l))
            .unwrap_or_else(|| panic!("{name}: missing {what}"))
    };
    let toolchain = find(
        &|l| {
            l.contains("rustup toolchain install 1.98.1")
                && l.contains("--target wasm32-unknown-unknown")
        },
        "rustup toolchain install 1.98.1 ... --target wasm32-unknown-unknown",
    );
    let default = find(&|l| l == "rustup default 1.98.1", "rustup default 1.98.1");
    let bindgen_cmd = format!(
        "cargo install wasm-bindgen-cli --version {} --locked",
        wasm_bindgen_pin()
    );
    let bindgen = find(&|l| cmd(l) == bindgen_cmd, &format!("`{bindgen_cmd}`"));
    let npm_ci = find(
        &|l| cmd(l) == "npm ci --ignore-scripts",
        "`npm ci --ignore-scripts`",
    );
    assert_eq!(
        lines.get(npm_ci + 1).map(String::as_str),
        Some("working-directory: web"),
        "{name}: npm ci must run in web/"
    );
    let build = find(
        &|l| cmd(l) == "npm --prefix web run build",
        "`npm --prefix web run build`",
    );
    let dist = find(
        &|l| l == "ZWEI_WEB_DIST: web/dist",
        "ZWEI_WEB_DIST: web/dist",
    );
    let policy = find(
        &|l| cmd(l) == "cargo test -p zwei-wasm --test web_policy",
        "`cargo test -p zwei-wasm --test web_policy`",
    );
    assert!(
        toolchain < default && default < bindgen && bindgen < build && npm_ci < build,
        "{name}: toolchain, wasm-bindgen-cli and npm ci must come before the build"
    );
    assert!(
        build < dist && dist < policy,
        "{name}: web_policy must run with ZWEI_WEB_DIST after the build"
    );
}

#[test]
fn ci_web_job_builds_the_site_and_checks_it() {
    let text = ci();
    let web = job(&text, "web");
    assert!(web.contains("runs-on: ubuntu-24.04"), "web job runner");
    assert_builds_the_site("ci.yml web", &web);
    assert!(
        !web.contains("permissions:"),
        "the web job needs nothing beyond the top-level contents: read"
    );
}

#[test]
fn every_wasm_bindgen_cli_install_matches_the_crate_pin() {
    let pin = wasm_bindgen_pin();
    let mut seen = Vec::new();
    for (name, text) in workflows() {
        for line in text.lines().map(code) {
            let Some(at) = line.find("wasm-bindgen-cli") else {
                continue;
            };
            seen.push(name.clone());
            let words: Vec<&str> = line[at..].split_whitespace().collect();
            let version = words.windows(2).find(|w| w[0] == "--version").map(|w| w[1]);
            assert_eq!(
                version,
                Some(pin.as_str()),
                "{name}: `{}` must install wasm-bindgen-cli {pin}, the pin in crates/zwei-wasm/Cargo.toml",
                line.trim()
            );
            assert!(
                words.contains(&"--locked"),
                "{name}: wasm-bindgen-cli without --locked"
            );
        }
    }
    for want in ["ci.yml", "pages.yml"] {
        assert!(
            seen.iter().any(|n| n == want),
            "{want} must install wasm-bindgen-cli"
        );
    }
}

#[test]
fn every_npm_install_skips_scripts() {
    for (name, text) in workflows() {
        for line in text.lines().map(code) {
            let words: Vec<&str> = line.split_whitespace().collect();
            let installs = words.windows(2).any(|w| {
                w[0] == "npm" && matches!(w[1], "ci" | "install" | "i" | "add" | "clean-install")
            });
            if installs {
                assert!(
                    words.contains(&"--ignore-scripts"),
                    "{name}: `{}` lacks --ignore-scripts",
                    line.trim()
                );
            }
        }
    }
}

#[test]
fn pages_triggers_only_on_version_tags() {
    let text = pages();
    let on: Vec<&str> = text
        .lines()
        .map(code)
        .skip_while(|l| *l != "on:")
        .skip(1)
        .take_while(|l| l.is_empty() || l.starts_with(' '))
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(on, ["push:", "tags: ['v*']"], "pages.yml triggers");
    for bad in [
        "pull_request",
        "branches",
        "workflow_dispatch",
        "schedule",
        "workflow_run",
    ] {
        assert!(!text.contains(bad), "pages.yml must not use `{bad}`");
    }
}

#[test]
fn pages_fails_unless_the_tag_commit_is_on_main() {
    let text = pages();
    let build = job(&text, "build");
    let lines = code_lines(&build);
    let checkout = lines
        .iter()
        .position(|l| l.contains("uses: actions/checkout@"))
        .expect("checkout");
    assert!(
        lines[checkout + 1..]
            .iter()
            .take_while(|l| !l.starts_with("- "))
            .any(|l| l == "fetch-depth: 0"),
        "checkout needs fetch-depth: 0 so origin/main is present"
    );
    let check = lines
        .iter()
        .position(|l| l == "if ! git merge-base --is-ancestor HEAD origin/main; then")
        .expect("`if ! git merge-base --is-ancestor HEAD origin/main; then`");
    assert_eq!(
        lines[check - 1],
        "set -euo pipefail",
        "the main check must run under set -euo pipefail"
    );
    let fi = lines[check..].iter().position(|l| l == "fi").expect("fi") + check;
    let body = &lines[check + 1..fi];
    assert!(
        body.iter().any(|l| l == "exit 1") && !body.iter().any(|l| l.contains("exit 0")),
        "a tag off main must fail the job"
    );
    let build_at = lines
        .iter()
        .position(|l| cmd(l) == "npm --prefix web run build")
        .expect("build");
    let upload_at = lines
        .iter()
        .position(|l| l.contains("uses: actions/upload-pages-artifact@"))
        .expect("upload");
    assert!(
        check < build_at && build_at < upload_at,
        "the main check must come before the build and the upload"
    );
}

#[test]
fn pages_builds_the_same_site_and_uploads_dist() {
    let text = pages();
    let build = job(&text, "build");
    assert_builds_the_site("pages.yml build", &build);
    let lines = code_lines(&build);
    let upload = lines
        .iter()
        .position(|l| l.contains("uses: actions/upload-pages-artifact@"))
        .expect("upload-pages-artifact");
    assert!(
        lines[upload + 1..]
            .iter()
            .take_while(|l| !l.starts_with("- "))
            .any(|l| l == "path: web/dist"),
        "upload-pages-artifact must upload web/dist"
    );
    let policy = lines
        .iter()
        .position(|l| l.ends_with("--test web_policy"))
        .expect("web_policy");
    assert!(policy < upload, "web_policy must pass before the upload");
}

#[test]
fn pages_write_permissions_only_in_the_deploy_job() {
    let text = pages();
    assert_eq!(
        top_permissions(&text),
        ["contents: read"],
        "top-level permissions"
    );
    let js = jobs(&text);
    let names: Vec<&str> = js.iter().map(|(j, _)| j.as_str()).collect();
    assert_eq!(names, ["build", "deploy"]);
    for (job, body) in &js {
        for p in ["pages: write", "id-token: write"] {
            assert_eq!(body.contains(p), job == "deploy", "`{p}` in job `{job}`");
        }
    }
    let deploy = job(&text, "deploy");
    let perms: Vec<String> = deploy
        .lines()
        .skip_while(|l| l.trim() != "permissions:")
        .skip(1)
        .take_while(|l| l.starts_with("      "))
        .map(|l| l.trim().to_string())
        .collect();
    assert_eq!(
        perms,
        ["pages: write", "id-token: write"],
        "deploy job permissions"
    );
    assert!(deploy.contains("needs: build"), "deploy needs build");
    assert!(
        deploy
            .lines()
            .any(|l| code(l).trim() == "name: github-pages"),
        "deploy runs in the github-pages environment"
    );
    assert!(
        code_lines(&deploy)
            .iter()
            .any(|l| l.starts_with("uses: actions/deploy-pages@")),
        "deploy uses actions/deploy-pages"
    );
    assert!(
        !text.contains("secrets."),
        "no secrets other than the token"
    );
    for (name, other) in workflows() {
        if name != "pages.yml" {
            assert!(
                !other.contains("pages: write"),
                "{name} grants pages: write"
            );
        }
    }
}

// Verified against the GitHub API on 2026-12-16 (issue #121). Older majors are refused:
// deploy-pages v4 runs on node20 and upload-pages-artifact v3 pulls upload-artifact@v4 by tag.
const UPLOAD_PAGES_ARTIFACT: &str =
    "actions/upload-pages-artifact@fc324d3547104276b827a68afc52ff2a11cc49c9";
const DEPLOY_PAGES: &str = "actions/deploy-pages@368f82528645a54fb793d4d04e342629a3f51346";

#[test]
fn pages_actions_use_the_verified_v5_pins() {
    let text = pages();
    let uses: Vec<String> = code_lines(&text)
        .iter()
        .filter_map(|l| l.trim_start_matches("- ").strip_prefix("uses: "))
        .map(|s| s.split_whitespace().next().unwrap_or("").to_string())
        .filter(|s| s.contains("-pages"))
        .collect();
    assert_eq!(
        uses,
        [UPLOAD_PAGES_ARTIFACT, DEPLOY_PAGES],
        "pages actions must use the verified v5 SHAs"
    );
}

#[test]
fn site_build_steps_cannot_be_skipped_or_soft_fail() {
    let ci_text = ci();
    let pages_text = pages();
    for (name, body) in [
        ("ci.yml web", job(&ci_text, "web")),
        ("pages.yml", pages_text.clone()),
    ] {
        for line in code_lines(&body) {
            let key = line.trim_start_matches("- ");
            assert!(
                !key.starts_with("if:") && !key.starts_with("continue-on-error:"),
                "{name}: `{line}` could skip or soften a build or policy step"
            );
        }
    }
}

// ---- zweihander#150: CI split into parallel jobs, cache, prebuilt tools ----

const CACHE_PIN: &str = "actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9";
const DENY_URL: &str = "https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz";
const DENY_SHA: &str = "f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c";
const AUDIT_URL: &str = "https://github.com/rustsec/rustsec/releases/download/cargo-audit/v0.23.0/cargo-audit-x86_64-unknown-linux-musl-v0.23.0.tgz";
const AUDIT_SHA: &str = "4f01c74ed84b2dffd0b1d37012a62cdf2a92c96e25bdf8eec7fcc0d4d3eb7811";

#[test]
fn ci_splits_rust_into_lint_test_and_supply_chain() {
    let text = ci();
    let lint = run_cmds(&job(&text, "lint"));
    assert!(
        lint.iter().any(|c| c == "cargo fmt --check"),
        "lint must run cargo fmt --check: {lint:?}"
    );
    assert!(
        lint.iter()
            .any(|c| c == "cargo clippy --all-targets -- -D warnings"),
        "lint must run clippy with -D warnings: {lint:?}"
    );
    let test = run_cmds(&job(&text, "test"));
    assert!(
        test.iter().any(|c| c == "cargo test"),
        "test must run cargo test: {test:?}"
    );
    job(&text, "supply-chain");
    assert!(
        !jobs(&text).iter().any(|(j, _)| j == "rust"),
        "the old `rust` job must be split, not kept"
    );
}

#[test]
fn ci_actions_are_checkout_sarif_and_the_pinned_cache_only() {
    let text = ci();
    let allowed = [
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3",
        CACHE_PIN,
    ];
    for line in text.lines() {
        let t = code(line).trim_start().trim_start_matches("- ");
        if let Some(spec) = t.strip_prefix("uses:") {
            let spec = spec.trim();
            assert!(
                allowed.contains(&spec),
                "ci.yml: unexpected action `{spec}`"
            );
        }
    }
}

#[test]
fn lint_and_test_cache_cargo_and_target_by_lockfile() {
    let text = ci();
    for name in ["lint", "test"] {
        let body = job(&text, name);
        let lines: Vec<String> = body.lines().map(|l| code(l).trim().to_string()).collect();
        assert!(
            lines.iter().any(|l| l == &format!("- uses: {CACHE_PIN}")),
            "{name}: no actions/cache step pinned to {CACHE_PIN}"
        );
        for p in [
            "~/.cargo/registry/index",
            "~/.cargo/registry/cache",
            "~/.cargo/git/db",
            "target",
        ] {
            assert!(lines.iter().any(|l| l == p), "{name}: cache lacks path {p}");
        }
        let key = format!(
            "key: ${{{{ runner.os }}}}-{name}-rust-1.98.1-${{{{ hashFiles('Cargo.lock') }}}}"
        );
        assert!(lines.contains(&key), "{name}: cache key must be `{key}`");
        let restore = format!("${{{{ runner.os }}}}-{name}-rust-1.98.1-");
        assert!(
            lines.contains(&restore),
            "{name}: restore-keys must list `{restore}`"
        );
        for v in [
            "CARGO_PROFILE_DEV_DEBUG: line-tables-only",
            "CARGO_PROFILE_TEST_DEBUG: line-tables-only",
        ] {
            assert!(lines.iter().any(|l| l == v), "{name}: missing env `{v}`");
        }
    }
}

#[test]
fn supply_chain_uses_checksummed_prebuilt_tools() {
    let text = ci();
    let body = job(&text, "supply-chain");
    for (url, sha) in [(DENY_URL, DENY_SHA), (AUDIT_URL, AUDIT_SHA)] {
        assert!(
            body.lines()
                .any(|l| code(l).contains("curl -fsSL") && code(l).contains(url)),
            "supply-chain must `curl -fsSL {url}`"
        );
        assert!(body.contains(sha), "supply-chain lacks sha256 {sha}");
    }
    let lines: Vec<&str> = body.lines().map(|l| code(l).trim()).collect();
    let check = lines
        .iter()
        .position(|l| l.contains("sha256sum -c"))
        .expect("supply-chain must run sha256sum -c");
    for use_ in ["tar ", "cargo deny check", "cargo audit"] {
        let at = lines
            .iter()
            .position(|l| l.contains(use_))
            .unwrap_or_else(|| panic!("supply-chain lacks `{use_}`"));
        assert!(check < at, "sha256sum -c must come before `{use_}`");
    }
    for line in text.lines() {
        let l = code(line);
        assert!(
            !(l.contains("cargo install")
                && (l.contains("cargo-deny") || l.contains("cargo-audit"))),
            "ci.yml still builds a tool from source: {l}"
        );
    }
}

#[test]
fn ci_grants_no_write_permission_outside_self_scan() {
    let text = ci();
    for (name, body) in jobs(&text) {
        if name == "self-scan" {
            continue;
        }
        assert!(
            !body.lines().any(|l| code(l).trim().ends_with(": write")),
            "job `{name}` grants a write permission"
        );
    }
}
