//! M7P.5 acceptance: `zwei diff` compares two Reports.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};

static NEXT: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("zwei-cli-diff-{}-{name}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        TempDir(fs::canonicalize(&dir).expect("canonical temp dir"))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/diff")
}

fn fixture(name: &str) -> PathBuf {
    fixtures().join(name)
}

fn fixture_value(name: &str) -> Value {
    let path = fixture(name);
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read fixture {}: {e}", path.display()));
    serde_json::from_str(&text).expect("fixture is JSON")
}

fn to_str(path: &Path) -> &str {
    path.to_str().expect("utf-8 path")
}

fn write_json(path: &Path, value: &Value) {
    fs::write(path, serde_json::to_vec_pretty(value).unwrap()).expect("write report");
}

fn zwei(args: &[&str], cwd: &Path, home: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zwei"))
        .args(args)
        .current_dir(cwd)
        .env(zwei_tui::os::HOME, home)
        .stdin(Stdio::null())
        .output()
        .expect("run zwei")
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).expect("stdout is utf-8")
}

fn diff_with(
    old: &Path,
    new: &Path,
    format: &str,
    extra: &[&str],
    work: &Path,
    home: &Path,
) -> Output {
    let mut args = vec!["diff", to_str(old), to_str(new), "--format", format];
    args.extend_from_slice(extra);
    zwei(&args, work, home)
}

fn diff_ok(old: &Path, new: &Path, format: &str, extra: &[&str]) -> String {
    let work = TempDir::new("diff_work");
    let home = TempDir::new("diff_home");
    let out = diff_with(old, new, format, extra, work.path(), home.path());
    assert_eq!(
        out.status.code(),
        Some(0),
        "diff {format} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout(&out)
}

fn diff_json(old: &Path, new: &Path, extra: &[&str]) -> Value {
    let body = diff_ok(old, new, "json", extra);
    serde_json::from_str(&body).unwrap_or_else(|e| panic!("diff JSON: {e}\n{body}"))
}

fn summary_line(new: u64, open: u64, unknown: u64, closed: u64) -> String {
    format!("new: {new}, open: {open}, unknown: {unknown}, closed: {closed}")
}

fn entries(value: &Value) -> Vec<&Value> {
    let mut out = Vec::new();
    out.extend(value["findings"].as_array().expect("findings").iter());
    out.extend(value["paths"].as_array().expect("paths").iter());
    out
}

// ------------------------------------------------------------------ states

#[test]
fn one_fixture_pair_for_each_state() {
    let cases = [
        (
            "new",
            "new_old.json",
            "new_new.json",
            "secrets.state_new",
            summary_line(1, 0, 0, 0),
        ),
        (
            "open",
            "open_old.json",
            "open_new.json",
            "config.open_fixture",
            summary_line(0, 1, 0, 0),
        ),
        (
            "unknown",
            "unknown_old.json",
            "unknown_new.json",
            "secrets.state_unknown",
            summary_line(0, 0, 1, 0),
        ),
        (
            "closed",
            "closed_old.json",
            "closed_new.json",
            "secrets.closed_fixture",
            summary_line(0, 0, 0, 1),
        ),
    ];
    for (state, old, new, rule, summary) in cases {
        let value = diff_json(&fixture(old), &fixture(new), &[]);
        assert_eq!(value["summary"][state], 1, "{state}: {value}");
        for other in ["new", "open", "unknown", "closed"] {
            if other != state {
                assert_eq!(value["summary"][other], 0, "{state}/{other}: {value}");
            }
        }
        let findings = value["findings"].as_array().expect("findings");
        assert_eq!(findings.len(), 1, "{state}: {value}");
        assert_eq!(findings[0]["state"], state);
        assert_eq!(findings[0]["rule_id"], rule);
        assert!(findings[0]["place"].as_str().is_some());

        let text = diff_ok(&fixture(old), &fixture(new), "text", &[]);
        assert_eq!(text.lines().next().unwrap_or_default(), summary, "{state}");
        assert!(
            text.lines()
                .any(|line| line.starts_with(&format!("{state} ")) && line.contains(rule)),
            "{state}: {text}"
        );
        if state == "closed" {
            assert_eq!(findings[0]["rotate"], true);
            assert!(text.contains("rotate"), "{text}");
        }
    }
}

#[test]
fn every_unknown_reason_has_a_fixture_pair() {
    let cases = [
        (
            "area_not_scanned",
            "unknown_area_not_scanned_old.json",
            "unknown_area_not_scanned_new.json",
            "network.exposed_services",
            "Area not scanned",
        ),
        (
            "file_missed",
            "unknown_file_missed_old.json",
            "unknown_file_missed_new.json",
            "secrets.file_missed",
            "file in the missed list",
        ),
        (
            "missed_list_incomplete",
            "unknown_missed_incomplete_old.json",
            "unknown_missed_incomplete_new.json",
            "secrets.missed_incomplete",
            "missed list not complete",
        ),
        (
            "rule_skipped_or_error",
            "unknown_rule_skipped_old.json",
            "unknown_rule_skipped_new.json",
            "secrets.rule_skipped",
            "Rule `skipped` or `error`",
        ),
        (
            "suppressed_in_new",
            "unknown_suppressed_old.json",
            "unknown_suppressed_new.json",
            "secrets.suppressed_fixture",
            "suppressed in NEW",
        ),
        (
            "new_used_baseline",
            "unknown_baseline_old.json",
            "unknown_baseline_new.json",
            "secrets.baseline_fixture",
            "NEW made with `--baseline`",
        ),
        (
            "versions_differ",
            "unknown_versions_old.json",
            "unknown_versions_new.json",
            "secrets.versions_fixture",
            "the two `zwei` versions differ",
        ),
        (
            "coverage_unknown",
            "unknown_coverage_old.json",
            "unknown_coverage_new.json",
            "secrets.coverage_fixture",
            "Coverage unknown",
        ),
    ];
    for (reason, old, new, rule, phrase) in cases {
        let value = diff_json(&fixture(old), &fixture(new), &[]);
        assert_eq!(value["summary"]["unknown"], 1, "{reason}: {value}");
        let findings = value["findings"].as_array().expect("findings");
        assert_eq!(findings.len(), 1, "{reason}: {value}");
        assert_eq!(findings[0]["state"], "unknown", "{reason}: {value}");
        assert_eq!(findings[0]["reason"], reason, "{reason}: {value}");
        assert_eq!(findings[0]["rule_id"], rule, "{reason}");
        assert!(
            findings[0]["reason_text"]
                .as_str()
                .unwrap_or_default()
                .contains(phrase),
            "{reason}: {value}"
        );

        let text = diff_ok(&fixture(old), &fixture(new), "text", &[]);
        assert_eq!(text.lines().next(), Some(summary_line(0, 0, 1, 0).as_str()));
        assert!(
            text.lines()
                .any(|line| line.starts_with("unknown ") && line.contains(phrase)),
            "{reason}: {text}"
        );
        if reason == "area_not_scanned" {
            // The place only, not the rest of the evidence line.
            assert_eq!(
                findings[0]["place"], "tcp 0.0.0.0:5432 (PostgreSQL): exposed",
                "{reason}: {value}"
            );
        }
    }
}

#[test]
fn skipped_rule_error_and_incomplete_missed_list_subcases() {
    let work = TempDir::new("subcases");
    let old = fixture("unknown_rule_skipped_old.json");

    let mut error_new = fixture_value("unknown_rule_skipped_new.json");
    error_new["findings"][0]["status"] = json!("error");
    let error_file = work.path().join("error.json");
    write_json(&error_file, &error_new);
    let value = diff_json(&old, &error_file, &[]);
    assert_eq!(value["findings"][0]["reason"], "rule_skipped_or_error");

    let old_incomplete = fixture("unknown_missed_incomplete_old.json");
    for (name, coverage) in [
        (
            "depth.json",
            json!({"state": "partial", "depth_limit": true}),
        ),
        (
            "over20.json",
            json!({
                "state": "partial",
                "skipped": {"unreadable": 25},
                "missed": (0..20)
                    .map(|i| json!({"path": format!("f{i:02}.js"), "reason": "not UTF-8"}))
                    .collect::<Vec<_>>()
            }),
        ),
        (
            "missed21.json",
            json!({
                "state": "partial",
                "missed": (0..21)
                    .map(|i| json!({"path": format!("f{i:02}.js"), "reason": "not UTF-8"}))
                    .collect::<Vec<_>>()
            }),
        ),
    ] {
        let mut new = fixture_value("unknown_missed_incomplete_new.json");
        new["targets"][0]["coverage"] = coverage;
        let file = work.path().join(name);
        write_json(&file, &new);
        let value = diff_json(&old_incomplete, &file, &[]);
        assert_eq!(
            value["findings"][0]["reason"], "missed_list_incomplete",
            "{name}: {value}"
        );
    }
}

fn coding_agent_finding(
    template: &Value,
    rule_id: &str,
    fingerprint: &str,
    status: &str,
    evidence: Value,
) -> Value {
    let mut f = template.clone();
    f["rule_id"] = json!(rule_id);
    f["fingerprint"] = json!(fingerprint);
    f["status"] = json!(status);
    f["area"] = json!("coding_agents");
    f["category"] = json!("sandbox");
    f["evidence"] = evidence;
    f["location"] = Value::Null;
    f["service"] = Value::Null;
    f
}

#[test]
fn missed_folder_and_dot_cover_findings_below_them() {
    let work = TempDir::new("missed_folder");
    let old = fixture("unknown_file_missed_old.json");
    for (name, missed) in [("folder.json", "src"), ("dot.json", ".")] {
        let mut new = fixture_value("unknown_file_missed_new.json");
        new["targets"][0]["coverage"] = json!({
            "state": "partial",
            "skipped": {"unreadable": 1},
            "missed": [{"path": missed, "reason": "unreadable"}]
        });
        let file = work.path().join(name);
        write_json(&file, &new);
        let value = diff_json(&old, &file, &[]);
        assert_eq!(value["summary"]["unknown"], 1, "{name}: {value}");
        let finding = &value["findings"][0];
        assert_eq!(finding["state"], "unknown", "{name}: {value}");
        assert_eq!(finding["reason"], "file_missed", "{name}: {value}");
    }

    let mut sibling = fixture_value("unknown_file_missed_old.json");
    sibling["findings"][0]["location"]["file"] = json!("src2/hidden.js");
    let sibling_file = work.path().join("sibling_old.json");
    write_json(&sibling_file, &sibling);
    let mut new = fixture_value("unknown_file_missed_new.json");
    new["targets"][0]["coverage"] = json!({
        "state": "partial",
        "skipped": {"unreadable": 1},
        "missed": [{"path": "src", "reason": "unreadable"}]
    });
    let new_file = work.path().join("sibling_new.json");
    write_json(&new_file, &new);
    let value = diff_json(&sibling_file, &new_file, &[]);
    assert_eq!(value["summary"]["closed"], 1, "{value}");
    assert_eq!(value["findings"][0]["state"], "closed", "{value}");
}

#[test]
fn separate_skip_rules_cover_the_findings_they_left_unchecked() {
    let work = TempDir::new("separate_skip");
    let base = fixture_value("unknown_rule_skipped_old.json");
    let template = base["findings"][0].clone();
    let report = |targets: Value, findings: Vec<Value>| {
        let mut r = base.clone();
        r["targets"] = targets;
        r["findings"] = Value::Array(findings);
        r
    };
    let coding_targets =
        json!([{"kind": "coding_agents", "users": ["alice"], "platform": "linux"}]);

    let old = report(
        coding_targets.clone(),
        vec![
            coding_agent_finding(
                &template,
                "coding_agents.claude.bypass_permissions",
                "fp-claude-old",
                "fail",
                json!(["~/.claude/settings.json: permissions.defaultMode = bypassPermissions"]),
            ),
            coding_agent_finding(
                &template,
                "coding_agents.codex.no_sandbox",
                "fp-codex-old",
                "fail",
                json!([".codex/config.toml", "sandbox_mode = danger-full-access"]),
            ),
        ],
    );
    let new = report(
        coding_targets,
        vec![coding_agent_finding(
            &template,
            "coding_agents.config_unreadable",
            "fp-config-unreadable",
            "skipped",
            json!(["permission denied", "Claude Code", ".claude/settings.json"]),
        )],
    );
    let old_file = work.path().join("config_old.json");
    let new_file = work.path().join("config_new.json");
    write_json(&old_file, &old);
    write_json(&new_file, &new);
    let value = diff_json(&old_file, &new_file, &[]);
    let claude = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "coding_agents.claude.bypass_permissions")
        .expect("claude finding");
    assert_eq!(claude["state"], "unknown", "{value}");
    assert_eq!(claude["reason"], "rule_skipped_or_error", "{value}");
    let codex = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "coding_agents.codex.no_sandbox")
        .expect("codex finding");
    assert_eq!(codex["state"], "closed", "{value}");

    let code_targets = json!([{
        "kind": "codebase",
        "path": ".",
        "git_commit": null,
        "files_scanned": 1,
        "coverage": {"state": "complete"}
    }]);
    let mut code_inner = coding_agent_finding(
        &template,
        "secrets.inside_nested",
        "fp-inside-nested",
        "fail",
        json!([]),
    );
    code_inner["area"] = json!("code");
    code_inner["category"] = json!("secrets");
    code_inner["location"] =
        json!({"file": "lib/inner/src/app.js", "line": 1, "column": 1, "snippet": []});
    let mut code_sibling = code_inner.clone();
    code_sibling["rule_id"] = json!("secrets.sibling_nested");
    code_sibling["fingerprint"] = json!("fp-sibling-nested");
    code_sibling["location"]["file"] = json!("lib/inner2/src/app.js");
    let old_code = report(
        code_targets.clone(),
        vec![code_inner.clone(), code_sibling.clone()],
    );
    let mut nested_skip = coding_agent_finding(
        &template,
        "config.nested_git_repository",
        "fp-nested-skip",
        "skipped",
        json!(["nested git repository; scan it separately"]),
    );
    nested_skip["area"] = json!("code");
    nested_skip["category"] = json!("config");
    nested_skip["location"] = json!({"file": "lib/inner", "line": 1, "column": 1, "snippet": []});
    let new_code = report(code_targets, vec![nested_skip]);
    let old_code_file = work.path().join("nested_old.json");
    let new_code_file = work.path().join("nested_new.json");
    write_json(&old_code_file, &old_code);
    write_json(&new_code_file, &new_code);
    let value = diff_json(&old_code_file, &new_code_file, &[]);
    let inner = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "secrets.inside_nested")
        .expect("inner nested finding");
    assert_eq!(inner["state"], "unknown", "{value}");
    assert_eq!(inner["reason"], "rule_skipped_or_error", "{value}");
    let sibling = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "secrets.sibling_nested")
        .expect("sibling nested finding");
    assert_eq!(sibling["state"], "closed", "{value}");
}

// ------------------------------------------------------------- comparisons

fn git_repo_with_compose(name: &str, compose: &str) -> TempDir {
    let repo = TempDir::new(name);
    fs::create_dir_all(repo.path().join(".git")).unwrap();
    fs::write(
        repo.path().join(".git/HEAD"),
        "0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();
    fs::copy(fixture(compose), repo.path().join("docker-compose.yml")).unwrap();
    fs::copy(fixture("demo_gitignore"), repo.path().join(".gitignore")).unwrap();
    repo
}

fn scan(repo: &Path, work: &Path, home: &Path, name: &str) -> Value {
    let out_file = work.join(name);
    let out = zwei(
        &[
            "code",
            ".",
            "--format",
            "json",
            "--allow-root",
            "-o",
            to_str(&out_file),
        ],
        repo,
        home,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "scan failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = fs::read_to_string(&out_file).expect("read report");
    serde_json::from_str(&text).expect("scan report JSON")
}

fn demo_secret() -> String {
    let config = fs::read_to_string(fixture("demo_config_vulnerable.js")).expect("fixture config");
    let after_scheme = config.split_once("://").expect("URL scheme").1;
    let after_user = after_scheme.split_once(':').expect("URL user").1;
    after_user
        .split_once('@')
        .expect("URL password")
        .0
        .to_string()
}

fn demo_repo(name: &str) -> TempDir {
    let repo = git_repo_with_compose(name, "demo_compose_vulnerable.yml");
    fs::create_dir_all(repo.path().join("src")).unwrap();
    fs::copy(
        fixture("demo_config_vulnerable.js"),
        repo.path().join("src/config.js"),
    )
    .unwrap();
    repo
}

#[test]
fn m7p_demo_closes_both_findings_and_the_path() {
    let secret = demo_secret();
    let repo = demo_repo("demo");
    let work = TempDir::new("demo_work");
    let home = TempDir::new("demo_home");
    let old = scan(repo.path(), work.path(), home.path(), "old.json");
    let old_paths: Vec<&str> = old["attack_paths"]
        .as_array()
        .expect("attack paths")
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert!(
        old_paths.contains(&"db_password_to_data:postgres"),
        "{:#?}",
        old["attack_paths"]
    );
    assert!(
        old["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["status"] == "fail" && f["rule_id"] == "secrets.database_url_password"),
        "{old}"
    );
    assert!(
        old["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["status"] == "fail" && f["rule_id"] == "config.compose_db_port_public"),
        "{old}"
    );

    fs::copy(
        fixture("demo_compose_fixed.yml"),
        repo.path().join("docker-compose.yml"),
    )
    .unwrap();
    fs::copy(
        fixture("demo_config_fixed.js"),
        repo.path().join("src/config.js"),
    )
    .unwrap();
    let new = scan(repo.path(), work.path(), home.path(), "new.json");
    assert!(
        new["attack_paths"]
            .as_array()
            .expect("attack paths")
            .is_empty(),
        "{new}"
    );
    let old_file = work.path().join("old.json");
    let new_file = work.path().join("new.json");
    let value = diff_json(&old_file, &new_file, &[]);
    let entries = entries(&value);
    assert!(!entries.is_empty(), "{value}");
    assert!(
        entries.iter().all(|e| e["state"] == "closed"),
        "not everything closed: {value}"
    );
    let closed_paths: Vec<&str> = value["paths"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|p| p["id"].as_str())
        .collect();
    assert_eq!(closed_paths, ["db_password_to_data:postgres"], "{value}");
    let summary = &value["summary"];
    assert_eq!(summary["closed"], entries.len(), "{value}");
    assert_eq!(summary["new"], 0);
    assert_eq!(summary["open"], 0);
    assert_eq!(summary["unknown"], 0);

    let text = diff_ok(&old_file, &new_file, "text", &[]);
    assert_eq!(
        text.lines().next(),
        Some(summary_line(0, 0, 0, entries.len() as u64).as_str())
    );
    for rule in [
        "secrets.database_url_password",
        "config.compose_db_port_public",
    ] {
        assert!(
            text.lines()
                .any(|l| l.starts_with("closed ") && l.contains(rule)),
            "{rule}: {text}"
        );
    }
    assert!(
        text.lines()
            .any(|l| l.starts_with("closed path ") && l.contains("db_password_to_data:postgres")),
        "{text}"
    );
    assert!(text.contains("rotate"), "{text}");

    let md = diff_ok(&old_file, &new_file, "md", &[]);
    assert_eq!(md.lines().next(), text.lines().next());
    assert!(md.contains("db_password_to_data:postgres"), "{md}");
    let mut fingerprints: Vec<String> = Vec::new();
    for report in [&old, &new] {
        for f in report["findings"].as_array().unwrap() {
            if let Some(fp) = f["fingerprint"].as_str() {
                fingerprints.push(fp.to_string());
            }
        }
    }
    let json_body = diff_ok(&old_file, &new_file, "json", &[]);
    for out in [&text, &md] {
        for fp in &fingerprints {
            assert!(!out.contains(fp), "fingerprint {fp} in output:\n{out}");
        }
    }
    for out in [&text, &md, &json_body] {
        assert!(!out.contains(&secret), "secret leaked:\n{out}");
    }
}

#[test]
fn renamed_file_is_one_closed_and_one_new() {
    let value = diff_json(
        &fixture("renamed_old.json"),
        &fixture("renamed_new.json"),
        &[],
    );
    assert_eq!(
        value["summary"],
        json!({"new": 1, "open": 0, "unknown": 0, "closed": 1})
    );
    let findings = value["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0]["state"], "new");
    assert!(
        findings[0]["place"]
            .as_str()
            .unwrap_or_default()
            .contains("src/new.js")
    );
    assert_eq!(findings[1]["state"], "closed");
    assert!(
        findings[1]["place"]
            .as_str()
            .unwrap_or_default()
            .contains("src/old.js")
    );

    let text = diff_ok(
        &fixture("renamed_old.json"),
        &fixture("renamed_new.json"),
        "text",
        &[],
    );
    let lines: Vec<&str> = text.lines().skip(1).collect();
    let new_at = lines
        .iter()
        .position(|l| l.starts_with("new ") && l.contains("src/new.js"))
        .unwrap_or_else(|| panic!("no new line: {text}"));
    let closed_at = lines
        .iter()
        .position(|l| l.starts_with("closed ") && l.contains("src/old.js"))
        .unwrap_or_else(|| panic!("no closed line: {text}"));
    assert!(new_at < closed_at, "order must be new then closed: {text}");
}

#[test]
fn the_same_report_twice_is_only_open() {
    let repo = demo_repo("same_twice");
    let work = TempDir::new("same_twice_work");
    let home = TempDir::new("same_twice_home");
    let report = scan(repo.path(), work.path(), home.path(), "report.json");
    let file = work.path().join("report.json");
    let value = diff_json(&file, &file, &[]);
    let entries = entries(&value);
    assert!(!entries.is_empty(), "{value}");
    assert!(
        entries.iter().all(|e| e["state"] == "open"),
        "not all open: {value}"
    );
    assert!(
        value["paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == "db_password_to_data:postgres"),
        "{value}"
    );
    assert_eq!(value["summary"]["open"], entries.len());
    assert_eq!(value["summary"]["new"], 0);
    assert_eq!(value["summary"]["unknown"], 0);
    assert_eq!(value["summary"]["closed"], 0);
    assert!(report["findings"].is_array());
}

#[test]
fn two_databases_with_one_password_pair_by_service_and_each_has_its_line() {
    let repo = git_repo_with_compose("shared_password", "shared_databases_old.yml");
    let work = TempDir::new("shared_password_work");
    let home = TempDir::new("shared_password_home");
    let old = scan(repo.path(), work.path(), home.path(), "old.json");
    let duplicates: Vec<&Value> = old["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["status"] == "fail" && f["rule_id"] == "config.default_credentials")
        .collect();
    assert_eq!(duplicates.len(), 2, "{old}");
    assert_eq!(
        duplicates[0]["fingerprint"], duplicates[1]["fingerprint"],
        "fixture needs one shared Fingerprint: {duplicates:#?}"
    );

    fs::copy(
        fixture("shared_databases_new.yml"),
        repo.path().join("docker-compose.yml"),
    )
    .unwrap();
    let new = scan(repo.path(), work.path(), home.path(), "new.json");
    let old_file = work.path().join("old.json");
    let new_file = work.path().join("new.json");
    let value = diff_json(&old_file, &new_file, &[]);
    let db: Vec<&Value> = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "config.default_credentials")
        .collect();
    assert_eq!(db.len(), 2, "{value}");
    let open = db.iter().find(|f| f["state"] == "open").expect("open db");
    let closed = db
        .iter()
        .find(|f| f["state"] == "closed")
        .expect("closed db");
    assert_eq!(open["service"], "postgres");
    assert_eq!(closed["service"], "mongodb");
    assert!(
        open["place"]
            .as_str()
            .unwrap()
            .ends_with("docker-compose.yml:5"),
        "{open}"
    );
    assert!(
        closed["place"]
            .as_str()
            .unwrap()
            .ends_with("docker-compose.yml:6"),
        "{closed}"
    );

    let text = diff_ok(&old_file, &new_file, "text", &[]);
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("config.default_credentials"))
        .collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("open ") && l.contains("docker-compose.yml:5")),
        "{text}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("closed ") && l.contains("docker-compose.yml:6")),
        "{text}"
    );
    assert!(new["findings"].is_array());
}

#[test]
fn old_version_2_is_not_compared_for_attack_paths() {
    let repo = demo_repo("old_v2");
    let work = TempDir::new("old_v2_work");
    let home = TempDir::new("old_v2_home");
    let new = scan(repo.path(), work.path(), home.path(), "new.json");
    assert!(
        new["attack_paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == "db_password_to_data:postgres"),
        "{new}"
    );

    let mut old = new.clone();
    old["version"] = json!(2);
    old.as_object_mut().unwrap().remove("attack_paths");
    old.as_object_mut().unwrap().remove("baseline_hidden");
    for finding in old["findings"].as_array_mut().unwrap() {
        finding.as_object_mut().unwrap().remove("service");
    }
    let old_file = work.path().join("old_v2.json");
    let new_file = work.path().join("new.json");
    write_json(&old_file, &old);

    let value = diff_json(&old_file, &new_file, &[]);
    assert!(
        value["paths"].as_array().unwrap().is_empty(),
        "paths compared for OLD v2: {value}"
    );
    let notes = value["notes"].as_array().unwrap();
    assert!(
        notes.iter().any(|n| {
            let n = n.as_str().unwrap_or_default();
            n.contains("--baseline") && n.contains("Attack Paths")
        }),
        "{value}"
    );
    assert!(
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["state"] == "open"),
        "{value}"
    );
    let text = diff_ok(&old_file, &new_file, "text", &[]);
    assert!(!text.contains("db_password_to_data:postgres"), "{text}");
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("--baseline") && l.contains("Attack Paths"))
        .collect();
    assert_eq!(lines.len(), 1, "one line, not one per finding: {text}");
}

// --------------------------------------------------------------- exit codes

#[test]
fn findings_are_ordered_by_state_exposure_and_severity() {
    let work = TempDir::new("order");
    let mut old = fixture_value("closed_old.json");
    let closed = old["findings"][0].clone();
    let mut closed_inside = closed.clone();
    closed_inside["fingerprint"] = json!("fp-closed-inside");
    closed_inside["exposure"] = json!("local");
    closed_inside["severity"] = json!("low");
    closed_inside["rule_id"] = json!("secrets.closed_inside");
    let unknown = fixture_value("unknown_old.json")["findings"][0].clone();
    let open = fixture_value("open_old.json")["findings"][0].clone();
    old["findings"] = json!([closed, closed_inside, unknown, open]);

    let mut new = fixture_value("closed_new.json");
    new["findings"] = json!([]);
    new["targets"][0]["coverage"] = json!({
        "state": "partial",
        "missed": [{"path": "src/missed.js", "reason": "unreadable"}]
    });
    let open_finding = fixture_value("open_new.json")["findings"][0].clone();
    let base_new = fixture_value("new_new.json")["findings"][0].clone();
    let mut new_low = base_new.clone();
    new_low["fingerprint"] = json!("fp-new-low");
    new_low["rule_id"] = json!("secrets.new_low");
    new_low["severity"] = json!("low");
    let mut new_inside = base_new.clone();
    new_inside["fingerprint"] = json!("fp-new-inside");
    new_inside["rule_id"] = json!("secrets.new_inside");
    new_inside["exposure"] = json!("local");
    new_inside["severity"] = json!("critical");
    new["findings"] = json!([new_low, new_inside, base_new, open_finding]);

    let old_file = work.path().join("old.json");
    let new_file = work.path().join("new.json");
    write_json(&old_file, &old);
    write_json(&new_file, &new);
    let value = diff_json(&old_file, &new_file, &[]);
    assert_eq!(
        value["summary"],
        json!({"new": 3, "open": 1, "unknown": 1, "closed": 2})
    );
    let order: Vec<&str> = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap())
        .collect();
    assert_eq!(
        order,
        [
            "secrets.state_new",
            "secrets.new_low",
            "secrets.new_inside",
            "config.open_fixture",
            "secrets.state_unknown",
            "secrets.closed_fixture",
            "secrets.closed_inside",
        ]
    );
    let text = diff_ok(&old_file, &new_file, "text", &[]);
    let states: Vec<&str> = text
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .map(|line| line.split_whitespace().next().unwrap())
        .collect();
    assert_eq!(
        states,
        ["new", "new", "new", "open", "unknown", "closed", "closed"]
    );
}

#[test]
fn a_path_closes_with_one_closed_support_and_is_unknown_without_one() {
    let repo = demo_repo("path_support");
    let work = TempDir::new("path_support_work");
    let home = TempDir::new("path_support_home");
    let old = scan(repo.path(), work.path(), home.path(), "old.json");
    let old_file = work.path().join("old.json");
    let old_path = old["attack_paths"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(old_path, "db_password_to_data:postgres");

    let login = old["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "secrets.database_url_password")
        .expect("login finding")
        .clone();
    let login_file = login["location"]["file"].as_str().unwrap().to_string();

    let mut one_closed = old.clone();
    one_closed["attack_paths"] = json!([]);
    one_closed["findings"] = json!(
        old["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["rule_id"] != "secrets.database_url_password")
            .cloned()
            .collect::<Vec<Value>>()
    );
    let closed_file = work.path().join("one_closed.json");
    write_json(&closed_file, &one_closed);
    let value = diff_json(&old_file, &closed_file, &[]);
    let path = value["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == old_path.as_str())
        .unwrap_or_else(|| panic!("no old path: {value}"));
    assert_eq!(path["state"], "closed", "{value}");
    assert!(
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "secrets.database_url_password" && f["state"] == "closed"),
        "{value}"
    );
    assert!(
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "config.compose_db_port_public" && f["state"] == "open"),
        "{value}"
    );

    let mut none_closed = one_closed.clone();
    none_closed["targets"][0]["coverage"] = json!({
        "state": "partial",
        "missed": [{"path": login_file, "reason": "unreadable"}]
    });
    let unknown_file = work.path().join("none_closed.json");
    write_json(&unknown_file, &none_closed);
    let value = diff_json(&old_file, &unknown_file, &[]);
    let path = value["paths"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == old_path.as_str())
        .unwrap_or_else(|| panic!("no old path: {value}"));
    assert_eq!(path["state"], "unknown", "{value}");
    assert_eq!(path["reason"], "file_missed", "{value}");
    assert!(
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule_id"] == "secrets.database_url_password"
                && f["state"] == "unknown"
                && f["reason"] == "file_missed"),
        "{value}"
    );
}

#[test]
fn target_mismatches_exit_2_and_repo_path_is_a_note() {
    let work = TempDir::new("mismatch");
    let home = TempDir::new("mismatch_home");

    let base = fixture_value("unknown_area_not_scanned_old.json");
    let mut old = base.clone();
    old["findings"] = json!([]);
    let mut host_other = base.clone();
    host_other["findings"] = json!([]);
    host_other["targets"][1]["hostname"] = json!("web-02");
    let old_file = work.path().join("host_a.json");
    let new_file = work.path().join("host_b.json");
    write_json(&old_file, &old);
    write_json(&new_file, &host_other);

    let mut users_old = base.clone();
    users_old["findings"] = json!([]);
    users_old["targets"] = json!([{
        "kind": "coding_agents",
        "users": ["alice"],
        "platform": "linux"
    }]);
    let mut users_new = users_old.clone();
    users_new["targets"][0]["users"] = json!(["bob"]);
    let users_old_file = work.path().join("users_old.json");
    let users_new_file = work.path().join("users_new.json");
    write_json(&users_old_file, &users_old);
    write_json(&users_new_file, &users_new);

    let mut cloud_old = base.clone();
    cloud_old["findings"] = json!([]);
    cloud_old["targets"] = json!([{
        "kind": "cloud_account",
        "provider": "aws",
        "account": "1111"
    }]);
    let mut cloud_new = cloud_old.clone();
    cloud_new["targets"][0]["account"] = json!("2222");
    let cloud_old_file = work.path().join("cloud_old.json");
    let cloud_new_file = work.path().join("cloud_new.json");
    write_json(&cloud_old_file, &cloud_old);
    write_json(&cloud_new_file, &cloud_new);

    let old_code = fixture("open_old.json");
    let new_host = work.path().join("host_only.json");
    let mut host_only = base.clone();
    host_only["findings"] = json!([]);
    host_only["targets"] = json!([base["targets"][1].clone()]);
    write_json(&new_host, &host_only);

    for (what, old, new) in [
        ("hostname", &old_file, &new_file),
        ("users", &users_old_file, &users_new_file),
        ("provider account", &cloud_old_file, &cloud_new_file),
        ("no common kind", &old_code, &new_host),
    ] {
        let out = diff_with(old, new, "text", &[], work.path(), home.path());
        assert_eq!(out.status.code(), Some(2), "{what}: {out:?}");
        assert!(out.stdout.is_empty(), "{what} printed stdout");
        assert!(!out.stderr.is_empty(), "{what}: needs a message on stderr");
    }

    let mut moved = fixture_value("open_new.json");
    moved["targets"][0]["path"] = json!("/build/repo");
    let moved_file = work.path().join("moved.json");
    write_json(&moved_file, &moved);
    let value = diff_json(&old_code, &moved_file, &[]);
    assert!(
        value["notes"].as_array().unwrap().iter().any(|n| {
            let n = n.as_str().unwrap_or_default();
            n.contains("repo path") && n.contains("/build/repo")
        }),
        "{value}"
    );
    let text = diff_ok(&old_code, &moved_file, "text", &[]);
    assert!(
        text.contains("repo path") && text.contains("/build/repo"),
        "{text}"
    );
    assert_eq!(value["summary"]["open"], 1);
}

#[test]
fn unreadable_or_newer_reports_exit_3() {
    let work = TempDir::new("errors");
    let home = TempDir::new("errors_home");
    let good = fixture("open_old.json");
    let missing = work.path().join("missing.json");

    for (old, new) in [(&missing, &good), (&good, &missing)] {
        let out = diff_with(old, new, "text", &[], work.path(), home.path());
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
    }

    let broken = work.path().join("broken.json");
    fs::write(&broken, "{ not json").unwrap();
    let out = diff_with(&good, &broken, "text", &[], work.path(), home.path());
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty());

    let mut newer = fixture_value("open_new.json");
    newer["version"] = json!(zwei_core::REPORT_VERSION + 1);
    let newer_file = work.path().join("newer.json");
    write_json(&newer_file, &newer);
    let out = diff_with(&good, &newer_file, "text", &[], work.path(), home.path());
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(out.stdout.is_empty());
}

#[test]
fn newer_findings_still_exit_0_and_language_and_output_file_work() {
    let work = TempDir::new("language");
    let home = TempDir::new("language_home");
    let out = diff_with(
        &fixture("new_old.json"),
        &fixture("new_new.json"),
        "text",
        &[],
        work.path(),
        home.path(),
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let body = stdout(&out);
    assert!(
        body.lines()
            .any(|l| l.starts_with("new ") && l.contains("secrets.state_new")),
        "{body}"
    );

    let en = diff_ok(
        &fixture("closed_old.json"),
        &fixture("closed_new.json"),
        "text",
        &[],
    );
    let id = diff_ok(
        &fixture("closed_old.json"),
        &fixture("closed_new.json"),
        "text",
        &["--lang", "id"],
    );
    assert!(en.contains("rotate"), "{en}");
    assert!(id.contains("rotasi"), "{id}");
    assert_ne!(
        en.lines().skip(1).collect::<Vec<_>>(),
        id.lines().skip(1).collect::<Vec<_>>()
    );

    let id_unknown = diff_ok(
        &fixture("unknown_file_missed_old.json"),
        &fixture("unknown_file_missed_new.json"),
        "text",
        &["--lang", "id"],
    );
    assert!(id_unknown.contains("daftar yang terlewat"), "{id_unknown}");

    let out_file = work.path().join("diff.md");
    let out = diff_with(
        &fixture("closed_old.json"),
        &fixture("closed_new.json"),
        "md",
        &["-o", to_str(&out_file)],
        work.path(),
        home.path(),
    );
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(out.stdout.is_empty(), "with -o stdout must stay empty");
    let written = fs::read_to_string(&out_file).expect("diff file written");
    assert_eq!(
        written.lines().next(),
        Some(summary_line(0, 0, 0, 1).as_str())
    );
    assert!(written.contains("rotate"), "{written}");
}

// -------------------------------------------------------- safety / escaping

#[test]
fn no_secret_and_no_fingerprint_and_hostile_text_is_escaped() {
    let secret_report = fixture_value("secret_old.json");
    let secret = secret_report["findings"][0]["evidence"][0]
        .as_str()
        .expect("fixture secret")
        .to_string();
    let old = fixture("secret_old.json");
    let new = fixture("secret_new.json");
    for format in ["text", "json", "md"] {
        let body = diff_ok(&old, &new, format, &[]);
        assert!(
            !body.contains(&secret),
            "{format} leaked the secret:\n{body}"
        );
        if format != "json" {
            assert!(!body.contains("fp-secret-1"), "{format} leaked fingerprint");
        }
    }
    let value = diff_json(&old, &new, &[]);
    assert_eq!(value["findings"][0]["rotate"], true);
    assert!(value["findings"][0]["reason_text"].is_null(), "{value}");

    let hostile_old = fixture("hostile_old.json");
    let hostile_new = fixture("hostile_new.json");
    for format in ["text", "md"] {
        let body = diff_ok(&hostile_old, &hostile_new, format, &[]);
        assert!(!body.contains('\u{1b}'), "{format}: raw ESC\n{body:?}");
        assert!(!body.contains('\u{202e}'), "{format}: raw bidi\n{body:?}");
        assert!(
            !body.lines().any(|l| l.starts_with("# FAKE")),
            "{format}: heading injection\n{body}"
        );
        assert!(body.contains("\\u{1B}"), "{format}: ESC not shown\n{body}");
        assert!(
            !body.contains("fp-hostile-1"),
            "{format}: fingerprint\n{body}"
        );
    }
    let md = diff_ok(&hostile_old, &hostile_new, "md", &[]);
    for line in md.lines().filter(|l| l.contains("<img")) {
        assert!(
            line.split('`').step_by(2).all(|prose| !prose.contains('<')),
            "raw HTML outside a code span:\n{md}"
        );
    }
    let json_body = diff_ok(&hostile_old, &hostile_new, "json", &[]);
    assert!(!json_body.contains('\u{1b}'), "raw ESC in JSON");
    let parsed: Value = serde_json::from_str(&json_body).expect("JSON with hostile text");
    assert_eq!(parsed["summary"]["closed"], 1, "{parsed}");
}

// ------------------------------------------------------- review regressions

#[test]
fn open_command_skip_covers_network_and_download_run_in_the_same_file() {
    let work = TempDir::new("open_command_skip");
    let base = fixture_value("unknown_rule_skipped_old.json");
    let template = base["findings"][0].clone();
    let open = |rule_id: &str, fingerprint: &str, file: &str| {
        let mut f = template.clone();
        f["rule_id"] = json!(rule_id);
        f["fingerprint"] = json!(fingerprint);
        f["status"] = json!("fail");
        f["category"] = json!("ai_leak");
        f["location"] = json!({"file": file, "line": 1, "column": 1, "snippet": []});
        f["evidence"] = json!([format!("{file}:1: event #1")]);
        f["service"] = Value::Null;
        f
    };
    let mut old = base.clone();
    old["findings"] = json!([
        open(
            "ai_leak.repo_open_network",
            "fp-open-net",
            ".claude/settings.json"
        ),
        open(
            "ai_leak.repo_open_download_run",
            "fp-open-dl",
            ".claude/settings.json"
        ),
        open(
            "ai_leak.repo_open_network",
            "fp-open-other",
            ".vscode/tasks.json"
        ),
    ]);
    let mut skipped = template.clone();
    skipped["rule_id"] = json!("ai_leak.repo_open_command");
    skipped["fingerprint"] = json!("fp-open-skipped");
    skipped["status"] = json!("skipped");
    skipped["category"] = json!("ai_leak");
    skipped["location"] =
        json!({"file": ".claude/settings.json", "line": 1, "column": 1, "snippet": []});
    skipped["evidence"] = json!([".claude/settings.json"]);
    skipped["service"] = Value::Null;
    let mut new = base.clone();
    new["findings"] = json!([skipped]);

    let old_file = work.path().join("old.json");
    let new_file = work.path().join("new.json");
    write_json(&old_file, &old);
    write_json(&new_file, &new);
    let value = diff_json(&old_file, &new_file, &[]);
    let findings = value["findings"].as_array().expect("findings");
    for (rule, file, state, reason) in [
        (
            "ai_leak.repo_open_network",
            ".claude/settings.json",
            "unknown",
            Some("rule_skipped_or_error"),
        ),
        (
            "ai_leak.repo_open_download_run",
            ".claude/settings.json",
            "unknown",
            Some("rule_skipped_or_error"),
        ),
        (
            "ai_leak.repo_open_network",
            ".vscode/tasks.json",
            "closed",
            None,
        ),
    ] {
        let finding = findings
            .iter()
            .find(|f| {
                f["rule_id"] == rule && f["place"].as_str().unwrap_or_default().contains(file)
            })
            .unwrap_or_else(|| panic!("{rule} in {file}: {value}"));
        assert_eq!(finding["state"], state, "{rule} in {file}: {value}");
        if let Some(reason) = reason {
            assert_eq!(finding["reason"], reason, "{rule} in {file}: {value}");
        }
    }
}

#[test]
fn version_1_or_2_new_report_missing_findings_are_unknown_not_closed() {
    let work = TempDir::new("new_v2_baseline");
    let old_file = work.path().join("old.json");
    let new_file = work.path().join("new.json");

    for (old_version, new_version) in [(3, 2), (2, 2)] {
        let mut old = fixture_value("closed_old.json");
        let mut new = fixture_value("closed_new.json");
        old["version"] = json!(old_version);
        new["version"] = json!(new_version);
        old.as_object_mut().unwrap().remove("baseline_hidden");
        new.as_object_mut().unwrap().remove("baseline_hidden");
        write_json(&old_file, &old);
        write_json(&new_file, &new);

        let value = diff_json(&old_file, &new_file, &[]);
        assert_eq!(
            value["summary"],
            json!({"new": 0, "open": 0, "unknown": 1, "closed": 0}),
            "OLD v{old_version}, NEW v{new_version}: {value}"
        );
        assert_eq!(
            value["findings"][0]["reason"], "baseline_not_recorded",
            "{value}"
        );
        let notes = value["notes"].as_array().expect("notes");
        assert!(
            notes.iter().any(|note| {
                let note = note.as_str().unwrap_or_default();
                note.contains("NEW") && note.contains("--baseline")
            }),
            "NEW note must mention --baseline: {value}"
        );
    }
}

#[test]
fn host_groups_left_out_by_only_are_unknown_but_scanned_groups_can_close() {
    let work = TempDir::new("host_only");
    let base = fixture_value("unknown_area_not_scanned_old.json");
    let host_target = base["targets"][1].clone();
    let template = base["findings"][0].clone();
    let mut old_network = template.clone();
    old_network["fingerprint"] = json!("fp-host-network");
    let mut old_ssh = template.clone();
    old_ssh["rule_id"] = json!("ssh.config");
    old_ssh["fingerprint"] = json!("fp-host-ssh");
    old_ssh["category"] = json!("ssh");
    let mut new_ssh = template.clone();
    new_ssh["rule_id"] = json!("ssh.host_keys");
    new_ssh["fingerprint"] = json!("fp-host-ssh-pass");
    new_ssh["status"] = json!("pass");
    new_ssh["category"] = json!("ssh");

    let mut old = base.clone();
    old["targets"] = json!([host_target]);
    old["findings"] = json!([old_network, old_ssh]);
    let mut new = base;
    new["targets"] = json!([host_target]);
    new["findings"] = json!([new_ssh]);
    let old_file = work.path().join("old.json");
    let new_file = work.path().join("new.json");
    write_json(&old_file, &old);
    write_json(&new_file, &new);

    let value = diff_json(&old_file, &new_file, &[]);
    let network = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "network.exposed_services")
        .expect("network finding");
    assert_eq!(network["state"], "unknown", "{value}");
    assert_eq!(network["reason"], "area_not_scanned", "{value}");
    let ssh = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "ssh.config")
        .expect("ssh finding");
    assert_eq!(ssh["state"], "closed", "{value}");
}

#[test]
fn target_mismatch_on_stderr_escapes_hostile_names() {
    let work = TempDir::new("hostile_mismatch");
    let home = TempDir::new("hostile_mismatch_home");
    let base = fixture_value("unknown_area_not_scanned_old.json");
    let mut old = base.clone();
    old["findings"] = json!([]);
    old["targets"][1]["hostname"] = json!("web\u{1b}[31m");
    let mut new = base;
    new["findings"] = json!([]);
    new["targets"][1]["hostname"] = json!("web\u{202e}x");
    let old_file = work.path().join("old.json");
    let new_file = work.path().join("new.json");
    write_json(&old_file, &old);
    write_json(&new_file, &new);

    let out = diff_with(&old_file, &new_file, "text", &[], work.path(), home.path());
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("hostname differs"), "{err}");
    assert!(!err.contains('\u{1b}'), "raw ESC on stderr: {err:?}");
    assert!(!err.contains('\u{202e}'), "raw bidi on stderr: {err:?}");
    assert!(err.contains("\\u{1B}"), "ESC not shown: {err}");
    assert!(err.contains("\\u{202E}"), "bidi not shown: {err}");
}

#[test]
fn same_service_findings_pair_by_location_before_count() {
    let work = TempDir::new("same_service_location");
    let base = fixture_value("closed_old.json");
    let template = base["findings"][0].clone();
    let at_line = |line: u32| {
        let mut f = template.clone();
        f["rule_id"] = json!("secrets.two_lines");
        f["fingerprint"] = json!("fp-two-lines");
        f["service"] = json!("postgres");
        f["location"]["file"] = json!("src/app.env");
        f["location"]["line"] = json!(line);
        f
    };
    let mut old = base.clone();
    old["findings"] = json!([at_line(5), at_line(9)]);
    let mut new = base;
    new["findings"] = json!([at_line(9)]);
    let old_file = work.path().join("old.json");
    let new_file = work.path().join("new.json");
    write_json(&old_file, &old);
    write_json(&new_file, &new);

    let value = diff_json(&old_file, &new_file, &[]);
    assert_eq!(
        value["summary"],
        json!({"new": 0, "open": 1, "unknown": 0, "closed": 1}),
        "{value}"
    );
    let findings = value["findings"].as_array().expect("findings");
    let open = findings
        .iter()
        .find(|f| f["state"] == "open")
        .expect("open finding");
    let closed = findings
        .iter()
        .find(|f| f["state"] == "closed")
        .expect("closed finding");
    assert!(
        open["place"]
            .as_str()
            .unwrap_or_default()
            .ends_with("src/app.env:9"),
        "{value}"
    );
    assert!(
        closed["place"]
            .as_str()
            .unwrap_or_default()
            .ends_with("src/app.env:5"),
        "{value}"
    );
    let text = diff_ok(&old_file, &new_file, "text", &[]);
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("secrets.two_lines"))
        .collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("open ") && l.contains("src/app.env:9")),
        "{text}"
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("closed ") && l.contains("src/app.env:5")),
        "{text}"
    );
}

#[test]
fn old_version_3_baseline_adds_a_note() {
    let work = TempDir::new("old_baseline_note");
    let mut old = fixture_value("closed_old.json");
    old["findings"] = json!([]);
    old["baseline_hidden"] = json!(2);
    let new = fixture_value("new_new.json");
    let old_file = work.path().join("old.json");
    let new_file = work.path().join("new.json");
    write_json(&old_file, &old);
    write_json(&new_file, &new);

    let value = diff_json(&old_file, &new_file, &[]);
    assert_eq!(value["summary"]["new"], 1, "{value}");
    let notes = value["notes"].as_array().expect("notes");
    assert!(
        notes.iter().any(|note| {
            let note = note.as_str().unwrap_or_default();
            note.contains("OLD") && note.contains("--baseline")
        }),
        "missing OLD --baseline note: {value}"
    );
    let text = diff_ok(&old_file, &new_file, "text", &[]);
    assert!(
        text.lines()
            .any(|line| line.contains("OLD") && line.contains("--baseline")),
        "{text}"
    );
}

#[test]
fn shell_file_unreadable_skip_covers_findings_from_that_file_only() {
    let work = TempDir::new("shell_file_skip");
    let base = fixture_value("unknown_rule_skipped_old.json");
    let template = base["findings"][0].clone();
    let targets = json!([{
        "kind": "coding_agents",
        "users": ["alice"],
        "platform": "linux"
    }]);
    let mut old = base.clone();
    old["targets"] = targets.clone();
    old["findings"] = json!([
        coding_agent_finding(
            &template,
            "coding_agents.shell.dangerous_alias",
            "fp-shell-bashrc",
            "fail",
            json!([".bashrc:1: claude --dangerously-skip-permissions"]),
        ),
        coding_agent_finding(
            &template,
            "coding_agents.shell.dangerous_alias",
            "fp-shell-zshrc",
            "fail",
            json!([".zshrc:1: claude --dangerously-skip-permissions"]),
        ),
    ]);
    let mut new = base;
    new["targets"] = targets;
    new["findings"] = json!([coding_agent_finding(
        &template,
        "coding_agents.shell.file_unreadable",
        "fp-shell-skip",
        "skipped",
        json!(["permission denied", ".bashrc"]),
    )]);
    let old_file = work.path().join("old.json");
    let new_file = work.path().join("new.json");
    write_json(&old_file, &old);
    write_json(&new_file, &new);

    let value = diff_json(&old_file, &new_file, &[]);
    let findings = value["findings"].as_array().expect("findings");
    let bashrc = findings
        .iter()
        .find(|f| f["place"].as_str().unwrap_or_default().contains(".bashrc"))
        .expect("bashrc finding");
    assert_eq!(bashrc["state"], "unknown", "{value}");
    assert_eq!(bashrc["reason"], "rule_skipped_or_error", "{value}");
    let zshrc = findings
        .iter()
        .find(|f| f["place"].as_str().unwrap_or_default().contains(".zshrc"))
        .expect("zshrc finding");
    assert_eq!(zshrc["state"], "closed", "{value}");
}

#[test]
fn a_file_the_new_scan_only_counted_is_unknown() {
    let old_repo = demo_repo("long_line");
    let work = TempDir::new("long_line_work");
    let home = TempDir::new("long_line_home");
    scan(old_repo.path(), work.path(), home.path(), "old.json");

    // One long line: the scan skips the file as minified, the password stays.
    let file = old_repo.path().join("src/config.js");
    let mut text = fs::read_to_string(&file).unwrap();
    text.push_str(&format!("const pad = \"{}\";\n", "a ".repeat(700)));
    fs::write(&file, text).unwrap();
    let new = scan(old_repo.path(), work.path(), home.path(), "new.json");
    assert_eq!(new["targets"][0]["coverage"]["skipped"]["minified"], 1);

    let old_file = work.path().join("old.json");
    let new_file = work.path().join("new.json");
    let value = diff_json(&old_file, &new_file, &[]);
    assert_eq!(value["summary"]["closed"], 0, "{value}");
    let secret = value["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["category"] == "secrets")
        .expect("the secret");
    assert_eq!(secret["state"], "unknown", "{value}");
    assert_eq!(secret["reason"], "missed_list_incomplete", "{value}");
    assert_eq!(value["paths"][0]["state"], "unknown", "{value}");

    // As many as before: nothing was hidden since OLD.
    for (kind, old_count, new_count, state) in [
        ("minified", 2, 2, "closed"),
        ("minified", 2, 1, "closed"),
        ("symlink", 0, 1, "unknown"),
        ("binary", 0, 3, "closed"),
    ] {
        let mut old = fixture_value("closed_old.json");
        let mut new = fixture_value("closed_new.json");
        old["targets"][0]["coverage"]["skipped"][kind] = json!(old_count);
        new["targets"][0]["coverage"]["skipped"][kind] = json!(new_count);
        write_json(&old_file, &old);
        write_json(&new_file, &new);
        let value = diff_json(&old_file, &new_file, &[]);
        assert_eq!(
            value["findings"][0]["state"], state,
            "{kind} {old_count} -> {new_count}: {value}"
        );
    }
}

#[test]
fn a_scan_of_a_folder_inside_the_other_closes_nothing() {
    let work = TempDir::new("nested_folder");
    let old_file = work.path().join("old.json");
    let new_file = work.path().join("new.json");
    for (old_path, new_path, state) in [
        ("repo", "repo/src", "unknown"),
        ("repo/src", "repo", "unknown"),
        (".", "src", "unknown"),
        ("C:\\work\\repo", "C:\\work\\repo\\src", "unknown"),
        (".", "./", "closed"),
        (".", "/build/repo", "closed"),
        (".", "../repo", "closed"),
        (".", "C:\\work\\repo", "closed"),
        ("/build/repo", "/build/repo-2", "closed"),
    ] {
        let mut old = fixture_value("closed_old.json");
        let mut new = fixture_value("closed_new.json");
        old["targets"][0]["path"] = json!(old_path);
        new["targets"][0]["path"] = json!(new_path);
        write_json(&old_file, &old);
        write_json(&new_file, &new);
        let value = diff_json(&old_file, &new_file, &[]);
        let finding = &value["findings"][0];
        assert_eq!(finding["state"], state, "{old_path} -> {new_path}: {value}");
        if state == "unknown" {
            assert_eq!(finding["reason"], "area_not_scanned", "{value}");
        }
    }
}

#[test]
fn findings_of_different_services_pair_by_place_first() {
    let work = TempDir::new("other_service_place");
    let base = fixture_value("closed_old.json");
    let at = |line: u32, service: Value| {
        let mut f = base["findings"][0].clone();
        f["location"]["line"] = json!(line);
        f["service"] = service;
        f
    };
    // OLD of version 2 has no services, NEW does; line 4 was fixed.
    let mut old = base.clone();
    old["findings"] = json!([at(4, Value::Null), at(9, Value::Null)]);
    let mut new = base.clone();
    new["findings"] = json!([at(9, json!("postgres"))]);
    let old_file = work.path().join("old.json");
    let new_file = work.path().join("new.json");
    write_json(&old_file, &old);
    write_json(&new_file, &new);
    let value = diff_json(&old_file, &new_file, &[]);
    let place = |state: &str| {
        value["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["state"] == state)
            .map(|f| f["place"].clone())
    };
    assert_eq!(place("open"), Some(json!("src/fixed.js:9")), "{value}");
    assert_eq!(place("closed"), Some(json!("src/fixed.js:4")), "{value}");
}

#[test]
fn markdown_shows_a_file_name_as_it_is() {
    let work = TempDir::new("md_name");
    let mut old = fixture_value("closed_old.json");
    old["findings"][0]["location"]["file"] = json!("src/a&b.js");
    let old_file = work.path().join("old.json");
    write_json(&old_file, &old);
    let md = diff_ok(&old_file, &fixture("closed_new.json"), "md", &[]);
    assert!(md.contains("`src/a&b.js:4`"), "{md}");
}
