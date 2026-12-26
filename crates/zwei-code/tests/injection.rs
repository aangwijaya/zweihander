//! Acceptance tests for M7B.5: SQL and shell injection Rules.

use std::path::{Path, PathBuf};

use zwei_code::rules::{Rule, embedded_rules};
use zwei_code::secrets::{Lang, scan_text};
use zwei_code::{ScanOpts, scan_files};
use zwei_core::{Category, Confidence, Exposure, Finding, Report, Severity, Target};

const SHELL: &str = "injection.shell_command_from_variable";
const SQL: &str = "injection.sql_from_variable";

fn fixture(name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "injection",
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn rules() -> Vec<Rule> {
    embedded_rules().expect("embedded rules load")
}

fn scan(name: &str, path: &str) -> Vec<Finding> {
    scan_text(&rules(), path, &fixture(name), Lang::En)
}

fn count(findings: &[Finding], rule: &str) -> usize {
    findings.iter().filter(|f| f.rule_id == rule).count()
}

#[track_caller]
fn assert_fires(rule: &str, name: &str, path: &str) {
    let findings = scan(name, path);
    assert!(
        count(&findings, rule) > 0,
        "{name} at {path} must produce `{rule}`: {findings:#?}"
    );
}

#[track_caller]
fn assert_clean(rule: &str, name: &str, path: &str) {
    let findings = scan(name, path);
    assert_eq!(
        count(&findings, rule),
        0,
        "{name} at {path} must not produce `{rule}`: {findings:#?}"
    );
}

#[test]
fn injection_rules_have_expected_metadata() {
    let rules = rules();
    let expected: &[(&str, Severity, Confidence, Exposure, &str)] = &[
        (
            SHELL,
            Severity::High,
            Confidence::Low,
            Exposure::Internet,
            "CWE-78",
        ),
        (
            SQL,
            Severity::High,
            Confidence::Low,
            Exposure::Internet,
            "CWE-89",
        ),
    ];
    for &(id, severity, confidence, exposure, cwe) in expected {
        let rule = rules
            .iter()
            .find(|rule| rule.id == id)
            .unwrap_or_else(|| panic!("missing embedded rule `{id}`"));
        assert_eq!(rule.category, Category::Injection, "{id}");
        assert_eq!(rule.severity, severity, "{id}");
        assert_eq!(rule.confidence, confidence, "{id}");
        assert_eq!(rule.exposure, exposure, "{id}");
        assert_eq!(rule.cwe, vec![cwe], "{id}");
        assert!(rule.source.is_some(), "{id}");
        assert!(
            !rule.message.en.is_empty() && !rule.message.id.is_empty(),
            "{id}"
        );
        assert!(
            !rule.remediation.en.is_empty() && !rule.remediation.id.is_empty(),
            "{id}"
        );
        let description = rule
            .description
            .as_ref()
            .unwrap_or_else(|| panic!("{id}: description"));
        assert!(
            !description.en.is_empty() && !description.id.is_empty(),
            "{id}"
        );
    }
}

#[test]
fn shell_command_from_variable_fires_on_js_and_python_forms() {
    for (name, path) in [
        (
            "shell_command_from_variable/js_exec_vulnerable.js",
            "src/run.js",
        ),
        (
            "shell_command_from_variable/js_child_process_exec_vulnerable.js",
            "src/run.js",
        ),
        (
            "shell_command_from_variable/js_await_exec_vulnerable.js",
            "src/run.js",
        ),
        (
            "shell_command_from_variable/js_execsync_vulnerable.js",
            "src/run.js",
        ),
        (
            "shell_command_from_variable/js_execasync_vulnerable.js",
            "src/run.ts",
        ),
        (
            "shell_command_from_variable/py_os_system_f_vulnerable.py",
            "run.py",
        ),
        (
            "shell_command_from_variable/py_os_system_percent_vulnerable.py",
            "run.py",
        ),
        (
            "shell_command_from_variable/py_os_popen_plus_vulnerable.py",
            "run.py",
        ),
        (
            "shell_command_from_variable/py_os_system_format_vulnerable.py",
            "run.py",
        ),
        (
            "shell_command_from_variable/py_subprocess_f_shell_vulnerable.py",
            "run.py",
        ),
    ] {
        assert_fires(SHELL, name, path);
    }
}

#[test]
fn shell_command_from_variable_ignores_safe_forms() {
    for (name, path) in [
        ("shell_command_from_variable/js_exec_safe.js", "src/run.js"),
        (
            "shell_command_from_variable/py_subprocess_list_safe.py",
            "run.py",
        ),
        (
            "shell_command_from_variable/py_os_system_constant_safe.py",
            "run.py",
        ),
        (
            "shell_command_from_variable/py_subprocess_no_shell_safe.py",
            "run.py",
        ),
    ] {
        assert_clean(SHELL, name, path);
    }
}

#[test]
fn sql_from_variable_fires_on_js_and_python_forms() {
    for (name, path) in [
        (
            "sql_from_variable/js_query_template_vulnerable.js",
            "src/db.js",
        ),
        ("sql_from_variable/js_raw_concat_vulnerable.js", "src/db.js"),
        (
            "sql_from_variable/js_query_raw_unsafe_template_vulnerable.js",
            "src/db.ts",
        ),
        (
            "sql_from_variable/js_execute_raw_unsafe_concat_vulnerable.js",
            "src/db.ts",
        ),
        (
            "sql_from_variable/py_execute_f_double_vulnerable.py",
            "db.py",
        ),
        (
            "sql_from_variable/py_execute_f_single_vulnerable.py",
            "db.py",
        ),
        ("sql_from_variable/py_execute_concat_vulnerable.py", "db.py"),
        (
            "sql_from_variable/py_execute_percent_paren_vulnerable.py",
            "db.py",
        ),
        (
            "sql_from_variable/py_execute_percent_word_vulnerable.py",
            "db.py",
        ),
        ("sql_from_variable/py_execute_format_vulnerable.py", "db.py"),
    ] {
        assert_fires(SQL, name, path);
    }
}

#[test]
fn sql_from_variable_ignores_parameterized_and_safe_forms() {
    for (name, path) in [
        ("sql_from_variable/js_query_params_safe.js", "src/db.js"),
        (
            "sql_from_variable/js_sql_tagged_template_safe.js",
            "src/db.js",
        ),
        ("sql_from_variable/js_regex_exec_safe.js", "src/db.js"),
        ("sql_from_variable/py_execute_params_safe.py", "db.py"),
    ] {
        assert_clean(SQL, name, path);
        assert_clean(SHELL, name, path);
    }
}

#[test]
fn injection_rules_respect_their_file_globs() {
    assert_clean(
        SHELL,
        "shell_command_from_variable/js_exec_vulnerable.js",
        "src/run.go",
    );
    assert_clean(
        SQL,
        "sql_from_variable/js_query_template_vulnerable.js",
        "src/db.go",
    );
    assert_clean(
        SQL,
        "sql_from_variable/js_query_template_vulnerable.js",
        "src/db.rb",
    );
}

fn scan_report(files: &[(String, String)]) -> Report {
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    };
    scan_files(
        files.to_vec(),
        target,
        None,
        &ScanOpts::default(),
        &mut |_| {},
    )
    .expect("scan_files")
}

fn fixture_files(dir: &Path, base: &Path, out: &mut Vec<(String, String)>) {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.expect("fixture entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            fixture_files(&path, base, out);
        } else {
            let rel = path
                .strip_prefix(base)
                .expect("under fixture root")
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
            out.push((rel, text));
        }
    }
}

/// Every injection fixture gives the same Findings with LF and CRLF line endings.
#[test]
fn crlf_gives_the_same_result_as_lf() {
    let base: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", "injection"]
        .iter()
        .collect();
    let mut files = Vec::new();
    fixture_files(&base, &base, &mut files);
    assert!(!files.is_empty(), "no injection fixtures");

    let lf_files: Vec<(String, String)> = files
        .iter()
        .map(|(path, text)| (path.clone(), text.replace("\r\n", "\n")))
        .collect();
    let crlf_files: Vec<(String, String)> = lf_files
        .iter()
        .map(|(path, text)| (path.clone(), text.replace('\n', "\r\n")))
        .collect();

    let lf = scan_report(&lf_files);
    let crlf = scan_report(&crlf_files);
    assert!(lf.findings.iter().any(|f| f.rule_id == SHELL));
    assert!(lf.findings.iter().any(|f| f.rule_id == SQL));
    assert_eq!(lf.findings, crlf.findings, "Findings differ");
    assert_eq!(lf.suppressed, crlf.suppressed, "Suppressions differ");
}

/// The call starts where the evidence says, not on the line before.
#[test]
fn shell_finding_points_at_the_call() {
    let found = scan(
        "shell_command_from_variable/js_exec_vulnerable.js",
        "src/run.js",
    );
    let shell = found.iter().find(|f| f.rule_id == SHELL).expect("Finding");
    assert_eq!(shell.location.as_ref().expect("location").line, 3);
}
