use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

fn crate_manifests() -> Vec<(String, PathBuf)> {
    let crates = workspace_root().join("crates");
    vec![
        "zwei-core".to_string(),
        "zwei-code".to_string(),
        "zwei-coding-agent".to_string(),
        "zwei-tui".to_string(),
    ]
    .into_iter()
    .map(|name| {
        let path = crates.join(&name).join("Cargo.toml");
        (name, path)
    })
    .collect()
}

fn root_files() -> Vec<PathBuf> {
    let crates = workspace_root().join("crates");
    vec![
        crates.join("zwei-core/src/lib.rs"),
        crates.join("zwei-code/src/lib.rs"),
        crates.join("zwei-coding-agent/src/lib.rs"),
        crates.join("zwei-tui/src/main.rs"),
    ]
}

fn toml_section(toml: &str, section: &str) -> Option<Vec<String>> {
    let mut lines = Vec::new();
    let mut in_section = false;
    for raw in toml.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix('[') {
            let header = rest.trim_end_matches(']').trim();
            in_section = header == section;
            continue;
        }
        if in_section && !line.is_empty() {
            lines.push(line.to_string());
        }
    }
    (!lines.is_empty() || toml.contains(&format!("[{section}]"))).then_some(lines)
}

#[test]
fn report_version_is_three() {
    assert_eq!(zwei_core::REPORT_VERSION, 3);
}

#[test]
fn every_crate_root_forbids_unsafe() {
    for root in root_files() {
        let contents = std::fs::read_to_string(&root)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", root.display()));
        assert!(
            contents
                .lines()
                .any(|line| line.trim() == "#![forbid(unsafe_code)]"),
            "{} must contain the exact line `#![forbid(unsafe_code)]`",
            root.display()
        );
    }
}

#[test]
fn crate_roots_exist() {
    for root in root_files() {
        assert!(
            Path::new(&root).is_file(),
            "missing crate root: {}",
            root.display()
        );
    }
}

#[test]
fn workspace_lints_forbid_unsafe_code() {
    let toml = std::fs::read_to_string(workspace_root().join("Cargo.toml"))
        .expect("failed to read root Cargo.toml");
    let section = toml_section(&toml, "workspace.lints.rust")
        .expect("root Cargo.toml must contain [workspace.lints.rust]");
    assert!(
        section
            .iter()
            .any(|line| line == "unsafe_code = \"forbid\""),
        "[workspace.lints.rust] must contain `unsafe_code = \"forbid\"`"
    );
}

#[test]
fn every_crate_uses_workspace_lints() {
    for (name, manifest) in crate_manifests() {
        let toml = std::fs::read_to_string(&manifest)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", manifest.display()));
        let section = toml_section(&toml, "lints")
            .unwrap_or_else(|| panic!("{} must contain [lints]", manifest.display()));
        assert!(
            section.iter().any(|line| line == "workspace = true"),
            "{} must contain `workspace = true` in [lints]",
            name
        );
    }
}
