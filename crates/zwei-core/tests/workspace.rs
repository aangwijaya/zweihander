use std::path::{Path, PathBuf};

fn root_files() -> Vec<PathBuf> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let crates = manifest_dir.parent().expect("crates/ directory");
    vec![
        crates.join("zwei-core/src/lib.rs"),
        crates.join("zwei-code/src/lib.rs"),
        crates.join("zwei-coding-agent/src/lib.rs"),
        crates.join("zwei-tui/src/main.rs"),
    ]
}

#[test]
fn report_version_is_one() {
    assert_eq!(zwei_core::REPORT_VERSION, 1);
}

#[test]
fn every_crate_root_forbids_unsafe() {
    for root in root_files() {
        let contents = std::fs::read_to_string(&root)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", root.display()));
        assert!(
            contents.contains("#![forbid(unsafe_code)]"),
            "{} must contain #![forbid(unsafe_code)]",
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
