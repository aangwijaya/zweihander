//! The `zwei-web` binary knows `--version` and `--help`; everything else is a
//! usage error.

use std::process::{Command, Output};

fn zwei_web(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_zwei-web"))
        .args(args)
        .output()
        .expect("run zwei-web")
}

#[test]
fn version_prints_the_name_and_the_version() {
    let out = zwei_web(&["--version"]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("zwei-web {}\n", env!("CARGO_PKG_VERSION"))
    );
    assert!(out.stderr.is_empty());
}

#[test]
fn help_goes_to_stdout() {
    let out = zwei_web(&["--help"]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("zwei-web --version"));
    assert!(out.stderr.is_empty());
}

#[test]
fn everything_else_is_exit_2_with_an_empty_stdout() {
    let cases: [&[&str]; 6] = [
        &[],
        &["scan"],
        &["--verbose"],
        &["https://example.test/"],
        &["--version", "extra"],
        &["--help", "extra"],
    ];
    for args in cases {
        let out = zwei_web(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?}: stdout carries data only");
        assert!(
            String::from_utf8_lossy(&out.stderr).starts_with("zwei-web: "),
            "{args:?}"
        );
    }
}
