use std::process::Command;

#[test]
fn version_flag_prints_version_and_exits_zero() {
    let out = Command::new(env!("CARGO_BIN_EXE_zwei"))
        .arg("--version")
        .output()
        .expect("failed to run zwei");
    assert!(out.status.success(), "expected exit code 0");
    let stdout = String::from_utf8(out.stdout).expect("stdout is not utf-8");
    assert_eq!(stdout.trim(), format!("zwei {}", env!("CARGO_PKG_VERSION")));
}

#[test]
fn unknown_argument_exits_two() {
    let out = Command::new(env!("CARGO_BIN_EXE_zwei"))
        .arg("--not-a-real-flag")
        .output()
        .expect("failed to run zwei");
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr).expect("stderr is not utf-8");
    assert!(
        stderr.contains("belum diimplementasikan"),
        "stderr must contain \"belum diimplementasikan\", got: {stderr}"
    );
}
