//! M7W.3: which modes run on Windows, tested on every platform.

use zwei_tui::cli::{Command, HELP, Parsed, parse};
use zwei_tui::os::{WINDOWS_HELP, unavailable_on_windows};

fn command(args: &[&str]) -> Command {
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    match parse(&args) {
        Ok(Parsed::Run(command)) => command,
        other => panic!("{args:?}: {other:?}"),
    }
}

#[test]
fn windows_runs_code_scans_and_saved_reports_only() {
    for (args, in_repo) in [
        (&["code", "."][..], false),
        (&["code", "x", "--format", "json"], false),
        (&["--report", "r.json"], false),
        (&["host", "--report", "r.json"], false),
        (&[], true),
        (&["--format", "json"], true),
    ] {
        assert_eq!(
            unavailable_on_windows(&command(args), in_repo),
            None,
            "{args:?}"
        );
    }
}

#[test]
fn windows_says_why_and_what_to_do_instead() {
    for (args, in_repo, wants) in [
        (&["host"][..], true, ["zwei host", "WSL"]),
        (&["host", "--no-sudo"], true, ["zwei host", "WSL"]),
        (&["coding-agents"], true, ["zwei coding-agents", "WSL"]),
        (&["--shell-history"], true, ["zwei coding-agents", "WSL"]),
        (&[], false, ["not in a git repo", "zwei code <PATH>"]),
    ] {
        let why = unavailable_on_windows(&command(args), in_repo)
            .unwrap_or_else(|| panic!("{args:?} must be refused"));
        for want in wants {
            assert!(why.contains(want), "{args:?}: {why}");
        }
        assert!(!why.contains('\n'), "one line: {why}");
    }
}

#[cfg(unix)]
#[test]
fn every_mode_is_available_on_unix() {
    for args in [&[][..], &["host"], &["coding-agents"], &["code", "."]] {
        assert_eq!(zwei_tui::os::unavailable(&command(args)), None, "{args:?}");
    }
}

#[test]
fn the_windows_note_names_the_commands_that_need_wsl() {
    for want in ["zwei coding-agents", "zwei host", "WSL"] {
        assert!(WINDOWS_HELP.contains(want));
    }
    assert!(!HELP.contains("WINDOWS"));
}
