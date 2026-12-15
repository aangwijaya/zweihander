//! Platform detection: `linux`, `macos`, or `wsl`.

/// Platform from `std::env::consts::OS` and the kernel `osrelease`.
///
/// WSL is a Linux kernel whose release mentions `microsoft` (any case).
pub fn platform_from(os: &str, osrelease: &str) -> &'static str {
    if os == "macos" {
        "macos"
    } else if osrelease.to_ascii_lowercase().contains("microsoft") {
        "wsl"
    } else {
        "linux"
    }
}

/// Platform of the running machine.
pub fn detect() -> &'static str {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    platform_from(std::env::consts::OS, &release)
}
