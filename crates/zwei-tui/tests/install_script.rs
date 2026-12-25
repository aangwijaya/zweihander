//! #225: `scripts/install.sh` and `scripts/install.ps1`, run without a network.
//! The published copy, with the tag written in, is what these tests run.

#![cfg(any(target_os = "linux", windows))]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

const TAG: &str = "v9.8.7";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A new empty folder, removed at the end of the test.
struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("zwei-install-{}-{n}", std::process::id()));
        fs::create_dir(&dir).expect("temp folder");
        Temp(dir)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = fs::read_dir(dir)
        .expect("folder")
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    out.sort();
    out
}

fn ok(cmd: &mut Command) -> String {
    let out = cmd.output().expect("command starts");
    assert!(
        out.status.success(),
        "{cmd:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    const X86: &str = "x86_64-unknown-linux-musl";
    const ARM: &str = "aarch64-unknown-linux-musl";

    /// Every program the script may use. `PATH` holds only these, so a new need shows up here.
    const TOOLS: [&str; 13] = [
        "sh",
        "awk",
        "cat",
        "chmod",
        "cp",
        "cut",
        "gzip",
        "mkdir",
        "mktemp",
        "mv",
        "rm",
        "sha256sum",
        "tar",
    ];

    fn exec(path: &Path, text: &str) {
        fs::write(path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// The scripts as the release job makes them: its own step, run for `TAG`.
    fn published() -> String {
        let yml = fs::read_to_string(root().join(".github/workflows/release.yml")).unwrap();
        let step = yml.split("- name: Install scripts").nth(1).expect("step");
        let run: String = step
            .split("run: |\n")
            .nth(1)
            .expect("run block")
            .lines()
            .take_while(|l| l.starts_with("          "))
            .map(|l| format!("{}\n", l.trim_start()))
            .collect();
        let tmp = Temp::new();
        symlink(
            root().join("scripts").canonicalize().unwrap(),
            tmp.0.join("scripts"),
        )
        .unwrap();
        ok(Command::new("bash")
            .args(["-c", &run])
            .env("TAG", TAG)
            .current_dir(&tmp.0));
        let ps1 = fs::read_to_string(tmp.0.join("install.ps1")).unwrap();
        assert!(ps1.contains(&format!("$tag = '{TAG}'")), "install.ps1 tag");
        fs::read_to_string(tmp.0.join("install.sh")).unwrap()
    }

    struct Setup {
        dir: Temp,
        script: String,
        os: &'static str,
        arch: &'static str,
        path: Vec<PathBuf>,
    }

    struct Run {
        ok: bool,
        text: String,
    }

    impl Setup {
        /// A served Release for both targets, a home, and a `curl` that reads from that folder.
        fn new() -> Self {
            let dir = Temp::new();
            for d in ["bin", "served", "home", "tmp"] {
                fs::create_dir(dir.0.join(d)).unwrap();
            }
            let bin = dir.0.join("bin");
            for tool in TOOLS {
                let at = ["/usr/bin", "/bin"]
                    .iter()
                    .map(|d| Path::new(d).join(tool))
                    .find(|p| p.exists())
                    .unwrap_or_else(|| panic!("no {tool}"));
                symlink(at, bin.join(tool)).unwrap();
            }
            exec(
                &bin.join("uname"),
                "#!/bin/sh\ncase \"$1\" in -s) echo \"$FAKE_OS\" ;; -m) echo \"$FAKE_ARCH\" ;; esac\n",
            );
            let s = Setup {
                path: vec![bin],
                dir,
                script: published(),
                os: "Linux",
                arch: "x86_64",
            };
            // The last argument is the URL for `curl` and `wget`, as the script calls them.
            s.downloader("curl", "-o");
            for target in [X86, ARM] {
                s.archive(target, &format!("#!/bin/sh\necho 'zwei 9.8.7 {target}'\n"));
            }
            s.sums();
            s
        }

        fn at(&self, rel: &str) -> PathBuf {
            self.dir.0.join(rel)
        }

        fn zwei(&self) -> PathBuf {
            self.at("home/.local/bin/zwei")
        }

        fn downloader(&self, name: &str, output: &str) {
            exec(
                &self.at("bin").join(name),
                &format!(
                    "#!/bin/sh\nfor a; do [ \"${{prev:-}}\" != {output} ] || out=$a; prev=$a; done\n\
                     echo \"{name} $a\" >>'{log}'\n\
                     exec cat '{served}'/\"${{a##*/}}\" >\"$out\"\n",
                    log = self.at("log").display(),
                    served = self.at("served").display(),
                ),
            );
        }

        fn archive(&self, target: &str, zwei: &str) {
            let name = format!("zwei-{TAG}-{target}");
            let dir = self.at(&name);
            fs::create_dir_all(&dir).unwrap();
            exec(&dir.join("zwei"), zwei);
            exec(&dir.join("zwei-host"), "#!/bin/sh\n");
            ok(Command::new("tar")
                .arg("-czf")
                .arg(self.at("served").join(format!("{name}.tar.gz")))
                .arg("-C")
                .arg(&self.dir.0)
                .arg(&name));
        }

        fn sums(&self) {
            let out = ok(Command::new("sh")
                .args(["-c", "sha256sum zwei-*"])
                .current_dir(self.at("served")));
            fs::write(self.at("served/SHA256SUMS"), out).unwrap();
        }

        fn edit_sums(&self, f: impl Fn(&str) -> String) {
            let path = self.at("served/SHA256SUMS");
            let old = fs::read_to_string(&path).unwrap();
            let new = f(&old);
            assert_ne!(old, new, "the edit changes SHA256SUMS");
            fs::write(&path, new).unwrap();
        }

        /// `cat install.sh | sh`, the way users start it.
        fn run(&self) -> Run {
            self.run_text(&self.script)
        }

        fn run_text(&self, script: &str) -> Run {
            let file = self.at("piped.sh");
            fs::write(&file, script).unwrap();
            let out = Command::new("/bin/sh")
                .stdin(fs::File::open(&file).unwrap())
                .env_clear()
                .env("PATH", std::env::join_paths(&self.path).unwrap())
                .env("HOME", self.at("home"))
                .env("TMPDIR", self.at("tmp"))
                .env("FAKE_OS", self.os)
                .env("FAKE_ARCH", self.arch)
                .current_dir(&self.dir.0)
                .output()
                .unwrap();
            assert!(names(&self.at("tmp")).is_empty(), "temporary files left");
            Run {
                ok: out.status.success(),
                text: format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ),
            }
        }

        fn log(&self) -> String {
            fs::read_to_string(self.at("log")).unwrap_or_default()
        }

        /// It fails, says why, and leaves the home as it was.
        fn refuses(&self, why: &str) {
            let old = "#!/bin/sh\necho old\n";
            let run = self.run();
            assert!(!run.ok, "{}", run.text);
            assert!(
                run.text.contains("zwei was not installed") && run.text.contains(why),
                "no {why:?} in: {}",
                run.text
            );
            assert!(names(&self.at("home")).is_empty(), "home changed");

            fs::create_dir_all(self.at("home/.local/bin")).unwrap();
            exec(&self.zwei(), old);
            assert!(!self.run().ok);
            assert_eq!(fs::read_to_string(self.zwei()).unwrap(), old);
            assert_eq!(names(&self.at("home/.local/bin")), ["zwei"]);
        }
    }

    #[test]
    fn installs_only_zwei_for_the_machine() {
        for (arch, target) in [
            ("x86_64", X86),
            ("amd64", X86),
            ("aarch64", ARM),
            ("arm64", ARM),
        ] {
            let mut s = Setup::new();
            s.arch = arch;
            let run = s.run();
            assert!(run.ok, "{}", run.text);
            assert!(run.text.contains(&format!("Installed zwei 9.8.7 {target}")));
            assert_eq!(names(&s.at("home")), [".local"]);
            assert_eq!(names(&s.at("home/.local")), ["bin"]);
            assert_eq!(names(&s.at("home/.local/bin")), ["zwei"], "no zwei-host");
            let mode = fs::metadata(s.zwei()).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755);
            let base = format!("https://github.com/aangwijaya/zweihander/releases/download/{TAG}");
            assert_eq!(
                s.log(),
                format!("curl {base}/zwei-{TAG}-{target}.tar.gz\ncurl {base}/SHA256SUMS\n")
            );
        }
    }

    #[test]
    fn a_second_install_replaces_the_old_one() {
        let s = Setup::new();
        fs::create_dir_all(s.at("home/.local/bin")).unwrap();
        exec(&s.zwei(), "#!/bin/sh\necho old\n");
        assert!(s.run().ok);
        assert!(s.run().ok);
        assert!(ok(&mut Command::new(s.zwei())).starts_with("zwei 9.8.7"));
        assert_eq!(names(&s.at("home/.local/bin")), ["zwei"]);
    }

    #[test]
    fn a_wrong_hash_installs_nothing() {
        let s = Setup::new();
        s.archive(X86, "#!/bin/sh\necho changed\n");
        s.refuses("does not match SHA256SUMS");
    }

    #[test]
    fn a_missing_hash_installs_nothing() {
        let s = Setup::new();
        s.edit_sums(|t| t.lines().filter(|l| !l.contains(X86)).collect());
        s.refuses("SHA256SUMS has no hash");

        // A longer name that only ends the same way is another file.
        let s = Setup::new();
        s.edit_sums(|t| t.replace("  zwei-", "  old-zwei-"));
        s.refuses("SHA256SUMS has no hash");
    }

    #[test]
    fn a_failed_download_installs_nothing() {
        for file in [format!("zwei-{TAG}-{X86}.tar.gz"), "SHA256SUMS".into()] {
            let s = Setup::new();
            fs::remove_file(s.at("served").join(&file)).unwrap();
            s.refuses(&format!("cannot download https://github.com/aangwijaya/zweihander/releases/download/{TAG}/{file}"));
        }
    }

    #[test]
    fn a_binary_that_does_not_run_installs_nothing() {
        let s = Setup::new();
        s.archive(X86, "#!/bin/sh\nexit 1\n");
        s.sums();
        let run = s.run();
        assert!(!run.ok);
        assert!(run.text.contains("does not run on this system"));
        assert!(names(&s.at("home/.local/bin")).is_empty());
    }

    #[test]
    fn other_systems_get_a_message_and_no_download() {
        for (os, arch, why) in [
            ("Darwin", "arm64", "--tag v9.8.7 zwei-tui"),
            ("FreeBSD", "amd64", "FreeBSD is not supported"),
            ("Linux", "armv7l", "there is no binary for armv7l"),
        ] {
            let mut s = Setup::new();
            (s.os, s.arch) = (os, arch);
            s.refuses(why);
            assert_eq!(s.log(), "", "{os} {arch}");
        }
    }

    #[test]
    fn the_copy_in_the_repo_has_no_version_and_stops() {
        let mut s = Setup::new();
        s.script = fs::read_to_string(root().join("scripts/install.sh")).unwrap();
        s.refuses("this copy has no version");
        assert_eq!(s.log(), "");
    }

    #[test]
    fn a_script_that_was_cut_off_does_nothing() {
        let s = Setup::new();
        let last = s.script.rfind("main \"$@\"").expect("the call is last");
        assert_eq!(&s.script[last..], "main \"$@\"\n");
        let cuts = s.script[..last]
            .match_indices('\n')
            .flat_map(|(at, _)| [at + 1, at.saturating_sub(1)])
            .chain([last + 3]);
        for cut in cuts {
            s.run_text(&s.script[..cut]);
            assert_eq!(s.log(), "", "a download after a cut at byte {cut}");
        }
        assert!(names(&s.at("home")).is_empty());
    }

    #[test]
    fn wget_is_used_without_curl() {
        let s = Setup::new();
        fs::remove_file(s.at("bin/curl")).unwrap();
        s.refuses("curl or wget is needed");

        let s = Setup::new();
        fs::remove_file(s.at("bin/curl")).unwrap();
        s.downloader("wget", "-O");
        let run = s.run();
        assert!(run.ok, "{}", run.text);
        assert_eq!(s.log().matches("wget https://").count(), 2);
        assert!(s.zwei().exists());
    }

    #[test]
    fn says_when_zwei_will_not_start_by_name() {
        let hint = "export PATH=\"$HOME/.local/bin:$PATH\"";
        let mut s = Setup::new();
        let run = s.run();
        assert!(run.text.contains(hint), "{}", run.text);

        let ours = s.at("home/.local/bin");
        s.path.push(ours);
        let run = s.run();
        assert!(!run.text.contains(hint) && !run.text.contains("Note:"));

        // An older one that comes first in PATH.
        exec(&s.at("bin/zwei"), "#!/bin/sh\n");
        let run = s.run();
        assert!(run.ok);
        let other = format!("still starts {}", s.at("bin/zwei").display());
        assert!(run.text.contains(&other), "{}", run.text);
    }
}

#[cfg(windows)]
mod windows {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;

    const USER_KEY: &str = "CreateSubKey('Environment')";

    /// Windows PowerShell 5.1 is part of Windows; PowerShell 7 is tested where it is installed.
    fn shells() -> Vec<&'static str> {
        let has7 = Command::new("pwsh")
            .args(["-NoProfile", "-Command", "exit 0"])
            .status()
            .is_ok_and(|s| s.success());
        assert!(
            has7 || std::env::var_os("CI").is_none(),
            "pwsh is part of the CI image"
        );
        if has7 {
            vec!["powershell", "pwsh"]
        } else {
            vec!["powershell"]
        }
    }

    fn powershell(shell: &str, file: &Path) -> Command {
        let mut cmd = Command::new(shell);
        // A 5.1 started below PowerShell 7 must not load the modules of 7.
        cmd.env_remove("PSModulePath")
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy"])
            .args(["Bypass", "-File"])
            .arg(file);
        cmd
    }

    struct Setup {
        dir: Temp,
        shell: &'static str,
        script: String,
        /// Stands in for `HKCU\Environment`, so the real user PATH is never touched.
        key: String,
    }

    struct Run {
        ok: bool,
        text: String,
    }

    impl Setup {
        fn new(shell: &'static str) -> Self {
            let dir = Temp::new();
            for d in ["served", "local", "tmp"] {
                fs::create_dir(dir.0.join(d)).unwrap();
            }
            let key = format!("Software\\{}", dir.0.file_name().unwrap().to_string_lossy());
            let text = fs::read_to_string(root().join("scripts/install.ps1")).unwrap();
            assert_eq!(text.matches(USER_KEY).count(), 1);
            assert_eq!(text.matches("@TAG@").count(), 1);
            let script = text
                .replace(USER_KEY, &format!("CreateSubKey('{key}')"))
                .replace("@TAG@", TAG);
            let s = Setup {
                dir,
                shell,
                script,
                key,
            };
            s.archive(&fs::read(env!("CARGO_BIN_EXE_zwei")).unwrap());
            s.sums();
            s
        }

        fn at(&self, rel: &str) -> PathBuf {
            self.dir.0.join(rel)
        }

        fn bin(&self) -> PathBuf {
            self.at("local").join("Programs").join("zwei")
        }

        fn ps(&self, text: &str) -> String {
            let file = self.at("step.ps1");
            fs::write(&file, format!("$ErrorActionPreference = 'Stop'\n{text}")).unwrap();
            ok(&mut powershell(self.shell, &file))
        }

        fn archive(&self, exe: &[u8]) {
            let name = format!("zwei-{TAG}-x86_64-pc-windows-msvc");
            let dir = self.at(&name);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("zwei.exe"), exe).unwrap();
            self.ps(&format!(
                "Compress-Archive -Path '{}' -DestinationPath '{}' -Force",
                dir.display(),
                self.at("served").join(format!("{name}.zip")).display()
            ));
        }

        /// In the format of `sha256sum`: lower-case hash, two spaces, name.
        fn sums(&self) {
            let served = self.at("served");
            self.ps(&format!(
                "$t = Get-ChildItem '{0}' -Filter *.zip | ForEach-Object {{ \
                 (Get-FileHash $_.FullName).Hash.ToLower() + '  ' + $_.Name + \"`n\" }}\n\
                 [IO.File]::WriteAllText('{0}\\SHA256SUMS', -join $t)",
                served.display()
            ));
        }

        fn set_path(&self, value: &str, kind: &str) {
            self.ps(&format!(
                "$k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('{}')\n\
                 $k.SetValue('Path', '{value}', '{kind}')",
                self.key
            ));
        }

        /// The stored PATH as `<kind> <value>`, or empty.
        fn path(&self) -> String {
            self.ps(&format!(
                "$k = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('{}')\n\
                 if ($k -and $k.GetValueNames() -contains 'Path') {{\n\
                 Write-Output ([string]$k.GetValueKind('Path') + ' ' + \
                 $k.GetValue('Path', '', 'DoNotExpandEnvironmentNames')) }}",
                self.key
            ))
            .trim()
            .to_string()
        }

        /// `irm … | iex`, with downloads read from the served folder. The last line
        /// proves that the window stays open and shows the PATH of that window.
        fn run(&self) -> Run {
            let script = self.at("install.ps1");
            fs::write(&script, &self.script).unwrap();
            let file = self.at("run.ps1");
            fs::write(
                &file,
                format!(
                    "function Invoke-WebRequest([string]$Uri, [string]$OutFile, [switch]$UseBasicParsing) {{\n\
                     Write-Output \"GET $Uri\" | Out-Host\n\
                     Copy-Item -LiteralPath (Join-Path '{}' ($Uri -split '/')[-1]) $OutFile -ErrorAction Stop }}\n\
                     $failed = 0\n\
                     try {{ Get-Content -Raw -LiteralPath '{}' | Invoke-Expression }} \
                     catch {{ $failed = 1; Write-Output \"$_\" }}\n\
                     Write-Output \"after:$env:Path\"\n\
                     exit $failed\n",
                    self.at("served").display(),
                    script.display()
                ),
            )
            .unwrap();
            let out = powershell(self.shell, &file)
                .env("LOCALAPPDATA", self.at("local"))
                .env("TEMP", self.at("tmp"))
                .env("TMP", self.at("tmp"))
                .output()
                .unwrap();
            let left: Vec<String> = names(&self.at("tmp"))
                .into_iter()
                .filter(|n| n.starts_with("zwei-"))
                .collect();
            assert!(left.is_empty(), "temporary files left: {left:?}");
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(text.contains("after:"), "the session ended: {text}");
            Run {
                ok: out.status.success(),
                text,
            }
        }

        fn refuses(&self, why: &str) {
            let run = self.run();
            assert!(!run.ok, "{}", run.text);
            // PowerShell may wrap long lines.
            let text = run.text.replace(['\r', '\n'], "");
            assert!(
                text.contains("zwei was not installed") && text.contains(why),
                "no {why:?} in: {}",
                run.text
            );
            assert!(!self.bin().exists(), "something was installed");
            assert_eq!(self.path(), "", "PATH changed");
        }
    }

    impl Drop for Setup {
        fn drop(&mut self) {
            // Only the key of this test.
            if self.key.starts_with("Software\\zwei-install-") {
                let _ = Command::new("reg")
                    .args(["delete", &format!("HKCU\\{}", self.key), "/f"])
                    .output();
            }
        }
    }

    #[test]
    fn installs_and_adds_the_folder_to_path_once() {
        for shell in shells() {
            let s = Setup::new(shell);
            s.set_path("%USERPROFILE%\\bin;C:\\tools;", "ExpandString");
            let run = s.run();
            assert!(run.ok, "{}", run.text);
            let bin = s.bin();
            assert_eq!(names(&bin), ["zwei.exe"]);
            let base = format!("https://github.com/aangwijaya/zweihander/releases/download/{TAG}");
            assert!(
                run.text
                    .contains(&format!("GET {base}/zwei-{TAG}-x86_64-pc-windows-msvc.zip"))
            );
            assert!(run.text.contains(&format!("GET {base}/SHA256SUMS")));
            let after = run.text.split("after:").nth(1).unwrap();
            assert!(after.contains(&bin.display().to_string()), "open window");

            // `%USERPROFILE%` stays as written, also after a second install.
            let want = format!(
                "ExpandString %USERPROFILE%\\bin;C:\\tools;{}",
                bin.display()
            );
            assert_eq!(s.path(), want);
            assert!(s.run().ok);
            assert_eq!(s.path(), want);
        }
    }

    #[test]
    fn keeps_the_kind_of_the_stored_path() {
        for shell in shells() {
            let s = Setup::new(shell);
            assert!(s.run().ok);
            assert_eq!(s.path(), format!("ExpandString {}", s.bin().display()));

            let s = Setup::new(shell);
            s.set_path("C:\\tools", "String");
            assert!(s.run().ok);
            assert_eq!(s.path(), format!("String C:\\tools;{}", s.bin().display()));
        }
    }

    #[test]
    fn a_wrong_or_missing_hash_installs_nothing() {
        for shell in shells() {
            let s = Setup::new(shell);
            let sums = s.at("served").join("SHA256SUMS");
            let good = fs::read_to_string(&sums).unwrap();

            fs::write(&sums, format!("{}{}", "0".repeat(64), &good[64..])).unwrap();
            s.refuses("does not match SHA256SUMS");
            fs::write(&sums, good.replace("  zwei-", "  old-zwei-")).unwrap();
            s.refuses("SHA256SUMS has no hash");
            fs::remove_file(&sums).unwrap();
            let run = s.run();
            assert!(!run.ok && !s.bin().exists(), "{}", run.text);
        }
    }

    #[test]
    fn a_running_zwei_is_kept() {
        for shell in shells() {
            let s = Setup::new(shell);
            fs::create_dir_all(s.bin()).unwrap();
            let exe = s.bin().join("zwei.exe");
            fs::write(&exe, "old").unwrap();
            // Like a running program: others may read the file, not replace it.
            let held = fs::OpenOptions::new()
                .read(true)
                .share_mode(1)
                .open(&exe)
                .unwrap();
            let run = s.run();
            assert!(!run.ok, "{}", run.text);
            assert!(run.text.contains("Close every running zwei"));
            assert_eq!(names(&s.bin()), ["zwei.exe"]);
            assert_eq!(fs::read_to_string(&exe).unwrap(), "old");
            drop(held);
            assert!(s.run().ok);
            assert_ne!(fs::read(&exe).unwrap(), b"old");
        }
    }

    #[test]
    fn the_copy_in_the_repo_has_no_version_and_stops() {
        for shell in shells() {
            let mut s = Setup::new(shell);
            s.script = s.script.replace(TAG, "@TAG@");
            s.refuses("this copy has no version");
        }
    }

    #[test]
    fn a_script_that_was_cut_off_does_nothing() {
        let mut s = Setup::new("powershell");
        let full = s.script.clone();
        let end = full.rfind("\n}").expect("the block closes last");
        for cut in [end, full.find("$first").unwrap(), full.len() / 2] {
            s.script = full[..cut].to_string();
            let run = s.run();
            assert!(!run.ok && !run.text.contains("GET "), "{}", run.text);
            assert!(!s.bin().exists());
        }
    }
}
