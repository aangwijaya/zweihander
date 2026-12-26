//! #230: `scripts/install.sh --host` also installs the Host Scanner.
//! The published copy runs with a fake `sudo` that records its arguments.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

const TAG: &str = "v9.8.7";
const X86: &str = "x86_64-unknown-linux-musl";
const ARM: &str = "aarch64-unknown-linux-musl";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("zwei-install-host-{}-{n}", std::process::id()));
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

fn exec(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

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

/// The scripts as the release job makes them: its own step, run for `TAG`.
fn published() -> String {
    use std::os::unix::fs::symlink;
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
    fs::read_to_string(tmp.0.join("install.sh")).unwrap()
}

struct Setup {
    dir: Temp,
    script: String,
    arch: &'static str,
    uid: u32,
    refuse_sudo: bool,
    path: Vec<PathBuf>,
}

struct Run {
    code: Option<i32>,
    text: String,
}

impl Setup {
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
            std::os::unix::fs::symlink(at, bin.join(tool)).unwrap();
        }
        let s = Setup {
            dir,
            script: published(),
            arch: "x86_64",
            uid: 1000,
            refuse_sudo: false,
            path: vec![bin],
        };
        let log = s.at("download.log").display().to_string();
        let served = s.at("served").display().to_string();
        exec(
            &s.at("bin/curl"),
            &format!(
                "#!/bin/sh\nfor a; do [ \"${{prev:-}}\" != -o ] || out=$a; prev=$a; done\n\
                 echo \"curl $a\" >>'{log}'\n\
                 exec cat '{served}'/\"${{a##*/}}\" >\"$out\"\n"
            ),
        );
        exec(
            &s.at("bin/uname"),
            "#!/bin/sh\ncase \"$1\" in -s) echo \"$FAKE_OS\" ;; -m) echo \"$FAKE_ARCH\" ;; esac\n",
        );
        exec(
            &s.at("bin/id"),
            "#!/bin/sh\nprintf '%s\\n' \"${FAKE_UID:-1000}\"\n",
        );
        let install = s.at("bin/install");
        exec(
            &install,
            &format!(
                "#!/bin/sh\nset -eu\nprintf '%s\\n' \"$*\" >>'{log}'\n\
                 src=''\nprev=''\n\
                 for a; do src=$prev; prev=$a; done\n\
                 dest=$prev\n\
                 [ \"$dest\" = /usr/local/bin/zwei-host ] || {{ echo \"fake install: unexpected destination: $dest\" >&2; exit 1; }}\n\
                 mkdir -p '{sandbox}/usr/local/bin'\n\
                 cat \"$src\" > '{sandbox}/usr/local/bin/zwei-host'\n\
                 chmod 755 '{sandbox}/usr/local/bin/zwei-host'\n",
                log = s.at("install.log").display(),
                sandbox = s.at("sandbox").display(),
            ),
        );
        exec(
            &s.at("bin/sudo"),
            &format!(
                "#!/bin/sh\nset -eu\n\
                 [ -x \"$HOME/.local/bin/zwei\" ] || {{ echo 'fake sudo: zwei is not installed yet' >&2; exit 1; }}\n\
                 printf '%s\\n' \"$*\" >>'{log}'\n\
                 if [ \"${{FAKE_SUDO_REFUSE:-0}}\" = 1 ]; then\n\
                   echo 'sudo: a password is required' >&2\n\
                   exit 1\n\
                 fi\n\
                 if [ \"${{1:-}}\" = install ]; then\n\
                   shift\n\
                   exec '{install}' \"$@\"\n\
                 fi\n\
                 echo \"fake sudo: unexpected command: $*\" >&2\n\
                 exit 1\n",
                log = s.at("sudo.log").display(),
                install = install.display(),
            ),
        );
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

    fn installed_host(&self) -> PathBuf {
        self.at("sandbox/usr/local/bin/zwei-host")
    }

    fn archive(&self, target: &str, zwei: &str) {
        let name = format!("zwei-{TAG}-{target}");
        let dir = self.at(&name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        exec(&dir.join("zwei"), zwei);
        exec(
            &dir.join("zwei-host"),
            &format!("#!/bin/sh\necho zwei-host {TAG} {target}\n"),
        );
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

    fn run(&self, args: &[&str]) -> Run {
        let file = self.at("piped.sh");
        fs::write(&file, &self.script).unwrap();
        let out = Command::new("/bin/sh")
            .arg("-s")
            .arg("--")
            .args(args)
            .stdin(fs::File::open(&file).unwrap())
            .env_clear()
            .env("PATH", std::env::join_paths(&self.path).unwrap())
            .env("HOME", self.at("home"))
            .env("TMPDIR", self.at("tmp"))
            .env("FAKE_OS", "Linux")
            .env("FAKE_ARCH", self.arch)
            .env("FAKE_UID", self.uid.to_string())
            .env("FAKE_SUDO_REFUSE", if self.refuse_sudo { "1" } else { "0" })
            .current_dir(&self.dir.0)
            .output()
            .unwrap();
        assert!(names(&self.at("tmp")).is_empty(), "temporary files left");
        Run {
            code: out.status.code(),
            text: format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
        }
    }

    fn log(&self, name: &str) -> Vec<String> {
        fs::read_to_string(self.at(name))
            .unwrap_or_default()
            .lines()
            .map(String::from)
            .collect()
    }

    fn host_body(&self) -> String {
        format!("#!/bin/sh\necho zwei-host {TAG} {X86}\n")
    }
}

fn assert_host_call(s: &Setup, call: &str, sudo_command: bool) {
    let flags: &[&str] = if sudo_command {
        &["install", "-o", "root", "-g", "root", "-m", "0755"]
    } else {
        &["-o", "root", "-g", "root", "-m", "0755"]
    };
    let parts: Vec<&str> = call.split(' ').collect();
    assert_eq!(parts.len(), flags.len() + 2, "{call}");
    assert_eq!(&parts[..flags.len()], flags, "{call}");
    let src = parts[flags.len()];
    let dest = parts[flags.len() + 1];
    assert_eq!(dest, "/usr/local/bin/zwei-host", "{call}");
    assert!(src.starts_with(s.at("tmp").to_str().unwrap()), "{call}");
    assert!(
        src.ends_with(&format!("/zwei-{TAG}-{X86}/zwei-host")),
        "{call}"
    );
}

/// This Release's script again, so the hash is checked before anything runs as root.
fn manual_command() -> String {
    format!(
        "\n  curl -fsSL https://github.com/aangwijaya/zweihander/releases/download/{TAG}/install.sh \
         | sh -s -- --host\n"
    )
}

#[test]
fn host_option_installs_zwei_and_zwei_host() {
    let s = Setup::new();
    let run = s.run(&["--host"]);
    assert!(run.code == Some(0), "{}", run.text);
    assert!(run.text.contains(&format!("Installed zwei 9.8.7 {X86}")));
    assert!(
        run.text
            .contains("Installed the Host Scanner as /usr/local/bin/zwei-host")
    );
    assert_eq!(names(&s.at("home/.local/bin")), ["zwei"]);
    assert!(ok(&mut Command::new(s.zwei())).starts_with("zwei 9.8.7"));
    assert_eq!(
        fs::read_to_string(s.installed_host()).unwrap(),
        s.host_body()
    );

    let calls = s.log("sudo.log");
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_host_call(&s, &calls[0], true);
    assert_eq!(s.log("install.log").len(), 1);
}

#[test]
fn without_host_sudo_is_never_called_and_last_line_names_host() {
    let mut s = Setup::new();
    // The test machine may have a Host Scanner of its own.
    s.script = s
        .script
        .replace("/usr/local/bin/zwei-host", "/nonexistent/zwei-host")
        .replace("/usr/bin/zwei-host", "/nonexistent/zwei-host");
    let run = s.run(&[]);
    assert!(run.code == Some(0), "{}", run.text);
    assert_eq!(names(&s.at("home/.local/bin")), ["zwei"]);
    assert!(!s.installed_host().exists());
    assert!(s.log("sudo.log").is_empty(), "sudo was called");
    assert!(s.log("install.log").is_empty(), "install was called");
    let last = run
        .text
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .expect("output");
    assert!(last.contains("sh -s -- --host"), "{last}");
}

#[test]
fn a_wrong_hash_never_calls_sudo() {
    let s = Setup::new();
    s.archive(X86, "#!/bin/sh\necho changed\n");
    let run = s.run(&["--host"]);
    assert_eq!(run.code, Some(1), "{}", run.text);
    assert!(
        run.text.contains("does not match SHA256SUMS"),
        "{}",
        run.text
    );
    assert!(s.log("sudo.log").is_empty(), "sudo was called");
    assert!(s.log("install.log").is_empty(), "install was called");
    assert!(names(&s.at("home")).is_empty());
    assert!(!s.installed_host().exists());
}

#[test]
fn refused_sudo_keeps_zwei_and_prints_the_manual_command() {
    let mut s = Setup::new();
    s.refuse_sudo = true;
    let run = s.run(&["--host"]);
    assert_eq!(run.code, Some(1), "{}", run.text);
    assert!(
        run.text.contains("sudo: a password is required"),
        "{}",
        run.text
    );
    assert!(run.text.contains(&manual_command()), "{}", run.text);
    // Nothing that was not checked may be piped into root.
    assert!(!run.text.contains("sudo install"), "{}", run.text);
    assert!(
        run.text.contains("export PATH=\"$HOME/.local/bin:$PATH\""),
        "{}",
        run.text
    );
    assert!(!run.text.contains("fake sudo"), "{}", run.text);
    assert_eq!(names(&s.at("home/.local/bin")), ["zwei"]);
    assert!(ok(&mut Command::new(s.zwei())).starts_with("zwei 9.8.7"));
    assert!(!s.installed_host().exists());
    assert_eq!(s.log("sudo.log").len(), 1);
    assert!(s.log("install.log").is_empty());
}

#[test]
fn missing_sudo_keeps_zwei_and_prints_the_manual_command() {
    let s = Setup::new();
    fs::remove_file(s.at("bin/sudo")).unwrap();
    let run = s.run(&["--host"]);
    assert_eq!(run.code, Some(1), "{}", run.text);
    assert!(run.text.contains(&manual_command()), "{}", run.text);
    assert!(
        run.text.contains("export PATH=\"$HOME/.local/bin:$PATH\""),
        "{}",
        run.text
    );
    assert_eq!(names(&s.at("home/.local/bin")), ["zwei"]);
    assert!(ok(&mut Command::new(s.zwei())).starts_with("zwei 9.8.7"));
    assert!(!s.installed_host().exists());
    assert!(s.log("install.log").is_empty());
}

#[test]
fn host_hint_is_hidden_when_zwei_host_is_installed() {
    let mut s = Setup::new();
    let installed = s.installed_host();
    fs::create_dir_all(installed.parent().unwrap()).unwrap();
    exec(&installed, "#!/bin/sh\n");
    s.script = s
        .script
        .replace("/usr/local/bin/zwei-host", &installed.to_string_lossy());
    let run = s.run(&[]);
    assert!(run.code == Some(0), "{}", run.text);
    assert!(!run.text.contains("sh -s -- --host"), "{}", run.text);
    assert!(
        !run.text.contains("To install the Host Scanner too"),
        "{}",
        run.text
    );
    assert!(s.log("sudo.log").is_empty(), "sudo was called");
    assert!(s.log("install.log").is_empty(), "install was called");
}

#[test]
fn unknown_option_stops_before_any_download() {
    for args in [&["--bogus"][..], &["--host", "--bogus"][..]] {
        let s = Setup::new();
        let run = s.run(args);
        assert_eq!(run.code, Some(1), "{args:?}: {}", run.text);
        assert!(
            run.text.contains("unknown option"),
            "{args:?}: {}",
            run.text
        );
        assert!(s.log("download.log").is_empty(), "{args:?}");
        assert!(s.log("sudo.log").is_empty(), "{args:?}");
        assert!(s.log("install.log").is_empty(), "{args:?}");
        assert!(names(&s.at("home")).is_empty(), "{args:?}");
        assert!(!s.installed_host().exists(), "{args:?}");
    }
}

#[test]
fn updates_over_an_older_zwei_host() {
    let s = Setup::new();
    fs::create_dir_all(s.at("sandbox/usr/local/bin")).unwrap();
    exec(&s.installed_host(), "#!/bin/sh\necho old\n");
    let run = s.run(&["--host"]);
    assert!(run.code == Some(0), "{}", run.text);
    assert_eq!(
        fs::read_to_string(s.installed_host()).unwrap(),
        s.host_body()
    );
    let calls = s.log("sudo.log");
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_host_call(&s, &calls[0], true);
}

#[test]
fn as_root_sudo_is_not_called() {
    let mut s = Setup::new();
    s.uid = 0;
    let run = s.run(&["--host"]);
    assert!(run.code == Some(0), "{}", run.text);
    assert!(s.log("sudo.log").is_empty(), "sudo was called as root");
    assert_eq!(
        fs::read_to_string(s.installed_host()).unwrap(),
        s.host_body()
    );
    let calls = s.log("install.log");
    assert_eq!(calls.len(), 1, "{calls:?}");
    assert_host_call(&s, &calls[0], false);
}
