//! `zwei-web init` and the state it keeps, with the real binary in a folder of
//! its own under the temporary folder of the system.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use zwei_core::verify::verify_line;
use zwei_web::Env;
use zwei_web::cli::{self, EXIT_OK, EXIT_USAGE};
use zwei_web::client::Network;
use zwei_web::scope::{self, Origin};
use zwei_web::state::{State, StateError};
use zwei_web::user;

const PUBLIC: &str = "https://example.com";

struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// `<tmp>/repo` with a `.git` folder, and `<tmp>/home` next to it.
struct Sandbox(PathBuf);

impl Sandbox {
    fn new(name: &str) -> Sandbox {
        let dir =
            std::env::temp_dir().join(format!("zwei-web-state-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("repo/.git")).expect("create the repo");
        fs::create_dir_all(dir.join("home")).expect("create the home");
        Sandbox(dir.canonicalize().expect("canonical"))
    }

    fn repo(&self) -> PathBuf {
        self.0.join("repo")
    }

    fn toml_path(&self) -> PathBuf {
        self.repo().join("zwei.toml")
    }

    fn toml(&self) -> String {
        fs::read_to_string(self.toml_path()).expect("zwei.toml")
    }

    /// The default state folder.
    fn state(&self) -> PathBuf {
        self.0.join("home/.local/state/zweihander/web")
    }

    fn env(&self) -> Env {
        Env {
            cwd: self.repo(),
            home: Some(self.0.join("home")),
            xdg_state_home: None,
            euid: Some(fs::metadata(&self.0).expect("metadata").uid()),
        }
    }

    fn run_with(&self, args: &[&str], xdg_state_home: Option<&Path>) -> Ran {
        let mut command = Command::new(env!("CARGO_BIN_EXE_zwei-web"));
        command
            .args(args)
            .current_dir(self.repo())
            .env_clear()
            .env("HOME", self.0.join("home"));
        if let Some(path) = xdg_state_home {
            command.env("XDG_STATE_HOME", path);
        }
        let out = command.output().expect("run zwei-web");
        Ran {
            code: out.status.code(),
            stdout: String::from_utf8(out.stdout).expect("UTF-8"),
            stderr: String::from_utf8(out.stderr).expect("UTF-8"),
        }
    }

    fn init(&self, args: &[&str]) -> Ran {
        self.run_with(&[&["init"], args].concat(), None)
    }

    /// Like [`Sandbox::init`], for a call that must succeed.
    fn init_ok(&self, args: &[&str]) -> String {
        let ran = self.init(args);
        assert_eq!(ran.code, Some(0), "{args:?}: {}", ran.stderr);
        assert_eq!(ran.stderr, "", "{args:?}");
        ran.stdout
    }

    /// For a call that must fail with exit 2 and change nothing.
    fn init_refused(&self, args: &[&str]) -> String {
        let before = fs::read(self.toml_path()).ok();
        let ran = self.init(args);
        assert_eq!(ran.code, Some(2), "{args:?}: {}", ran.stdout);
        assert_eq!(ran.stdout, "", "{args:?}");
        assert_eq!(fs::read(self.toml_path()).ok(), before, "{args:?}");
        assert!(!self.state().exists(), "{args:?}: state was written");
        ran.stderr
    }

    fn secret(&self, url: &str) -> Option<[u8; 32]> {
        let origin = Origin::parse(url).expect("origin");
        let state = State::locate(&self.env()).expect("state");
        state
            .secret(&origin)
            .expect("read the state")
            .map(|s| *s.as_bytes())
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .mode()
        & 0o7777
}

fn files_below(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).expect("read_dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            files.extend(files_below(&path));
        } else {
            files.push(path);
        }
    }
    files
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn init_writes_the_target_and_prints_the_line() {
    let sandbox = Sandbox::new("first");
    let stdout = sandbox.init_ok(&["https://Example.com/"]);
    let scope = scope::parse(sandbox.toml().as_bytes()).expect("scope");
    assert_eq!(scope.targets.len(), 1);
    assert_eq!(scope.targets[0].origin.to_string(), PUBLIC);
    assert_eq!(scope.targets[0].label, scope::Label::Production);

    let secret = sandbox.secret(PUBLIC).expect("an entry");
    let line = verify_line(&secret, PUBLIC);
    assert!(stdout.lines().any(|l| l.trim() == line), "{stdout}");
    assert!(
        stdout.contains("https://example.com/.well-known/zwei-verify.txt"),
        "{stdout}"
    );
}

#[test]
fn folders_are_0700_and_files_0600() {
    let sandbox = Sandbox::new("permissions");
    // A folder that was too open is closed.
    fs::create_dir_all(sandbox.state()).expect("state folder");
    fs::set_permissions(sandbox.state(), fs::Permissions::from_mode(0o755)).expect("chmod");
    sandbox.init_ok(&[PUBLIC]);
    assert_eq!(mode(&sandbox.state()), 0o700);
    let files = files_below(&sandbox.state());
    assert_eq!(files.len(), 1, "no temporary file stays: {files:?}");
    assert_eq!(mode(&files[0]), 0o600);
    let mut folder = files[0].parent().expect("parent");
    while folder != sandbox.0.join("home/.local/state") {
        assert_eq!(mode(folder), 0o700, "{}", folder.display());
        folder = folder.parent().expect("parent");
    }
}

#[test]
fn a_state_file_that_others_can_read_is_refused() {
    let sandbox = Sandbox::new("open-file");
    sandbox.init_ok(&[PUBLIC]);
    let file = files_below(&sandbox.state()).remove(0);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).expect("chmod");
    let ran = sandbox.init(&[PUBLIC]);
    assert_eq!(ran.code, Some(2));
    assert!(ran.stderr.contains("0600"), "{}", ran.stderr);
}

#[test]
fn a_damaged_or_symlinked_state_file_is_refused() {
    let sandbox = Sandbox::new("damaged");
    sandbox.init_ok(&[PUBLIC]);
    let file = files_below(&sandbox.state()).remove(0);
    let good = fs::read(&file).expect("read");
    fs::write(&file, &good[..good.len() / 2]).expect("write");
    assert_eq!(sandbox.init(&[PUBLIC]).code, Some(2));

    let elsewhere = sandbox.0.join("elsewhere");
    fs::write(&elsewhere, &good).expect("write");
    fs::remove_file(&file).expect("remove");
    symlink(&elsewhere, &file).expect("symlink");
    assert_eq!(sandbox.init(&[PUBLIC]).code, Some(2));
}

/// A copied entry would publish the secret of one site for another.
#[test]
fn an_entry_of_another_origin_is_refused() {
    let sandbox = Sandbox::new("other-origin");
    sandbox.init_ok(&[PUBLIC]);
    let first = files_below(&sandbox.state()).remove(0);
    sandbox.init_ok(&["https://example.org"]);
    let second = files_below(&sandbox.state())
        .into_iter()
        .find(|path| *path != first)
        .expect("a second entry");
    fs::copy(&first, &second).expect("copy");
    let ran = sandbox.init(&["https://example.org"]);
    assert_eq!(ran.code, Some(2), "{}", ran.stdout);
    assert!(ran.stderr.contains("damaged"), "{}", ran.stderr);
}

#[test]
fn a_symlinked_state_folder_is_refused() {
    let sandbox = Sandbox::new("symlinked-folder");
    let elsewhere = sandbox.0.join("elsewhere");
    fs::create_dir_all(&elsewhere).expect("folder");
    fs::create_dir_all(sandbox.state().parent().expect("parent")).expect("folder");
    symlink(&elsewhere, sandbox.state()).expect("symlink");
    let ran = sandbox.init(&[PUBLIC]);
    assert_eq!(ran.code, Some(2), "{}", ran.stdout);
    assert!(files_below(&elsewhere).is_empty());
}

#[test]
fn a_second_init_keeps_the_secret_and_the_file() {
    let sandbox = Sandbox::new("second");
    let first = sandbox.init_ok(&[PUBLIC]);
    let secret = sandbox.secret(PUBLIC);
    let toml = sandbox.toml();
    let second = sandbox.init_ok(&["https://EXAMPLE.com:443"]);
    assert_eq!(sandbox.secret(PUBLIC), secret);
    assert_eq!(sandbox.toml(), toml);
    let line = |out: &str| {
        out.lines()
            .find(|l| l.contains("zwei-verify-v1="))
            .map(str::to_string)
    };
    assert!(line(&first).is_some());
    assert_eq!(line(&first), line(&second));
}

#[test]
fn every_origin_has_its_own_random_secret() {
    let sandbox = Sandbox::new("own-secret");
    let urls = [PUBLIC, "http://example.com", "https://example.com:8443"];
    let secrets: Vec<_> = urls
        .iter()
        .map(|url| {
            sandbox.init_ok(&[url]);
            sandbox.secret(url).expect("an entry")
        })
        .collect();
    assert_ne!(secrets[0], secrets[1]);
    assert_ne!(secrets[0], secrets[2]);
    assert_ne!(secrets[1], secrets[2]);

    let other = Sandbox::new("own-secret-2");
    other.init_ok(&[PUBLIC]);
    assert_ne!(other.secret(PUBLIC), Some(secrets[0]));
}

#[test]
fn a_target_that_is_only_in_the_file_is_not_authorized() {
    let sandbox = Sandbox::new("only-in-file");
    sandbox.init_ok(&["http://127.0.0.1:8080"]);
    let added = "\n[[scope.target]]\nurl = \"http://192.168.1.1\"\nlabel = \"staging\"\n";
    fs::write(sandbox.toml_path(), sandbox.toml() + added).expect("write");

    let scope = scope::load(&sandbox.repo(), sandbox.env().euid).expect("scope");
    let state = State::locate(&sandbox.env()).expect("state");
    let error = state.secrets_for(&scope).expect_err("no entry");
    assert!(matches!(&error, StateError::NoEntry(o) if o.len() == 1));
    assert_eq!(error.exit_code(), EXIT_USAGE);
    let message = error.to_string();
    assert!(
        message.contains("zwei-web init http://192.168.1.1"),
        "{message}"
    );
    assert!(!message.contains("127.0.0.1"), "{message}");

    sandbox.init_ok(&["http://192.168.1.1"]);
    let secrets = state.secrets_for(&scope).expect("authorized");
    assert_eq!(secrets.len(), 2);
}

#[test]
fn state_inside_the_repo_is_refused() {
    let sandbox = Sandbox::new("inside");
    let link = sandbox.0.join("link");
    symlink(sandbox.repo(), &link).expect("symlink");
    for path in [
        sandbox.repo().join("state"),
        sandbox.repo(),
        link.join("state"),
        sandbox.0.join("home/../repo/state"),
    ] {
        let ran = sandbox.run_with(&["init", PUBLIC], Some(&path));
        assert_eq!(ran.code, Some(2), "{}: {}", path.display(), ran.stdout);
        assert!(ran.stderr.contains("git repo"), "{}", ran.stderr);
    }
    assert!(!sandbox.toml_path().exists());
    assert!(!sandbox.repo().join("state").exists());

    // Also from a folder below the root of the repo.
    let sub = sandbox.repo().join("sub");
    fs::create_dir(&sub).expect("folder");
    let env = Env {
        cwd: sub,
        xdg_state_home: Some(sandbox.repo().join("state")),
        ..sandbox.env()
    };
    assert!(matches!(
        State::locate(&env),
        Err(StateError::InsideRepo(_))
    ));
}

#[test]
fn xdg_state_home_is_used_only_when_it_is_absolute() {
    let sandbox = Sandbox::new("xdg");
    let xdg = sandbox.0.join("xdg");
    let ran = sandbox.run_with(&["init", PUBLIC], Some(&xdg));
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    assert_eq!(files_below(&xdg.join("zweihander/web")).len(), 1);
    assert!(!sandbox.state().exists());

    for relative in ["", "state"] {
        let ran = sandbox.run_with(&["init", PUBLIC], Some(Path::new(relative)));
        assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    }
    assert_eq!(files_below(&sandbox.state()).len(), 1);
    assert!(!sandbox.repo().join("state").exists());
}

#[test]
fn without_a_home_folder_there_is_no_state() {
    let sandbox = Sandbox::new("no-home");
    for home in [None, Some(PathBuf::from("relative"))] {
        let env = Env {
            home,
            ..sandbox.env()
        };
        assert!(matches!(State::locate(&env), Err(StateError::NoHome)));
    }
}

#[test]
fn the_secret_is_not_shown_anywhere() {
    let sandbox = Sandbox::new("no-secret");
    let mut output = String::new();
    for args in [
        &["init", PUBLIC][..],
        &["init", PUBLIC],
        &["init", PUBLIC, "--label", "staging"],
    ] {
        let ran = sandbox.run_with(args, None);
        output += &ran.stdout;
        output += &ran.stderr;
    }
    let secret = sandbox.secret(PUBLIC).expect("an entry");
    let file = fs::read_to_string(&files_below(&sandbox.state())[0]).expect("state file");
    // The search below would find it.
    assert!(file.contains(&hex(&secret)));
    assert!(!output.contains(&hex(&secret)));
    assert!(!sandbox.toml().contains(&hex(&secret)));

    let origin = Origin::parse(PUBLIC).expect("origin");
    let state = State::locate(&sandbox.env()).expect("state");
    let debug = format!("{:?}", state.secret(&origin));
    assert!(!debug.contains(&hex(&secret)));
    assert!(!debug.contains(&format!("{}, {}", secret[0], secret[1])));
}

#[test]
fn comments_and_formatting_stay() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/scope/valid.toml");
    let before = fs::read_to_string(fixture).expect("fixture");
    let sandbox = Sandbox::new("formatting");
    // Without the last line break, and with Windows line breaks.
    for text in [
        before.clone(),
        before.trim_end().to_string(),
        before.replace('\n', "\r\n"),
    ] {
        fs::write(sandbox.toml_path(), &text).expect("write");
        fs::set_permissions(sandbox.toml_path(), fs::Permissions::from_mode(0o640)).expect("chmod");
        sandbox.init_ok(&[PUBLIC, "--label", "staging"]);
        let after = sandbox.toml();
        assert!(after.starts_with(&text), "{after}");
        assert_eq!(mode(&sandbox.toml_path()), 0o640);
        assert_eq!(
            after.matches("\r\n").count() == after.matches('\n').count(),
            text.contains("\r\n")
        );
        let scope = scope::parse(after.as_bytes()).expect("scope");
        assert_eq!(scope.targets.len(), 3);
        assert_eq!(scope.targets[2].label, scope::Label::Staging);
    }
}

#[test]
fn a_file_with_only_other_sections_gets_a_scope() {
    let sandbox = Sandbox::new("other-sections");
    let text = "[context]\nrepo_visibility = \"private\"\n";
    fs::write(sandbox.toml_path(), text).expect("write");
    sandbox.init_ok(&[PUBLIC]);
    assert!(sandbox.toml().starts_with(text));
    assert!(scope::parse(sandbox.toml().as_bytes()).is_ok());
}

#[test]
fn a_target_that_is_already_listed_is_not_added_twice() {
    let sandbox = Sandbox::new("listed");
    let text = "[[scope.target]]\nurl = \"https://EXAMPLE.com:443/\"\nlabel = \"staging\"\n";
    fs::write(sandbox.toml_path(), text).expect("write");
    // Another label is not silently ignored.
    let stderr = sandbox.init_refused(&[PUBLIC, "--label", "production"]);
    assert!(stderr.contains("staging"), "{stderr}");
    sandbox.init_ok(&[PUBLIC]);
    assert_eq!(sandbox.toml(), text);
    assert!(sandbox.secret(PUBLIC).is_some());
}

#[test]
fn a_file_that_cannot_be_extended_is_left_alone() {
    let sandbox = Sandbox::new("inline");
    let text = "[scope]\ntarget = [{ url = \"https://a.example\", label = \"staging\" }]\n";
    fs::write(sandbox.toml_path(), text).expect("write");
    let stderr = sandbox.init_refused(&[PUBLIC]);
    assert!(stderr.contains("url = \"https://example.com\""), "{stderr}");

    fs::write(sandbox.toml_path(), "[scope]\nwindow = \"always\"\n").expect("write");
    assert!(sandbox.init_refused(&[PUBLIC]).contains("window"));

    fs::remove_file(sandbox.toml_path()).expect("remove");
    let elsewhere = sandbox.0.join("elsewhere.toml");
    fs::write(&elsewhere, "").expect("write");
    symlink(&elsewhere, sandbox.toml_path()).expect("symlink");
    assert!(sandbox.init_refused(&[PUBLIC]).contains("symlink"));
}

#[test]
fn a_local_target_needs_no_file() {
    let sandbox = Sandbox::new("local");
    for url in [
        "http://localhost:3000",
        "http://app.localhost",
        "http://app.test",
        "http://127.0.0.1:8080",
        "http://192.168.1.10",
        "http://[::1]:8080",
        "http://[fd00::1]",
    ] {
        let stdout = sandbox.init_ok(&[url]);
        assert!(stdout.contains("No file is needed"), "{url}: {stdout}");
        assert!(!stdout.contains("zwei-verify"), "{url}: {stdout}");
        assert!(sandbox.secret(url).is_some(), "{url}");
    }
    for url in ["http://8.8.8.8", "https://localhost.example.com"] {
        let stdout = sandbox.init_ok(&[url]);
        assert!(stdout.contains("zwei-verify-v1="), "{url}: {stdout}");
    }
}

#[test]
fn bad_arguments_change_nothing() {
    let sandbox = Sandbox::new("arguments");
    for args in [
        &[][..],
        &["example.com"],
        &["https://example.com/admin"],
        &["http://169.254.169.254"],
        &["http://0.0.0.0"],
        &["http://[::ffff:169.254.169.254]"],
        &[PUBLIC, PUBLIC],
        &[PUBLIC, "--label"],
        &[PUBLIC, "--label", "test"],
        &[PUBLIC, "--label", "staging", "--label", "staging"],
        &[PUBLIC, "--allow-root"],
    ] {
        let stderr = sandbox.init_refused(args);
        assert!(stderr.starts_with("zwei-web: "), "{args:?}: {stderr}");
    }
    let stderr = sandbox.init_refused(&["https://user:EXAMPLE-password@example.com"]);
    assert!(!stderr.contains("EXAMPLE-password"), "{stderr}");
}

#[test]
fn root_is_refused() {
    let sandbox = Sandbox::new("root");
    let env = Env {
        euid: Some(0),
        ..sandbox.env()
    };
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let args = ["init".to_string(), PUBLIC.to_string()];
    let code = cli::run(&args, &env, &mut stdout, &mut stderr);
    assert_eq!(code, EXIT_USAGE);
    assert!(stdout.is_empty());
    let stderr = String::from_utf8(stderr).expect("UTF-8");
    assert!(stderr.contains("refusing to run as root"), "{stderr}");
    assert!(!sandbox.toml_path().exists());
    assert_eq!(files_below(&sandbox.0.join("home")), Vec::<PathBuf>::new());
    assert!(!sandbox.0.join("home/.local").exists());
}

/// Run as on a system without `/proc`, where the owner lookup gives `answer`.
fn run_without_proc(sandbox: &Sandbox, args: &[&str], answer: Option<u32>) -> (u8, String, String) {
    let env = Env {
        euid: None,
        ..sandbox.env()
    };
    let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    let code = cli::run_with_lookup(
        &args,
        &env,
        &Network::system(),
        &|| answer,
        &mut stdout,
        &mut stderr,
    );
    let text = |bytes| String::from_utf8(bytes).expect("UTF-8");
    (code, text(stdout), text(stderr))
}

/// The answers of the lookup that stop the program, with a part of the message.
const REFUSED: [(Option<u32>, &str); 2] = [
    (Some(0), "refusing to run as root"),
    (None, "cannot tell which user"),
];

#[test]
fn init_without_proc_refuses_root_and_an_unknown_user() {
    let sandbox = Sandbox::new("no-proc-init");
    for (answer, message) in REFUSED {
        let (code, stdout, stderr) = run_without_proc(&sandbox, &["init", PUBLIC], answer);
        assert_eq!((code, stdout.as_str()), (EXIT_USAGE, ""), "{answer:?}");
        assert!(stderr.contains(message), "{answer:?}: {stderr}");
        assert!(!sandbox.toml_path().exists(), "{answer:?}");
        assert!(!sandbox.0.join("home/.local").exists(), "{answer:?}");
    }

    let me = sandbox.env().euid;
    let (code, stdout, stderr) = run_without_proc(&sandbox, &["init", PUBLIC], me);
    assert_eq!((code, stderr.as_str()), (EXIT_OK, ""));
    assert!(stdout.starts_with("Added in "), "{stdout}");
    assert!(sandbox.secret(PUBLIC).is_some());
}

#[test]
fn verify_and_scan_without_proc_refuse_root_and_an_unknown_user() {
    let sandbox = Sandbox::new("no-proc-scan");
    sandbox.init_ok(&["http://127.0.0.1:9"]);
    let before = files_below(&sandbox.state());
    for args in [&["verify"][..], &["scan", "--format", "jsonl"]] {
        for (answer, message) in REFUSED {
            let (code, stdout, stderr) = run_without_proc(&sandbox, args, answer);
            assert_eq!((code, stdout.as_str()), (EXIT_USAGE, ""), "{args:?}");
            assert!(stderr.contains(message), "{args:?} {answer:?}: {stderr}");
        }
    }
    assert_eq!(files_below(&sandbox.state()), before, "an audit log");

    // A local target needs no token.
    let me = sandbox.env().euid;
    let (code, stdout, stderr) = run_without_proc(&sandbox, &["verify"], me);
    assert_eq!(code, EXIT_OK, "{stderr}");
    assert!(stdout.contains("no token needed"), "{stdout}");
}

/// Files must belong to the uid that the lookup found, not to the owner of the
/// folder they are in.
#[test]
fn the_uid_of_the_lookup_is_used_for_the_owner_checks() {
    let sandbox = Sandbox::new("no-proc-owner");
    sandbox.init_ok(&["http://127.0.0.1:9"]);
    let before = files_below(&sandbox.state());
    let other = sandbox.env().euid.map(|uid| uid + 1);
    for args in [&["init", PUBLIC][..], &["verify"]] {
        let (code, stdout, _) = run_without_proc(&sandbox, args, other);
        assert_eq!((code, stdout.as_str()), (EXIT_USAGE, ""), "{args:?}");
    }
    assert_eq!(files_below(&sandbox.state()), before);
}

#[test]
fn version_and_help_need_no_known_user() {
    let sandbox = Sandbox::new("no-proc-help");
    for arg in ["--version", "--help"] {
        let (code, _, stderr) = run_without_proc(&sandbox, &[arg], None);
        assert_eq!((code, stderr.as_str()), (EXIT_OK, ""), "{arg}");
    }
}

#[test]
fn a_new_file_shows_the_current_user_and_is_removed() {
    let sandbox = Sandbox::new("new-file");
    let folder = sandbox.0.join("home");
    assert_eq!(user::owner_of_new_file(&folder), sandbox.env().euid);
    assert_eq!(files_below(&folder), Vec::<PathBuf>::new());
    assert_eq!(user::owner_of_new_file(&folder.join("missing")), None);
}

/// A shared temporary folder belongs to root, the file in it to its creator.
#[test]
fn a_new_file_in_a_folder_of_another_user_shows_the_current_user() {
    let me = Sandbox::new("shared-folder").env().euid;
    let shared = ["/tmp", "/var/tmp", "/dev/shm"]
        .map(Path::new)
        .into_iter()
        .find(|folder| {
            fs::metadata(folder).is_ok_and(|m| Some(m.uid()) != me && m.mode() & 0o002 != 0)
        })
        .expect("a shared temporary folder of another user (do not run the tests as root)");
    assert_eq!(user::owner_of_new_file(shared), me);
}
