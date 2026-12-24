//! Acceptance tests for M1.4 `safe_read` (SPEC, Prinsip keamanan no. 5).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use zwei_core::safe_read::{ReadOpts, SafeReadError, safe_read, safe_read_with_hook};

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// Unique scratch directory under `std::env::temp_dir()`, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zwei-safe-read-{}-{}-{}-{}",
            name,
            std::process::id(),
            nanos,
            n
        ));
        fs::create_dir(&dir).expect("create scratch dir");
        Scratch(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The owner of `path`; Windows has none.
fn uid_of(path: &Path) -> u32 {
    let meta = fs::metadata(path).expect("metadata");
    #[cfg(unix)]
    return std::os::unix::fs::MetadataExt::uid(&meta);
    #[cfg(windows)]
    {
        let _ = meta;
        0
    }
}

/// False when this Windows user may not create symlinks (no Developer Mode).
fn symlink(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).expect("symlink");
    #[cfg(windows)]
    if let Err(e) = std::os::windows::fs::symlink_file(target, link) {
        assert_eq!(e.raw_os_error(), Some(1314), "{e}");
        assert!(std::env::var_os("CI").is_none(), "CI must run this test");
        eprintln!("skipping: creating a symlink needs a privilege");
        return false;
    }
    true
}

fn write(path: &Path, data: &[u8]) -> u32 {
    fs::write(path, data).expect("write fixture file");
    uid_of(path)
}

fn opts(owner: u32, max_bytes: u64) -> ReadOpts {
    ReadOpts { owner, max_bytes }
}

#[test]
fn reads_regular_file_owned_by_owner() {
    let s = Scratch::new("ok");
    let file = s.path().join("config.toml");
    let uid = write(&file, b"model = \"x\"\n");

    let data = safe_read(&file, &opts(uid, 1024)).expect("safe_read ok");
    assert_eq!(data, b"model = \"x\"\n");
}

#[test]
fn reads_file_exactly_at_limit() {
    let s = Scratch::new("limit");
    let file = s.path().join("f");
    let uid = write(&file, b"12345");

    let data = safe_read(&file, &opts(uid, 5)).expect("exactly max_bytes is allowed");
    assert_eq!(data, b"12345");
}

#[test]
fn empty_file_reads_as_empty() {
    let s = Scratch::new("empty");
    let file = s.path().join("f");
    let uid = write(&file, b"");

    assert_eq!(
        safe_read(&file, &opts(uid, 0)).expect("ok"),
        Vec::<u8>::new()
    );
}

#[test]
fn symlink_is_rejected() {
    let s = Scratch::new("symlink");
    let target = s.path().join("real");
    let uid = write(&target, b"secret-ish");
    let link = s.path().join("link");
    if !symlink(&target, &link) {
        return;
    }

    let err = safe_read(&link, &opts(uid, 1024)).unwrap_err();
    assert_eq!(err, SafeReadError::Symlink);
}

#[test]
fn dangling_symlink_is_rejected_as_symlink() {
    let s = Scratch::new("dangling");
    let link = s.path().join("link");
    if !symlink(&s.path().join("missing"), &link) {
        return;
    }
    let uid = uid_of(s.path());

    assert_eq!(
        safe_read(&link, &opts(uid, 1024)).unwrap_err(),
        SafeReadError::Symlink
    );
}

#[test]
fn directory_is_not_regular() {
    let s = Scratch::new("dir");
    let dir = s.path().join("sub");
    fs::create_dir(&dir).expect("mkdir");
    let uid = uid_of(&dir);

    assert_eq!(
        safe_read(&dir, &opts(uid, 1024)).unwrap_err(),
        SafeReadError::NotRegular
    );
}

#[test]
fn missing_file_is_io_not_found() {
    let s = Scratch::new("missing");
    let uid = uid_of(s.path());

    assert_eq!(
        safe_read(&s.path().join("nope"), &opts(uid, 1024)).unwrap_err(),
        SafeReadError::Io(std::io::ErrorKind::NotFound)
    );
}

#[test]
fn file_swapped_between_lstat_and_open_is_detected() {
    let s = Scratch::new("swap");
    let file = s.path().join("config");
    let uid = write(&file, b"original");
    let other = s.path().join("other");
    // Another size: on Windows, two files of the same size written in the same
    // clock tick look the same. Links are what matters there (see below).
    write(&other, b"put there by an attacker");

    let mut called = false;
    let err = safe_read_with_hook(&file, &opts(uid, 1024), || {
        called = true;
        fs::rename(&other, &file).expect("rename other over path");
    })
    .unwrap_err();

    assert!(called, "hook must run");
    assert_eq!(err, SafeReadError::Swapped);
}

#[test]
fn hook_without_change_still_reads() {
    let s = Scratch::new("hook-noop");
    let file = s.path().join("config");
    let uid = write(&file, b"same");

    let mut called = false;
    let data = safe_read_with_hook(&file, &opts(uid, 1024), || called = true).expect("ok");
    assert!(called);
    assert_eq!(data, b"same");
}

#[cfg(unix)]
#[test]
fn wrong_owner_is_rejected() {
    let s = Scratch::new("owner");
    let file = s.path().join("config");
    let uid = write(&file, b"data");
    if uid == 0 {
        // Running as root: every file is owned by an allowed uid; skip.
        eprintln!("skipping wrong_owner_is_rejected: running as root");
        return;
    }
    let wrong = uid.wrapping_add(4242);

    assert_eq!(
        safe_read(&file, &opts(wrong, 1024)).unwrap_err(),
        SafeReadError::WrongOwner { uid }
    );
}

#[test]
fn file_larger_than_max_bytes_is_rejected() {
    let s = Scratch::new("large");
    let file = s.path().join("big");
    let uid = write(&file, &[b'a'; 4096]);

    assert_eq!(
        safe_read(&file, &opts(uid, 4095)).unwrap_err(),
        SafeReadError::TooLarge
    );
}

#[test]
fn display_never_contains_file_contents() {
    let s = Scratch::new("display");
    let file = s.path().join("big");
    let uid = write(&file, b"FAKE_CONTENT_MARKER_EXAMPLE");

    let err = safe_read(&file, &opts(uid, 3)).unwrap_err();
    let text = err.to_string();
    assert!(!text.is_empty());
    assert!(!text.contains("FAKE_CONTENT_MARKER_EXAMPLE"));
    assert!(!text.contains("FAK"));

    for e in [
        SafeReadError::Symlink,
        SafeReadError::NotRegular,
        SafeReadError::Swapped,
        SafeReadError::WrongOwner { uid: 1234 },
        SafeReadError::CloudOnly,
        SafeReadError::TooLarge,
        SafeReadError::Io(std::io::ErrorKind::PermissionDenied),
    ] {
        assert!(!e.to_string().is_empty(), "{e:?} has empty Display");
    }
    assert!(
        SafeReadError::WrongOwner { uid: 1234 }
            .to_string()
            .contains("1234")
    );
}

#[test]
fn zwei_core_has_no_libc() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("Cargo.toml");
    for line in manifest.lines() {
        let key = line.split('=').next().unwrap_or("").trim();
        assert_ne!(key, "libc", "zwei-core must not depend on libc");
        assert!(
            !line.trim_start().starts_with("[dependencies.libc"),
            "zwei-core must not depend on libc"
        );
    }
    let src = fs::read_to_string(root.join("src/safe_read.rs")).expect("safe_read.rs");
    assert!(!src.contains("libc::"), "safe_read must not use libc");
    assert!(!src.contains("extern crate libc"));
}

#[cfg(windows)]
mod windows {
    use super::*;
    use zwei_core::windows::open_file;

    /// Junctions need no privilege, unlike symlinks.
    fn junction(target: &Path, link: &Path) {
        let done = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([link, target])
            .output()
            .expect("mklink");
        assert!(done.status.success(), "{done:?}");
    }

    #[test]
    fn a_junction_is_a_link() {
        let s = Scratch::new("junction");
        let real = s.path().join("real");
        fs::create_dir(&real).expect("mkdir");
        let link = s.path().join("link");
        junction(&real, &link);
        assert_eq!(
            safe_read(&link, &opts(0, 1024)).unwrap_err(),
            SafeReadError::Symlink
        );
    }

    #[test]
    fn a_link_put_in_place_of_the_file_is_not_followed() {
        let s = Scratch::new("swap-link");
        let secret = s.path().join("secret");
        write(&secret, b"original");
        let file = s.path().join("config");
        write(&file, b"original");

        let mut linked = false;
        let result = safe_read_with_hook(&file, &opts(0, 1024), || {
            fs::remove_file(&file).expect("remove");
            linked = symlink(&secret, &file);
        });
        if linked {
            assert_eq!(result.unwrap_err(), SafeReadError::Swapped);
        }
    }

    #[test]
    fn open_file_refuses_links_and_folders_and_reads_files() {
        let s = Scratch::new("open-file");
        let file = s.path().join("f");
        write(&file, b"x");
        assert!(open_file(&file).expect("open").is_some());
        assert!(open_file(&s.path().join("missing")).is_err());
        let link = s.path().join("link");
        if symlink(&file, &link) {
            assert!(open_file(&link).expect("open").is_none());
        }
        // A folder cannot be opened as a file at all.
        assert!(!matches!(open_file(s.path()), Ok(Some(_))));
    }

    #[test]
    fn a_file_that_others_write_or_read_can_still_be_opened() {
        let s = Scratch::new("shared");
        let file = s.path().join("log");
        write(&file, b"x");
        let _writer = fs::OpenOptions::new()
            .append(true)
            .open(&file)
            .expect("writer");
        let _reader = fs::File::open(&file).expect("reader");
        assert_eq!(safe_read(&file, &opts(0, 1024)).expect("read"), b"x");
    }
}
