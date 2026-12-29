//! The `[scope]` section of `zwei.toml`, with the files in `fixtures/scope/`.

use std::fs;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use zwei_web::scope::{self, Label, Origin, ScopeError, UrlError};

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/scope")
        .join(format!("{name}.toml"));
    fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// The message for a fixture that must be refused.
fn refused(name: &str) -> String {
    match scope::parse(&fixture(name)) {
        Ok(scope) => panic!("{name} was accepted: {scope:?}"),
        Err(e) => e.to_string(),
    }
}

/// An empty folder outside any git repo, removed again on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> TempDir {
        let dir =
            std::env::temp_dir().join(format!("zwei-web-scope-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create the folder");
        TempDir(dir)
    }

    fn uid(&self) -> u32 {
        fs::metadata(&self.0).expect("metadata").uid()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_full_scope_is_read_and_context_is_skipped() {
    let scope = scope::parse(&fixture("valid")).expect("valid");
    assert_eq!(scope.contact.as_deref(), Some("security@example.com"));
    assert_eq!(
        scope.permission_ref.as_deref(),
        Some("written permission 2026-12-01")
    );
    assert_eq!((scope.rate_limit, scope.concurrency), (2, 1));
    let targets: Vec<(String, Label)> = scope
        .targets
        .iter()
        .map(|t| (t.origin.to_string(), t.label))
        .collect();
    assert_eq!(
        targets,
        [
            ("https://staging.example.com".to_string(), Label::Staging),
            ("http://127.0.0.1:8080".to_string(), Label::Production),
        ]
    );
}

#[test]
fn the_default_limits_are_the_highest() {
    let scope = scope::parse(&fixture("defaults")).expect("defaults");
    assert_eq!((scope.rate_limit, scope.concurrency), (5, 4));
    assert_eq!((scope.contact, scope.permission_ref), (None, None));
}

#[test]
fn a_target_array_written_inline_is_read_too() {
    let scope = scope::parse(&fixture("inline_target")).expect("inline");
    assert_eq!(scope.targets.len(), 1);
}

#[test]
fn a_scope_without_a_target_is_refused() {
    for name in ["no_target", "only_context"] {
        assert!(refused(name).contains("zwei-web init"), "{name}");
    }
}

#[test]
fn every_other_mistake_is_an_error_that_names_it() {
    for (name, part) in [
        ("rate_limit_high", "rate_limit"),
        ("rate_limit_zero", "rate_limit"),
        ("rate_limit_float", "float"),
        ("concurrency_high", "concurrency"),
        ("concurrency_zero", "concurrency"),
        ("window", "`window` is not supported yet"),
        ("unknown_key", "rate_limits"),
        ("target_unknown_key", "allow_private"),
        ("contact_newline", "contact"),
        ("label_unknown", "test"),
        ("label_missing", "label"),
        ("url_missing", "url"),
        ("url_user_info", "user name"),
        ("duplicate", "https://example.com"),
        ("not_toml", "TOML"),
    ] {
        let message = refused(name);
        assert!(message.contains(part), "{name}: {message}");
        assert!(message.starts_with("zwei.toml"), "{name}: {message}");
    }
}

#[test]
fn a_password_in_the_url_is_not_repeated() {
    assert!(!refused("url_user_info").contains("EXAMPLE-password"));
}

#[test]
fn an_origin_is_written_in_one_way() {
    for (url, expected) in [
        ("https://example.com", "https://example.com"),
        ("https://example.com/", "https://example.com"),
        ("HTTPS://EXAMPLE.Com.", "https://example.com"),
        ("https://example.com:443", "https://example.com"),
        ("http://example.com:80/", "http://example.com"),
        ("http://example.com:443", "http://example.com:443"),
        ("https://example.com:8443", "https://example.com:8443"),
        (
            "https://xn--bcher-kva.example",
            "https://xn--bcher-kva.example",
        ),
        ("http://127.0.0.1", "http://127.0.0.1"),
        ("http://[::1]:3000/", "http://[::1]:3000"),
        ("http://[0:0:0:0:0:0:0:1]", "http://[::1]"),
    ] {
        let origin = Origin::parse(url).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(origin.to_string(), expected, "{url}");
        assert_eq!(Origin::parse(expected).as_ref(), Ok(&origin), "{url}");
    }
    let origin = Origin::parse("http://[::1]").expect("IPv6");
    assert_eq!((origin.host(), origin.port()), ("::1", 80));
    assert!(!origin.is_https());
}

#[test]
fn everything_that_is_not_an_origin_is_refused() {
    for (url, expected) in [
        ("", UrlError::Scheme),
        ("example.com", UrlError::Scheme),
        ("//example.com", UrlError::Scheme),
        ("ftp://example.com", UrlError::Scheme),
        (" https://example.com", UrlError::Scheme),
        ("https:example.com", UrlError::Scheme),
        ("https://user@example.com", UrlError::UserInfo),
        ("https://user:EXAMPLE@example.com", UrlError::UserInfo),
        ("https://@example.com", UrlError::UserInfo),
        ("https://example.com?a=1", UrlError::Query),
        ("https://example.com/?", UrlError::Query),
        ("https://example.com#top", UrlError::Fragment),
        ("https://example.com/#", UrlError::Fragment),
        ("https://example.com/admin", UrlError::Path),
        ("https://example.com//", UrlError::Path),
        ("https://", UrlError::Host),
        ("https:///", UrlError::Host),
        ("https://.", UrlError::Host),
        ("https://example..com", UrlError::Host),
        ("https://example.com..", UrlError::Host),
        ("https://exa mple.com", UrlError::Host),
        ("https://example.com ", UrlError::Host),
        ("https://example.com\n", UrlError::Host),
        ("https://example.com\\evil", UrlError::Host),
        ("https://example%2ecom", UrlError::Host),
        ("https://bücher.example", UrlError::Host),
        ("https://[::1", UrlError::Host),
        ("https://[fe80::1%25eth0]", UrlError::Host),
        ("https://[::1]x", UrlError::Port),
        ("https://::1", UrlError::Port),
        ("https://example.com:", UrlError::Port),
        ("https://example.com:0", UrlError::Port),
        ("https://example.com:+80", UrlError::Port),
        ("https://example.com:65536", UrlError::Port),
        ("https://example.com:80:80", UrlError::Port),
        // Other spellings of an IPv4 address, which resolvers accept.
        ("http://2130706433", UrlError::Host),
        ("http://127.1", UrlError::Host),
        ("http://0x7f000001", UrlError::Host),
        ("http://0177.0.0.1", UrlError::Host),
    ] {
        assert_eq!(Origin::parse(url), Err(expected), "{url:?}");
    }
    let long_label = format!("https://{}.example", "a".repeat(64));
    assert_eq!(Origin::parse(&long_label), Err(UrlError::Host));
    let long_name = format!("https://{}example", "a.".repeat(124));
    assert_eq!(Origin::parse(&long_name), Err(UrlError::Host));
}

#[test]
fn the_file_is_read_from_the_folder() {
    let dir = TempDir::new("read");
    assert_eq!(
        scope::load(&dir.0, Some(dir.uid())),
        Err(ScopeError::NoTarget)
    );
    fs::write(dir.0.join("zwei.toml"), fixture("defaults")).expect("write");
    let scope = scope::load(&dir.0, Some(dir.uid())).expect("load");
    assert_eq!(scope.targets.len(), 1);
}

#[test]
fn a_symlinked_file_is_refused() {
    let dir = TempDir::new("symlink");
    fs::write(dir.0.join("real.toml"), fixture("defaults")).expect("write");
    symlink("real.toml", dir.0.join("zwei.toml")).expect("symlink");
    let error = scope::load(&dir.0, Some(dir.uid())).expect_err("symlink");
    assert!(error.to_string().contains("symlink"), "{error}");
}

#[test]
fn a_fifo_is_refused_without_waiting_for_a_writer() {
    let dir = TempDir::new("fifo");
    let made = Command::new("/usr/bin/mkfifo")
        .arg(dir.0.join("zwei.toml"))
        .status()
        .expect("mkfifo");
    assert!(made.success());
    let error = scope::load(&dir.0, Some(dir.uid())).expect_err("FIFO");
    assert!(error.to_string().contains("not a regular file"), "{error}");
}

#[test]
fn a_file_that_is_too_large_is_refused() {
    let dir = TempDir::new("large");
    let mut text = fixture("defaults");
    text.extend(std::iter::repeat_n(b'#', 64 * 1024));
    fs::write(dir.0.join("zwei.toml"), &text).expect("write");
    let error = scope::load(&dir.0, Some(dir.uid())).expect_err("too large");
    assert!(error.to_string().contains("larger"), "{error}");
}
