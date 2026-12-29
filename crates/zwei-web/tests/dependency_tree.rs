//! The crates chosen in ADR 0015, checked against `Cargo.lock`. Reads files
//! only; never runs `cargo`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use toml::Value;

const REFUSED: [&str; 4] = ["ring", "tokio", "reqwest", "flate2"];
const REFUSED_PREFIX: &str = "hickory-";

/// The one edge in Cargo.lock that is never built. The `alloc` feature of
/// `rustls-webpki` names `ring?/alloc`; Cargo writes such a weak dependency to
/// the lockfile although it stays off, and `cargo tree -i ring` finds nothing.
/// Turning `ring` on in `rustls` or `rcgen` adds an edge from that crate, which
/// is not skipped.
const LOCK_ONLY: (&str, &str) = ("rustls-webpki", "ring");

fn read_toml(path: PathBuf) -> Value {
    let text =
        fs::read_to_string(&path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    toml::from_str(&text).unwrap_or_else(|e| panic!("cannot parse {}: {e}", path.display()))
}

/// Names of all packages that `start` reaches in Cargo.lock without
/// [`LOCK_ONLY`], including the dev-dependencies of workspace crates. Versions
/// are ignored: two versions of a crate count as one name, so the closure can
/// only be too large.
fn closure(start: &str) -> BTreeSet<String> {
    let lock = read_toml(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock"));
    let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for p in lock["package"].as_array().expect("[[package]]") {
        let name = p["name"].as_str().expect("package name").to_string();
        let entry = deps.entry(name).or_default();
        let listed = p.get("dependencies").and_then(Value::as_array);
        for d in listed.into_iter().flatten() {
            let d = d.as_str().expect("dependency entry");
            entry.push(d.split(' ').next().expect("dependency name").to_string());
        }
    }
    let mut seen = BTreeSet::new();
    let mut stack = vec![start.to_string()];
    while let Some(name) = stack.pop() {
        let next = deps
            .get(&name)
            .unwrap_or_else(|| panic!("Cargo.lock: no package `{name}`"));
        if seen.insert(name.clone()) {
            let built = next
                .iter()
                .filter(|d| (name.as_str(), d.as_str()) != LOCK_ONLY);
            stack.extend(built.cloned());
        }
    }
    seen
}

#[test]
fn refused_crates_are_not_in_the_tree() {
    let tree = closure("zwei-web");
    // The walk reaches the TLS crates, so finding nothing below means something.
    for used in ["ureq", "rustls", "aws-lc-rs", "aws-lc-sys", "webpki-roots"] {
        assert!(tree.contains(used), "`{used}` is missing from the tree");
    }
    let refused: Vec<&String> = tree
        .iter()
        .filter(|n| REFUSED.contains(&n.as_str()) || n.starts_with(REFUSED_PREFIX))
        .collect();
    assert!(refused.is_empty(), "refused crates: {refused:?}");
}

/// The `ureq` call that sets the crypto provider is not covered by semver.
#[test]
fn ureq_is_pinned_to_one_version() {
    let manifest = read_toml(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"));
    let version = manifest["dependencies"]["ureq"]["version"]
        .as_str()
        .expect("ureq version");
    let exact = version
        .strip_prefix('=')
        .is_some_and(|v| v.starts_with("3.") && v.split('.').count() == 3);
    assert!(exact, "ureq must be pinned as `=3.x.y`, found `{version}`");
}
