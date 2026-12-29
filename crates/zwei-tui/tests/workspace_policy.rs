//! Machine checks for the working rules in AGENTS.md: every crate is listed in
//! `policy/dependencies.toml`, uses only the dependencies allowed there, keeps
//! network crates out of offline crates, and forbids `unsafe_code`.
//!
//! Reads files with `std::fs` and `toml` only; never runs `cargo` or any other
//! command.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use toml::Value;

const FORBID_UNSAFE: &str = "#![forbid(unsafe_code)]";
const DEP_TABLES: [&str; 3] = ["dependencies", "build-dependencies", "dev-dependencies"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("workspace root")
}

fn read_toml(path: &Path) -> Value {
    let text =
        fs::read_to_string(path).unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
    toml::from_str(&text).unwrap_or_else(|e| panic!("cannot parse {}: {e}", path.display()))
}

fn str_list(v: Option<&Value>, what: &str) -> Vec<String> {
    match v {
        None => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .unwrap_or_else(|| panic!("{what}: expected a list of strings"))
                    .to_string()
            })
            .collect(),
        Some(_) => panic!("{what}: expected a list of strings"),
    }
}

struct CratePolicy {
    dependencies: BTreeSet<String>,
    optional: BTreeSet<String>,
}

struct Policy {
    crates: BTreeMap<String, CratePolicy>,
    offline: Vec<String>,
    network_crates: BTreeSet<String>,
    network_prefixes: Vec<String>,
}

impl Policy {
    fn is_network(&self, name: &str) -> bool {
        self.network_crates.contains(name)
            || self.network_prefixes.iter().any(|p| name.starts_with(p))
    }
}

fn load_policy(root: &Path) -> Policy {
    let path = root.join("policy/dependencies.toml");
    let v = read_toml(&path);
    let table = v
        .get("crates")
        .and_then(Value::as_table)
        .expect("policy/dependencies.toml: missing [crates] table");
    let crates = table
        .iter()
        .map(|(name, c)| {
            let deps = str_list(
                c.get("dependencies"),
                &format!("crates.{name}.dependencies"),
            );
            let opt = str_list(c.get("optional"), &format!("crates.{name}.optional"));
            (
                name.clone(),
                CratePolicy {
                    dependencies: deps.into_iter().collect(),
                    optional: opt.into_iter().collect(),
                },
            )
        })
        .collect();
    Policy {
        crates,
        offline: str_list(v.get("offline"), "offline"),
        network_crates: str_list(v.get("network_crates"), "network_crates")
            .into_iter()
            .collect(),
        network_prefixes: str_list(v.get("network_crate_prefixes"), "network_crate_prefixes"),
    }
}

fn crate_dirs(root: &Path) -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = fs::read_dir(root.join("crates"))
        .expect("read crates/")
        .map(|e| e.expect("read crates/ entry"))
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| (e.file_name().to_string_lossy().into_owned(), e.path()))
        .collect();
    out.sort();
    out
}

/// One dependency declaration in a Cargo.toml: the real crate name (after
/// `package = ...` renames), the table it came from, and whether it is optional.
struct Decl {
    name: String,
    table: String,
    optional: bool,
}

fn declared_deps(manifest: &Value) -> Vec<Decl> {
    let mut tables: Vec<(String, &toml::Table)> = Vec::new();
    for t in DEP_TABLES {
        if let Some(tab) = manifest.get(t).and_then(Value::as_table) {
            tables.push((t.to_string(), tab));
        }
    }
    if let Some(targets) = manifest.get("target").and_then(Value::as_table) {
        for (cfg, tv) in targets {
            for t in DEP_TABLES {
                if let Some(tab) = tv.get(t).and_then(Value::as_table) {
                    tables.push((format!("target.{cfg}.{t}"), tab));
                }
            }
        }
    }
    let mut out = Vec::new();
    for (table, tab) in tables {
        for (key, spec) in tab {
            let name = spec
                .get("package")
                .and_then(Value::as_str)
                .unwrap_or(key)
                .to_string();
            let optional = spec
                .get("optional")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            out.push(Decl {
                name,
                table: table.clone(),
                optional,
            });
        }
    }
    out
}

#[test]
fn every_crate_is_listed_in_policy() {
    let root = workspace_root();
    let policy = load_policy(&root);
    let mut errors = Vec::new();
    for (name, _) in crate_dirs(&root) {
        if !policy.crates.contains_key(&name) {
            errors.push(format!(
                "crate `{name}`: crates/{name} is not listed in policy/dependencies.toml \
                 (rule: new crates need the Human's approval)"
            ));
        }
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

#[test]
fn dependencies_are_allowed_and_optional_ones_are_optional() {
    let root = workspace_root();
    let policy = load_policy(&root);
    let mut errors = Vec::new();
    for (name, dir) in crate_dirs(&root) {
        let Some(cp) = policy.crates.get(&name) else {
            continue; // reported by every_crate_is_listed_in_policy
        };
        let manifest = read_toml(&dir.join("Cargo.toml"));
        let decls = declared_deps(&manifest);
        for d in &decls {
            if !cp.dependencies.contains(&d.name) && !cp.optional.contains(&d.name) {
                errors.push(format!(
                    "crate `{name}`: dependency `{}` in [{}] is not allowed by \
                     policy/dependencies.toml (rule: only dependencies from the SPEC table)",
                    d.name, d.table
                ));
            }
            if cp.optional.contains(&d.name)
                && !d.optional
                && !d.table.ends_with("dev-dependencies")
            {
                errors.push(format!(
                    "crate `{name}`: dependency `{}` in [{}] must be `optional = true` \
                     (rule: optional dependencies stay behind a feature)",
                    d.name, d.table
                ));
            }
        }
    }
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

struct LockPkg {
    name: String,
    version: String,
    deps: Vec<String>,
}

fn load_lock(root: &Path) -> Vec<LockPkg> {
    let v = read_toml(&root.join("Cargo.lock"));
    v.get("package")
        .and_then(Value::as_array)
        .expect("Cargo.lock: no [[package]]")
        .iter()
        .map(|p| LockPkg {
            name: p["name"].as_str().expect("package name").to_string(),
            version: p["version"].as_str().expect("package version").to_string(),
            deps: str_list(p.get("dependencies"), "Cargo.lock dependencies"),
        })
        .collect()
}

/// Resolve a Cargo.lock dependency entry (`name`, `name version` or
/// `name version (source)`) to an index into `pkgs`.
fn resolve(pkgs: &[LockPkg], entry: &str) -> usize {
    let mut parts = entry.split_whitespace();
    let name = parts.next().expect("empty dependency entry");
    let version = parts.next();
    let found: Vec<usize> = pkgs
        .iter()
        .enumerate()
        .filter(|(_, p)| p.name == name && version.is_none_or(|v| p.version == v))
        .map(|(i, _)| i)
        .collect();
    assert!(
        found.len() == 1,
        "Cargo.lock: cannot resolve dependency entry `{entry}`"
    );
    found[0]
}

/// One message per network crate that an offline crate reaches through `pkgs`.
fn network_crates_in_offline_closures(policy: &Policy, pkgs: &[LockPkg]) -> Vec<String> {
    let mut errors = Vec::new();
    for name in &policy.offline {
        let cp = policy
            .crates
            .get(name)
            .unwrap_or_else(|| panic!("offline crate `{name}` has no [crates.{name}] entry"));
        let start: Vec<usize> = pkgs
            .iter()
            .enumerate()
            .filter(|(_, p)| &p.name == name)
            .map(|(i, _)| i)
            .collect();
        assert!(
            start.len() == 1,
            "offline crate `{name}`: expected exactly one entry in Cargo.lock"
        );
        // path from the offline crate, for the failure message
        let mut via: BTreeMap<usize, Option<usize>> = BTreeMap::new();
        via.insert(start[0], None);
        let mut stack = vec![start[0]];
        while let Some(i) = stack.pop() {
            for entry in &pkgs[i].deps {
                let j = resolve(pkgs, entry);
                // The offline crate's own optional dependencies (behind a feature) are skipped.
                if i == start[0] && cp.optional.contains(&pkgs[j].name) {
                    continue;
                }
                if via.contains_key(&j) {
                    continue;
                }
                via.insert(j, Some(i));
                stack.push(j);
            }
        }
        for (&i, _) in via
            .iter()
            .filter(|(i, _)| policy.is_network(&pkgs[**i].name))
        {
            let mut chain = vec![pkgs[i].name.clone()];
            let mut cur = i;
            while let Some(Some(prev)) = via.get(&cur) {
                chain.push(pkgs[*prev].name.clone());
                cur = *prev;
            }
            chain.reverse();
            errors.push(format!(
                "crate `{name}`: network crate `{}` in transitive dependencies ({}) \
                 (rule: offline crates have no network crates, ADR 0007)",
                pkgs[i].name,
                chain.join(" -> ")
            ));
        }
    }
    errors
}

#[test]
fn offline_crates_have_no_network_crates_in_their_closure() {
    let root = workspace_root();
    let errors = network_crates_in_offline_closures(&load_policy(&root), &load_lock(&root));
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}

/// `zwei` starts `zwei-web` as a program and never links it (ADR 0015): the
/// check above must fail as soon as `zwei-tui` depends on `zwei-web`.
#[test]
fn zwei_tui_depending_on_zwei_web_is_refused() {
    let root = workspace_root();
    let policy = load_policy(&root);
    assert!(
        !policy.offline.iter().any(|n| n == "zwei-web"),
        "zwei-web opens connections and must not be listed in `offline`"
    );
    let tui = &policy.crates["zwei-tui"];
    assert!(
        !tui.dependencies.contains("zwei-web") && !tui.optional.contains("zwei-web"),
        "zwei-web must not be an allowed dependency of zwei-tui"
    );

    let mut pkgs = load_lock(&root);
    assert!(
        pkgs.iter().any(|p| p.name == "zwei-web"),
        "Cargo.lock: no zwei-web package"
    );
    pkgs.iter_mut()
        .find(|p| p.name == "zwei-tui")
        .expect("Cargo.lock: no zwei-tui package")
        .deps
        .push("zwei-web".to_string());
    let errors = network_crates_in_offline_closures(&policy, &pkgs);
    for network in ["ureq", "rustls", "aws-lc-rs", "aws-lc-sys", "webpki-roots"] {
        let wanted = format!("network crate `{network}`");
        assert!(
            errors
                .iter()
                .any(|e| e.starts_with("crate `zwei-tui`") && e.contains(&wanted)),
            "zwei-tui -> zwei-web -> {network} was not refused:\n{}",
            errors.join("\n")
        );
    }
}

#[test]
fn every_crate_root_forbids_unsafe_code() {
    let root = workspace_root();
    let mut errors = Vec::new();
    let mut checked = 0;
    for (name, dir) in crate_dirs(&root) {
        let src = dir.join("src");
        let mut roots = vec![src.join("lib.rs"), src.join("main.rs")];
        if let Ok(rd) = fs::read_dir(src.join("bin")) {
            for e in rd {
                let p = e.expect("read src/bin entry").path();
                if p.extension().is_some_and(|x| x == "rs") {
                    roots.push(p);
                }
            }
        }
        for path in roots.into_iter().filter(|p| p.is_file()) {
            checked += 1;
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
            if !text.lines().any(|l| l.trim() == FORBID_UNSAFE) {
                let rel = path.strip_prefix(&root).unwrap_or(&path);
                errors.push(format!(
                    "crate `{name}`: {} has no `{FORBID_UNSAFE}` \
                     (rule: forbid(unsafe_code) in every crate)",
                    rel.display()
                ));
            }
        }
    }
    assert!(checked > 0, "no crate roots found under crates/");
    assert!(errors.is_empty(), "{}", errors.join("\n"));
}
