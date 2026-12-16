//! Acceptance tests for M6W.5: the static web shell under `web/` and its
//! Content-Security-Policy (ADR 0011).
//!
//! The page claims that nothing leaves the browser. These checks keep the
//! claim honest: the CSP meta tag is exact, the npm dependency list holds
//! only TypeScript, the sources do not use network APIs, and when
//! `ZWEI_WEB_DIST` is set the built `.html`, `.js` and `.css` files pass the
//! same checks. The Wasm binary itself is not scanned for URLs because it
//! embeds Rule text with documentation links and cannot make requests on its
//! own.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

const CSP: &str = "default-src 'self'; connect-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'";
const REPO_URL: &str = "https://github.com/aangwijaya/zweihander";
const SVG_NAMESPACE: &str = "http://www.w3.org/2000/svg";
const BRAND_FILES: [&str; 6] = [
    "zweihander-icon-16.png",
    "zweihander-icon-32.png",
    "zweihander-logo.svg",
    "zweihander-logo-dark.svg",
    "zweihander-mark.svg",
    "zweihander-mark-purple.svg",
];
/// The only URL `package-lock.json` may hold; it is build tooling, never
/// served, so it is checked here instead of by the page URL policy.
const NPM_TYPESCRIPT: &str = "https://registry.npmjs.org/typescript/-/typescript-6.0.3.tgz";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn web_root() -> PathBuf {
    workspace_root().join("web")
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn json(path: &Path) -> Value {
    let text = read(path);
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {e}", path.display()))
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn source_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    collect_files(dir, &mut files);
    files.retain(|p| {
        let rel = p.strip_prefix(dir).unwrap_or(p);
        !rel.components().any(|c| {
            let name = c.as_os_str().to_string_lossy();
            name == "dist" || name == "node_modules"
        })
    });
    files.sort();
    files
}

fn built_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    collect_files(dir, &mut files);
    files.retain(|p| {
        matches!(
            p.extension().and_then(|e| e.to_str()),
            Some("html" | "js" | "css" | "svg")
        )
    });
    files.sort();
    files
}

type AttrRange = (String, String, Option<(usize, usize)>);

/// Parses the attributes of one start tag (`<tag ...>`), with the byte range
/// of each value inside `tag`.
fn parse_attrs_with_ranges(tag: &str) -> Vec<AttrRange> {
    let bytes = tag.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    if i < bytes.len() && bytes[i] == b'<' {
        i += 1;
    }
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/'
    {
        i += 1;
    }
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] == b'>' {
            break;
        }
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let name = tag[start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        let mut value_range = None;
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let vstart = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                value = tag[vstart..i].to_string();
                value_range = Some((vstart, i));
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let vstart = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                value = tag[vstart..i].to_string();
                value_range = Some((vstart, i));
            }
        }
        if !name.is_empty() {
            out.push((name, value, value_range));
        }
    }
    out
}

/// Parses the attributes of one start tag (`<tag ...>`).
fn parse_attrs(tag: &str) -> Vec<(String, String)> {
    parse_attrs_with_ranges(tag)
        .into_iter()
        .map(|(name, value, _)| (name, value))
        .collect()
}

/// Start-tag ranges (including `<` and `>`), skipping comments and doctype.
fn tag_ranges(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        if text[i..].starts_with("<!--") {
            if let Some(end) = text[i + 4..].find("-->") {
                i += 4 + end + 3;
                continue;
            }
            break;
        }
        let mut j = i + 1;
        let mut quote: Option<u8> = None;
        while j < bytes.len() {
            match quote {
                Some(q) if bytes[j] == q => quote = None,
                Some(_) => {}
                None if bytes[j] == b'"' || bytes[j] == b'\'' => quote = Some(bytes[j]),
                None if bytes[j] == b'>' => break,
                None => {}
            }
            j += 1;
        }
        if j >= bytes.len() {
            break;
        }
        out.push((i, j + 1));
        i = j + 1;
    }
    out
}

fn tag_name(tag: &str) -> String {
    let inner = tag.trim_start_matches('<');
    inner
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '!')
        .collect::<String>()
        .to_ascii_lowercase()
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn count_occurrences(haystack: &str, needle: &str) -> usize {
    haystack.matches(needle).count()
}

fn check_csp(path: &Path, html: &str) {
    let tags = tag_ranges(html);
    let mut csp_values = Vec::new();
    for &(start, end) in &tags {
        let tag = &html[start..end];
        let attrs = parse_attrs(tag);
        if tag_name(tag) == "meta"
            && attr(&attrs, "http-equiv")
                .is_some_and(|v| v.eq_ignore_ascii_case("content-security-policy"))
        {
            csp_values.push(attr(&attrs, "content").map(str::to_string));
        }
    }
    assert_eq!(
        csp_values.len(),
        1,
        "{}: exactly one CSP meta tag",
        path.display()
    );
    assert_eq!(
        csp_values[0].as_deref(),
        Some(CSP),
        "{}: CSP meta content must be exact",
        path.display()
    );

    for &(start, end) in &tags {
        let tag = &html[start..end];
        let attrs = parse_attrs(tag);
        for (name, _) in &attrs {
            let is_event = name.starts_with("on")
                && name.len() > 2
                && name[2..].chars().all(|c| c.is_ascii_alphabetic());
            assert!(
                !is_event,
                "{}: inline event handler attribute `{name}`",
                path.display()
            );
        }
        if tag_name(tag) == "script" {
            let src = attr(&attrs, "src");
            assert!(
                src.is_some_and(|s| !s.is_empty()),
                "{}: script tag without src",
                path.display()
            );
            let close = html[end..]
                .to_ascii_lowercase()
                .find("</script>")
                .map(|i| end + i)
                .unwrap_or_else(|| panic!("{}: unclosed script tag", path.display()));
            let body = &html[end..close];
            assert!(
                body.trim().is_empty(),
                "{}: inline script body is not allowed",
                path.display()
            );
        }
    }
}

fn check_urls(path: &Path, text: &str) {
    let is_svg = path.extension().and_then(|e| e.to_str()) == Some("svg");
    let mut allowed_ranges = Vec::new();
    let mut namespace_ranges = Vec::new();
    for (start, end) in tag_ranges(text) {
        let tag = &text[start..end];
        let name = tag_name(tag);
        let attrs = parse_attrs_with_ranges(tag);
        if is_svg {
            for (attr_name, value, range) in &attrs {
                if attr_name == "xmlns"
                    && value == SVG_NAMESPACE
                    && let Some((value_start, value_end)) = range
                {
                    namespace_ranges.push((start + value_start, start + value_end));
                }
            }
        }
        if name != "a" {
            continue;
        }
        let plain_attrs: Vec<(String, String)> = attrs
            .iter()
            .map(|(attr_name, value, _)| (attr_name.clone(), value.clone()))
            .collect();
        if attr(&plain_attrs, "href") == Some(REPO_URL) {
            for (attr_name, value) in &plain_attrs {
                if attr_name == "href" {
                    continue;
                }
                let lower = value.to_ascii_lowercase();
                assert!(
                    !lower.contains("http://") && !lower.contains("https://"),
                    "{}: URL outside <a href>: {value}",
                    path.display()
                );
            }
            allowed_ranges.push((start, end));
        }
    }

    let total_repo_urls = count_occurrences(text, REPO_URL);
    let allowed_repo_urls: usize = allowed_ranges
        .iter()
        .map(|&(start, end)| count_occurrences(&text[start..end], REPO_URL))
        .sum();
    assert_eq!(
        total_repo_urls,
        allowed_repo_urls,
        "{}: the repository URL is only allowed in <a href>",
        path.display()
    );

    let mut masked_ranges = allowed_ranges.clone();
    masked_ranges.extend(namespace_ranges);
    masked_ranges.sort_unstable();
    let mut sanitized = String::with_capacity(text.len());
    let mut pos = 0;
    for &(start, end) in &masked_ranges {
        if start < pos {
            continue;
        }
        sanitized.push_str(&text[pos..start]);
        sanitized.push_str(&" ".repeat(end - start));
        pos = end;
    }
    sanitized.push_str(&text[pos..]);
    let lower = sanitized.to_ascii_lowercase();
    for scheme in ["http://", "https://"] {
        assert!(
            !lower.contains(scheme),
            "{}: external URL ({scheme}) in web source or build output",
            path.display()
        );
    }
}

fn check_forbidden_apis(path: &Path, text: &str, allow_wasm_glue: bool) {
    for token in [
        "XMLHttpRequest",
        "sendBeacon",
        "WebSocket",
        "EventSource",
        "importScripts(",
    ] {
        assert!(
            !text.contains(token),
            "{}: forbidden network API `{token}`",
            path.display()
        );
    }
    let fetch_count = count_occurrences(text, "fetch(");
    if fetch_count == 0 {
        return;
    }
    let is_glue =
        allow_wasm_glue && path.file_name().and_then(|n| n.to_str()) == Some("zwei_wasm.js");
    assert!(
        is_glue,
        "{}: fetch( is only allowed for the relative wasm path",
        path.display()
    );
    let allowed = count_occurrences(text, "fetch(module_or_path)");
    assert_eq!(
        fetch_count,
        allowed,
        "{}: fetch( may only be the relative wasm loader",
        path.display()
    );
    assert!(
        text.contains("new URL('zwei_wasm_bg.wasm', import.meta.url)")
            || text.contains("new URL(\"zwei_wasm_bg.wasm\", import.meta.url)"),
        "{}: wasm fetch must load the relative wasm file",
        path.display()
    );
}

#[test]
fn package_and_toolchain_are_minimal() {
    let root = web_root();
    for rel in [
        "package.json",
        "package-lock.json",
        "tsconfig.json",
        "index.html",
        "src/main.ts",
        "src/worker.ts",
        "build.mjs",
    ] {
        let path = root.join(rel);
        assert!(path.is_file(), "missing web/{rel}");
    }
    assert!(
        source_files(&root)
            .iter()
            .any(|p| p.extension().and_then(|e| e.to_str()) == Some("css")),
        "web/ must contain a CSS file"
    );

    let package = json(&root.join("package.json"));
    let obj = package.as_object().expect("package.json object");
    assert!(
        !obj.contains_key("dependencies"),
        "package.json must not have dependencies"
    );
    for field in [
        "optionalDependencies",
        "peerDependencies",
        "bundledDependencies",
        "bundleDependencies",
    ] {
        assert!(
            !obj.contains_key(field),
            "package.json must not have {field}"
        );
    }
    let dev = obj
        .get("devDependencies")
        .and_then(Value::as_object)
        .expect("devDependencies object");
    assert_eq!(dev.len(), 1, "only typescript may be a devDependency");
    assert_eq!(
        dev.get("typescript").and_then(Value::as_str),
        Some("6.0.3"),
        "typescript must be pinned to 6.0.3"
    );
    assert!(
        obj.get("scripts")
            .and_then(Value::as_object)
            .and_then(|s| s.get("build"))
            .and_then(Value::as_str)
            .is_some(),
        "package.json must define a build script"
    );

    let lock = json(&root.join("package-lock.json"));
    let packages = lock
        .get("packages")
        .and_then(Value::as_object)
        .expect("package-lock packages");
    let lock_root = packages
        .get("")
        .and_then(Value::as_object)
        .expect("package-lock root package");
    assert!(
        !lock_root.contains_key("dependencies"),
        "package-lock root must not have dependencies"
    );
    assert_eq!(
        lock_root
            .get("devDependencies")
            .and_then(Value::as_object)
            .and_then(|d| d.get("typescript"))
            .and_then(Value::as_str),
        Some("6.0.3"),
        "package-lock must pin typescript 6.0.3"
    );
    assert_eq!(
        packages
            .get("node_modules/typescript")
            .and_then(|p| p.get("version"))
            .and_then(Value::as_str),
        Some("6.0.3"),
        "package-lock must resolve typescript 6.0.3"
    );
    // A real lockfile: only TypeScript, fetched from the npm registry and
    // pinned by hash, so `npm ci` checks what it installs.
    assert_eq!(packages.len(), 2, "package-lock holds only typescript");
    let typescript = &packages["node_modules/typescript"];
    assert_eq!(
        typescript.get("resolved").and_then(Value::as_str),
        Some(NPM_TYPESCRIPT),
        "package-lock must resolve typescript from the npm registry"
    );
    assert!(
        typescript
            .get("integrity")
            .and_then(Value::as_str)
            .is_some_and(|i| i.starts_with("sha512-")),
        "package-lock must pin typescript by a sha512 integrity hash"
    );

    let tsconfig = json(&root.join("tsconfig.json"));
    let options = tsconfig
        .get("compilerOptions")
        .and_then(Value::as_object)
        .expect("tsconfig compilerOptions");
    assert_eq!(
        options
            .get("module")
            .and_then(Value::as_str)
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("es2022"),
        "tsconfig module must be ES2022"
    );
    assert_eq!(
        options.get("strict").and_then(Value::as_bool),
        Some(true),
        "tsconfig strict must be true"
    );

    let build = read(&root.join("build.mjs"));
    for needle in [
        "zwei-wasm",
        "--profile",
        "wasm32-unknown-unknown",
        "wasm-bindgen",
        "--remove-name-section",
        "--remove-producers-section",
        "dist",
    ] {
        assert!(
            build.contains(needle),
            "build.mjs must reference `{needle}`"
        );
    }
}

#[test]
fn csp_is_exact_and_there_are_no_inline_scripts() {
    let index = web_root().join("index.html");
    let html = read(&index);
    check_csp(&index, &html);
    assert!(
        html.to_ascii_lowercase().contains("src=\"./main.js\"")
            || html.to_ascii_lowercase().contains("src='./main.js'")
            || html.to_ascii_lowercase().contains("src=\"main.js\"")
            || html
                .to_ascii_lowercase()
                .contains("src=\"../dist/main.js\""),
        "index.html must load main.js as a module script"
    );
}

#[test]
fn shell_wires_folder_zip_worker_and_report() {
    let root = web_root();
    let index = read(&root.join("index.html"));
    let main = read(&root.join("src/main.ts"));
    let worker = read(&root.join("src/worker.ts"));

    let tags = tag_ranges(&index);
    let mut has_folder_picker = false;
    let mut has_zip_picker = false;
    let mut ids = Vec::new();
    for &(start, end) in &tags {
        let tag = &index[start..end];
        let name = tag_name(tag);
        let attrs = parse_attrs(tag);
        if let Some(id) = attr(&attrs, "id") {
            ids.push(id.to_string());
        }
        if name == "input" && attrs.iter().any(|(n, _)| n == "webkitdirectory") {
            assert_eq!(attr(&attrs, "type"), Some("file"));
            has_folder_picker = true;
        }
        if name == "input"
            && attr(&attrs, "type") == Some("file")
            && attr(&attrs, "accept").is_some_and(|v| v.contains(".zip"))
        {
            has_zip_picker = true;
        }
    }
    assert!(
        has_folder_picker,
        "index.html needs a webkitdirectory picker"
    );
    assert!(has_zip_picker, "index.html needs an accept=.zip picker");
    for id in [
        "drop-zone",
        "status",
        "progress",
        "use-cli",
        "report",
        "matrix",
        "top-outside",
        "filter-severity",
        "filter-category",
        "filter-text",
        "findings-body",
        "download-json",
        "download-markdown",
    ] {
        assert!(ids.iter().any(|have| have == id), "missing element #{id}");
    }
    assert!(
        index.contains(REPO_URL),
        "index.html must link to the repository for the CLI install"
    );
    assert!(
        index.contains("Use the CLI"),
        "index.html must show the over-cap Use the CLI message"
    );

    assert!(main.contains("new Worker("), "main.ts must start a Worker");
    assert!(
        main.contains(".gitignore"),
        "main.ts must read .gitignore files before selecting"
    );
    for needle in [
        "\"./zwei_wasm.js\"",
        "select(",
        "Scanner",
        "add_file",
        "add_zip",
        "finish(",
        "summary(",
        "markdown(",
    ] {
        assert!(
            worker.contains(needle),
            "worker.ts must use `{needle}` from the wasm bridge"
        );
    }
}

#[test]
fn web_sources_follow_the_network_policy() {
    let root = web_root();
    assert!(
        read(&root.join("index.html")).contains(REPO_URL),
        "index.html must contain the allowed CLI install link"
    );
    for path in source_files(&root) {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if path.file_name().is_some_and(|n| n == "package-lock.json") {
            continue;
        }
        check_urls(&path, &text);
        check_forbidden_apis(&path, &text, false);
        if path.extension().and_then(|e| e.to_str()) == Some("html") {
            let html = text;
            check_csp(&path, &html);
        }
    }
}

#[test]
fn built_dist_follows_the_same_policy_when_asked() {
    let Ok(raw) = env::var("ZWEI_WEB_DIST") else {
        return;
    };
    let raw_path = PathBuf::from(&raw);
    let dist = if raw_path.is_absolute() || raw_path.exists() {
        raw_path
    } else {
        workspace_root().join(raw_path)
    };
    assert!(
        dist.is_dir(),
        "ZWEI_WEB_DIST={raw} is not a directory ({})",
        dist.display()
    );
    for rel in [
        "index.html",
        "main.js",
        "worker.js",
        "zwei_wasm.js",
        "zwei_wasm_bg.wasm",
    ] {
        let path = dist.join(rel);
        assert!(path.is_file(), "missing built file {}", path.display());
    }
    for file in BRAND_FILES {
        let built = dist.join(file);
        let source = workspace_root().join("assets/brand/v2").join(file);
        assert!(
            built.is_file(),
            "missing built brand file {}",
            built.display()
        );
        assert_eq!(
            fs::read(&built).unwrap_or_else(|e| panic!("read {}: {e}", built.display())),
            fs::read(&source).unwrap_or_else(|e| panic!("read {}: {e}", source.display())),
            "{file} in dist must be byte-identical to assets/brand/v2/{file}"
        );
    }
    assert!(
        built_files(&dist)
            .iter()
            .any(|p| p.extension().and_then(|e| e.to_str()) == Some("css")),
        "built dist must contain a CSS file"
    );

    for path in built_files(&dist) {
        let text = read(&path);
        check_urls(&path, &text);
        check_forbidden_apis(&path, &text, true);
        if path.extension().and_then(|e| e.to_str()) == Some("html") {
            check_csp(&path, &text);
        }
    }
}

#[test]
fn pruned_dirs_match_the_cli_walk() {
    let main = read(&web_root().join("src/main.ts"));
    let line = main
        .lines()
        .find(|l| l.trim_start().starts_with("const PRUNED_DIRS = ["))
        .expect("main.ts declares PRUNED_DIRS");
    let names: Vec<&str> = line.split('"').skip(1).step_by(2).collect();
    assert_eq!(names, zwei_code::select::PRUNED_DIRS, "main.ts PRUNED_DIRS");
}

/// Parses `TEXT` from `web/src/i18n.ts`. Every entry is one line:
/// `"key": { en: "...", id: "..." },`.
fn parse_text_entries(i18n: &str) -> Vec<(String, String, String)> {
    let marker = "export const TEXT: Record<string, UiText> = {";
    let start = i18n
        .find(marker)
        .unwrap_or_else(|| panic!("i18n.ts must declare TEXT"))
        + marker.len();
    let body = &i18n[start..];
    let end = body
        .find("\n};")
        .unwrap_or_else(|| panic!("i18n.ts TEXT object must close with }};"));
    let mut entries = Vec::new();
    for (index, raw_line) in body[..end].lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let rest = line
            .strip_prefix('"')
            .unwrap_or_else(|| panic!("i18n.ts TEXT line {}: expected key: {line}", index + 1));
        let key_end = rest
            .find("\": { en: \"")
            .unwrap_or_else(|| panic!("i18n.ts TEXT line {}: malformed entry: {line}", index + 1));
        let key = rest[..key_end].to_string();
        let after_key = &rest[key_end + "\": { en: \"".len()..];
        let en_end = after_key
            .find("\", id: \"")
            .unwrap_or_else(|| panic!("i18n.ts TEXT line {}: missing id: {line}", index + 1));
        let en = after_key[..en_end].to_string();
        let after_en = &after_key[en_end + "\", id: \"".len()..];
        let id_end = after_en
            .find("\" },")
            .unwrap_or_else(|| panic!("i18n.ts TEXT line {}: malformed end: {line}", index + 1));
        let id = after_en[..id_end].to_string();
        let tail = &after_en[id_end + "\" },".len()..];
        assert!(
            tail.trim().is_empty(),
            "i18n.ts TEXT line {}: trailing text: {line}",
            index + 1
        );
        assert!(!key.is_empty(), "empty key in i18n.ts");
        assert!(!en.trim().is_empty(), "{key}: empty en text");
        assert!(!id.trim().is_empty(), "{key}: empty id text");
        entries.push((key, en, id));
    }
    assert!(!entries.is_empty(), "i18n.ts TEXT must not be empty");
    let mut keys: Vec<&str> = entries.iter().map(|(k, _, _)| k.as_str()).collect();
    keys.sort_unstable();
    keys.dedup();
    assert_eq!(keys.len(), entries.len(), "duplicate key in i18n.ts");
    entries
}

/// Every `t("key")` call in a TypeScript source. The `t` must start a word
/// so helpers such as `parseInt("…")` do not match.
fn t_call_keys(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let needle = b"t(\"";
    let mut out = Vec::new();
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let prev_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if prev_ok {
                let start = i + needle.len();
                if let Some(end) = text[start..].find('"') {
                    out.push(text[start..start + end].to_string());
                    i = start + end + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

fn html_i18n_keys(html: &str) -> Vec<String> {
    let mut keys = Vec::new();
    for (start, end) in tag_ranges(html) {
        let attrs = parse_attrs(&html[start..end]);
        for (name, value) in &attrs {
            if name == "data-i18n" || name.starts_with("data-i18n-") {
                keys.push(value.clone());
            }
        }
    }
    keys
}

/// Every text node and visible string attribute in `index.html` must be
/// tied to a key that exists in `en` and `id`.
fn check_html_i18n(path: &Path, html: &str, keys: &BTreeSet<String>) {
    let tags = tag_ranges(html);
    let mut stack: Vec<bool> = Vec::new();
    let mut pos = 0;
    for &(start, end) in &tags {
        let gap = &html[pos..start];
        if !gap.trim().is_empty() && !stack.iter().any(|has| *has) {
            panic!(
                "{}: UI text without data-i18n: {:?}",
                path.display(),
                gap.trim()
            );
        }
        let tag = &html[start..end];
        let trimmed = tag.trim_start_matches('<').trim_start();
        let attrs = parse_attrs(tag);
        if trimmed.starts_with('/') {
            stack.pop();
        } else {
            let name = tag_name(tag);
            for (attr_name, value) in &attrs {
                if attr_name == "data-i18n" || attr_name.starts_with("data-i18n-") {
                    assert!(
                        keys.contains(value),
                        "{}: unknown i18n key `{value}`",
                        path.display()
                    );
                }
            }
            if attr(&attrs, "placeholder").is_some_and(|v| !v.is_empty()) {
                assert!(
                    attr(&attrs, "data-i18n-placeholder").is_some(),
                    "{}: placeholder without data-i18n-placeholder",
                    path.display()
                );
            }
            if attr(&attrs, "aria-label").is_some_and(|v| !v.is_empty()) {
                assert!(
                    attr(&attrs, "data-i18n-aria-label").is_some(),
                    "{}: aria-label without data-i18n-aria-label",
                    path.display()
                );
            }
            let is_void = matches!(
                name.as_str(),
                "area"
                    | "base"
                    | "br"
                    | "col"
                    | "embed"
                    | "hr"
                    | "img"
                    | "input"
                    | "link"
                    | "meta"
                    | "param"
                    | "source"
                    | "track"
                    | "wbr"
            ) || name.starts_with('!')
                || tag.trim_end().ends_with("/>");
            if !is_void {
                stack.push(attrs.iter().any(|(n, _)| n == "data-i18n"));
            }
        }
        pos = end;
    }
    if !html[pos..].trim().is_empty() && !stack.iter().any(|has| *has) {
        panic!("{}: trailing UI text without data-i18n", path.display());
    }
}

#[test]
fn no_storage_except_the_language_key() {
    let root = web_root();
    let language_module = root.join("src/i18n.ts");
    let forbidden_url_state = [
        "URLSearchParams",
        "location.search",
        "location.hash",
        "history.pushState",
        "history.replaceState",
    ];
    for path in source_files(&root) {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if path.file_name().is_some_and(|n| n == "package-lock.json") {
            continue;
        }
        assert!(
            !text.contains("sessionStorage"),
            "{}: sessionStorage is forbidden",
            path.display()
        );
        assert!(
            !text.contains("indexedDB"),
            "{}: indexedDB is forbidden",
            path.display()
        );
        if path != language_module {
            assert!(
                !text.contains("localStorage"),
                "{}: localStorage is only allowed for the language key in i18n.ts",
                path.display()
            );
        }
        for token in forbidden_url_state {
            assert!(
                !text.contains(token),
                "{}: pasted input must not use URL state (`{token}`)",
                path.display()
            );
        }
    }

    let i18n = read(&language_module);
    assert!(
        i18n.contains("const LANG_KEY = \"zwei.lang\";"),
        "one language key constant"
    );
    assert_eq!(
        i18n.matches("localStorage.").count(),
        2,
        "only getItem and setItem for the language key"
    );
    assert!(
        i18n.contains("localStorage.getItem(LANG_KEY)"),
        "reads only LANG_KEY"
    );
    assert!(
        i18n.contains("localStorage.setItem(LANG_KEY, lang)"),
        "writes only LANG_KEY"
    );
    for forbidden in [
        "localStorage.clear",
        "localStorage.removeItem",
        "localStorage.key",
        "localStorage.length",
    ] {
        assert!(!i18n.contains(forbidden), "forbidden {forbidden}");
    }
    assert!(
        i18n.contains("stored === \"id\" ? \"id\" : \"en\""),
        "English is the default language"
    );
}

/// Top-level arguments of every call to `name(` in a TypeScript source.
fn call_arguments(text: &str, name: &str) -> Vec<Vec<String>> {
    let needle = format!("{name}(");
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut search = 0;
    while let Some(found) = text[search..].find(&needle) {
        let start = search + found;
        let open = start + needle.len() - 1;
        let prev_ok =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        if !prev_ok {
            search = open + 1;
            continue;
        }
        let mut args = Vec::new();
        let mut arg_start = open + 1;
        let mut i = open + 1;
        let mut depth = 1usize;
        let mut quote: Option<u8> = None;
        while i < bytes.len() && depth > 0 {
            let b = bytes[i];
            if let Some(q) = quote {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == q {
                    quote = None;
                }
                i += 1;
                continue;
            }
            match b {
                b'"' | b'\'' | b'`' => quote = Some(b),
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        let arg = text[arg_start..i].trim();
                        if !arg.is_empty() {
                            args.push(arg.to_string());
                        }
                        break;
                    }
                }
                b',' if depth == 1 => {
                    args.push(text[arg_start..i].trim().to_string());
                    arg_start = i + 1;
                }
                _ => {}
            }
            i += 1;
        }
        out.push(args);
        search = i + 1;
    }
    out
}

#[test]
fn every_ui_string_has_en_and_id() {
    let root = web_root();
    let i18n_path = root.join("src/i18n.ts");
    let i18n = read(&i18n_path);
    let entries = parse_text_entries(&i18n);
    let keys: BTreeSet<String> = entries.iter().map(|(k, _, _)| k.clone()).collect();

    let index_path = root.join("index.html");
    let index = read(&index_path);
    check_html_i18n(&index_path, &index, &keys);
    let mut used: BTreeSet<String> = html_i18n_keys(&index).into_iter().collect();

    for path in source_files(&root) {
        if path.extension().and_then(|e| e.to_str()) != Some("ts") {
            continue;
        }
        let text = read(&path);
        assert!(
            !text.contains("t(`"),
            "{}: i18n keys must be literal, not template strings",
            path.display()
        );
        for key in t_call_keys(&text) {
            assert!(
                keys.contains(&key),
                "{}: unknown i18n key `{key}`",
                path.display()
            );
            used.insert(key);
        }
    }
    for (key, _, _) in &entries {
        assert!(used.contains(key), "i18n key `{key}` is never used");
    }

    // Rendered UI text in the main module must come from t(...), not from a
    // hardcoded string literal.
    for rel in ["src/main.ts"] {
        let text = read(&root.join(rel));
        for (number, line) in text.lines().enumerate() {
            if let Some(pos) = line.find(".textContent = ") {
                let rhs = line[pos + ".textContent = ".len()..].trim();
                let hardcoded =
                    (rhs.starts_with('"') && !rhs.starts_with("\"\"")) || rhs.starts_with('`');
                assert!(
                    !hardcoded,
                    "{rel}:{}: textContent uses a hardcoded UI string: {line}",
                    number + 1
                );
            }
        }
        for args in call_arguments(&text, "makeElement") {
            if let Some(third) = args.get(2) {
                let hardcoded = (third.starts_with('"') && third != "\"\"")
                    || third.starts_with('\'')
                    || third.starts_with('`');
                assert!(
                    !hardcoded,
                    "{rel}: makeElement text uses a hardcoded UI string: {third}"
                );
            }
        }
        for args in call_arguments(&text, "createTextNode") {
            if let Some(first) = args.first()
                && (first.starts_with('"') || first.starts_with('\'') || first.starts_with('`'))
            {
                assert!(
                    !strip_placeholders(first).chars().any(char::is_alphabetic),
                    "{rel}: createTextNode uses a hardcoded UI string: {first}"
                );
            }
        }
    }
}

#[test]
fn language_choice_reaches_every_report_path() {
    let main = read(&web_root().join("src/main.ts"));
    for needle in [
        "type: \"scan-begin\", lang: currentLang",
        "type: \"scan-zip\", lang: currentLang",
        "relabel(open.reportJson, currentLang)",
        "reportMarkdown(relabeled, currentLang)",
        "reportMarkdown(reportJson, currentLang)",
        "paste(\"secrets\", text, currentLang)",
        "paste(baasKind.value, text, currentLang)",
        "langToggle.disabled = value;",
    ] {
        assert!(
            main.contains(needle),
            "main.ts must pass currentLang or lock the toggle while busy: `{needle}`"
        );
    }
}

#[test]
fn textareas_disable_autocomplete_and_spellcheck() {
    let index = read(&web_root().join("index.html"));
    let mut textareas = 0;
    for (start, end) in tag_ranges(&index) {
        let tag = &index[start..end];
        if tag_name(tag) != "textarea" {
            continue;
        }
        let attrs = parse_attrs(tag);
        assert_eq!(
            attr(&attrs, "autocomplete"),
            Some("off"),
            "index.html: textarea must set autocomplete=\"off\" so browsers do not restore pasted secrets: {tag}"
        );
        // Cloud spell checkers (Chrome enhanced, Edge) send the text away.
        assert_eq!(
            attr(&attrs, "spellcheck"),
            Some("false"),
            "index.html: textarea must set spellcheck=\"false\" so pasted secrets stay local: {tag}"
        );
        textareas += 1;
    }
    assert_eq!(
        textareas, 3,
        "index.html must have paste, JWT, and rules textareas"
    );
}

#[test]
fn tools_tabs_language_toggle_and_page_text_are_wired() {
    let root = web_root();
    let index = read(&root.join("index.html"));
    let main = read(&root.join("src/main.ts"));

    let tags = tag_ranges(&index);
    let mut ids = Vec::new();
    let mut baas_kinds = Vec::new();
    for &(start, end) in &tags {
        let tag = &index[start..end];
        let attrs = parse_attrs(tag);
        if let Some(id) = attr(&attrs, "id") {
            ids.push(id.to_string());
        }
        if tag_name(tag) == "option"
            && let Some(value) = attr(&attrs, "value")
        {
            baas_kinds.push(value.to_string());
        }
    }
    for id in [
        "tab-paste",
        "tab-jwt",
        "tab-baas",
        "panel-paste",
        "panel-jwt",
        "panel-baas",
        "paste-text",
        "paste-check",
        "jwt-text",
        "jwt-check",
        "jwt-result",
        "baas-kind",
        "baas-text",
        "baas-check",
        "lang-toggle",
        "tool-status",
        "page-text",
        "limits",
    ] {
        assert!(ids.iter().any(|have| have == id), "missing element #{id}");
    }
    for kind in ["supabase_sql", "firestore_rules", "rtdb_json"] {
        assert!(
            baas_kinds.iter().any(|have| have == kind),
            "missing BaaS kind {kind}"
        );
    }
    assert!(
        index.contains("<html lang=\"en\">"),
        "English must be the default document language"
    );

    let limits_start = index.find("id=\"limits\"").expect("limits list");
    let limits_end = index[limits_start..]
        .find("</ul>")
        .map(|i| limits_start + i)
        .expect("limits list closes");
    let limits_html = &index[limits_start..limits_end];
    let mut limit_keys = Vec::new();
    for &(start, end) in &tag_ranges(limits_html) {
        let tag = &limits_html[start..end];
        let attrs = parse_attrs(tag);
        if tag_name(tag) == "li"
            && let Some(key) = attr(&attrs, "data-i18n")
        {
            limit_keys.push(key.to_string());
        }
    }
    assert_eq!(
        limit_keys,
        vec![
            "page.limit.lead",
            "page.limit.exposure",
            "page.limit.disk",
            "page.limit.clean"
        ],
        "four README Limits points under the drop area"
    );
    assert!(
        index.contains("data-i18n=\"page.local\""),
        "text under the drop area must say it runs on your device"
    );
    assert!(
        index.contains("data-i18n=\"page.cliOnly\""),
        "page text must say Coding Agents and Host are CLI only"
    );
    assert!(
        index.contains(&format!("href=\"{REPO_URL}\"")),
        "CLI-only text must link to the CLI"
    );

    for needle in [
        "paste(",
        "jwt_inspect(",
        "relabel(",
        "\"secrets\"",
        "loadLang(",
        "saveLang(",
        "new Worker(",
    ] {
        assert!(main.contains(needle), "main.ts must use `{needle}`");
    }
}

/// A string or template literal with every `${...}` removed, braces matched.
fn strip_placeholders(literal: &str) -> String {
    let mut out = String::new();
    let mut depth = 0usize;
    let mut chars = literal.chars().peekable();
    while let Some(c) = chars.next() {
        if depth == 0 && c == '$' && chars.peek() == Some(&'{') {
            chars.next();
            depth = 1;
        } else if depth > 0 {
            match c {
                '{' => depth += 1,
                '}' => depth -= 1,
                _ => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[test]
fn page_limits_match_the_readme() {
    let entries = parse_text_entries(&read(&web_root().join("src/i18n.ts")));
    let readme = read(&workspace_root().join("README.md"));
    let section = readme
        .split("\n## Limits\n")
        .nth(1)
        .and_then(|rest| rest.split("\n## ").next())
        .expect("README must have a Limits section");
    let bullets: Vec<String> = section
        .lines()
        .filter_map(|l| l.strip_prefix("- "))
        .map(|l| l.replace("**", "").replace('`', ""))
        .collect();
    let page: Vec<&str> = [
        "page.limit.lead",
        "page.limit.exposure",
        "page.limit.disk",
        "page.limit.clean",
    ]
    .iter()
    .map(|key| {
        entries
            .iter()
            .find(|(k, _, _)| k == key)
            .map(|(_, en, _)| en.as_str())
            .unwrap_or_else(|| panic!("missing {key}"))
    })
    .collect();
    assert_eq!(page, bullets, "page Limits text must match README Limits");
}

#[test]
fn brand_assets_are_copied_and_linked() {
    let root = web_root();
    let index = read(&root.join("index.html"));
    let i18n = read(&root.join("src/i18n.ts"));
    let entries = parse_text_entries(&i18n);
    let keys: BTreeSet<String> = entries.iter().map(|(k, _, _)| k.clone()).collect();

    let mut favicons = Vec::new();
    let mut logo = false;
    let mut logo_in_h1 = false;
    let mut mark = false;
    let mut in_h1 = false;
    for (start, end) in tag_ranges(&index) {
        let tag = &index[start..end];
        let trimmed = tag.trim_start_matches('<').trim_start();
        if trimmed.starts_with("/h1") {
            in_h1 = false;
            continue;
        }
        let name = tag_name(tag);
        let attrs = parse_attrs(tag);
        if name == "h1" {
            in_h1 = true;
        }
        if name == "link"
            && attr(&attrs, "rel").is_some_and(|rel| {
                rel.split_ascii_whitespace()
                    .any(|part| part.eq_ignore_ascii_case("icon"))
            })
            && let Some(href) = attr(&attrs, "href")
        {
            favicons.push(href.to_string());
        }
        if name == "img" {
            let src = attr(&attrs, "src").unwrap_or("");
            if src.ends_with("zweihander-logo.svg") {
                logo = true;
                if in_h1 {
                    logo_in_h1 = true;
                }
                let alt = attr(&attrs, "alt").unwrap_or("");
                assert!(!alt.trim().is_empty(), "logo img needs alt text");
                let alt_key = attr(&attrs, "data-i18n-alt")
                    .expect("logo img must take its alt text from i18n");
                assert!(
                    keys.contains(alt_key),
                    "logo alt key `{alt_key}` missing from i18n"
                );
            }
            if src.ends_with("zweihander-mark.svg") {
                mark = true;
                assert_eq!(attr(&attrs, "alt"), Some(""), "mark is decorative");
                let width = attr(&attrs, "width").and_then(|v| v.parse::<u32>().ok());
                assert_eq!(width, Some(48), "mark is about 48 px wide");
            }
        }
    }
    assert!(logo, "index.html must use zweihander-logo-dark.svg");
    assert!(logo_in_h1, "the logo must be inside the <h1>");
    assert!(mark, "drop area must use zweihander-mark-purple.svg");
    assert!(
        favicons
            .iter()
            .any(|h| h.ends_with("zweihander-icon-32.png")),
        "favicon links the 32 px PNG: {favicons:?}"
    );
    assert!(
        favicons
            .iter()
            .any(|h| h.ends_with("zweihander-icon-16.png")),
        "favicon links the 16 px PNG: {favicons:?}"
    );
    assert!(
        !index.contains("zweihander-favicon.svg"),
        "the ink-only favicon SVG disappears on a dark tab bar"
    );

    let build = read(&root.join("build.mjs"));
    for file in BRAND_FILES {
        assert!(
            build.contains(file),
            "build.mjs must copy `{file}` into dist"
        );
    }
}

#[test]
fn svg_namespace_exception_is_exact() {
    let ok =
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><path d="M0 0"/></svg>"#;
    check_urls(Path::new("icon.svg"), ok);

    let bad_cases = [
        (
            "icon.svg",
            r#"<svg xmlns="https://www.w3.org/2000/svg"></svg>"#,
        ),
        (
            "icon.svg",
            r#"<svg xmlns="http://www.w3.org/2001/svg"></svg>"#,
        ),
        ("icon.svg", r#"<svg xmlns="http://example.com/svg"></svg>"#),
        (
            "icon.svg",
            r#"<svg xmlns="http://www.w3.org/2000/svg"><image href="https://example.com/a.png"/></svg>"#,
        ),
        (
            "icon.svg",
            r#"<svg xmlns:xlink="http://www.w3.org/1999/xlink"></svg>"#,
        ),
        (
            "icon.svg",
            r#"<svg href="http://www.w3.org/2000/svg"></svg>"#,
        ),
        (
            "icon.svg",
            r#"<svg xmlns="http://www.w3.org/2000/svg"><!-- https://example.com --></svg>"#,
        ),
        ("icon.svg", r#"<!-- http://www.w3.org/2000/svg -->"#),
        (
            "icon.svg",
            r#"<svg xmlns="HTTP://WWW.W3.ORG/2000/SVG"></svg>"#,
        ),
        (
            "index.html",
            r#"<svg xmlns="http://www.w3.org/2000/svg"></svg>"#,
        ),
    ];
    for (file, text) in bad_cases {
        let result = std::panic::catch_unwind(|| check_urls(Path::new(file), text));
        assert!(
            result.is_err(),
            "{file}: expected URL policy to reject {text}"
        );
    }
}

#[test]
fn report_source_labels_have_en_and_id() {
    let root = web_root();
    let entries = parse_text_entries(&read(&root.join("src/i18n.ts")));
    let entry = |key: &str| {
        entries
            .iter()
            .find(|(k, _, _)| k == key)
            .unwrap_or_else(|| panic!("missing i18n key {key}"))
    };
    for key in [
        "report.title",
        "report.titleWithSource",
        "report.source.pasted",
        "report.source.supabaseSql",
        "report.source.firestoreRules",
        "report.source.rtdbJson",
    ] {
        let (_, en, id) = entry(key);
        assert!(!en.trim().is_empty(), "{key}: empty en");
        assert!(!id.trim().is_empty(), "{key}: empty id");
    }
    for key in ["report.titleWithSource", "report.source.pasted"] {
        let (_, en, id) = entry(key);
        assert!(en.contains("{source}") || key == "report.source.pasted");
        assert!(id.contains("{source}") || key == "report.source.pasted");
    }
    assert_eq!(entry("report.source.firestoreRules").1, "Firestore rules");

    let main = read(&root.join("src/main.ts"));
    for key in [
        "report.titleWithSource",
        "report.source.pasted",
        "report.source.supabaseSql",
        "report.source.firestoreRules",
        "report.source.rtdbJson",
    ] {
        assert!(
            main.contains(&format!("t(\"{key}\"")),
            "main.ts must use i18n key `{key}` for the report source"
        );
    }
    for needle in ["\"folder\"", "\"zip\"", "\"baas\""] {
        assert!(
            main.contains(needle),
            "main.ts must name folder, zip and baas report sources (`{needle}`)"
        );
    }
}

fn function_body<'a>(source: &'a str, name: &str) -> &'a str {
    let needle = format!("function {name}(");
    let start = source
        .find(&needle)
        .unwrap_or_else(|| panic!("missing function {name} in source"));
    let open = source[start..]
        .find('{')
        .map(|i| start + i)
        .unwrap_or_else(|| panic!("missing body for {name}"));
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut i = open;
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' | b'\'' | b'`' => quote = Some(b),
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[open..=i];
                }
            }
            _ => {}
        }
        i += 1;
    }
    panic!("unclosed body for {name}");
}

#[test]
fn select_tab_clears_a_tool_report() {
    let main = read(&web_root().join("src/main.ts"));
    let select_tab = without_comments(function_body(&main, "selectTab"));
    assert!(
        select_tab.contains("clearToolReport();"),
        "selectTab must clear a tool report:\n{select_tab}"
    );
    let clear = without_comments(function_body(&main, "clearToolReport"));
    assert!(
        clear
            .contains("if (current === null || !isToolSource(current.source)) {\n    return;\n  }"),
        "clearToolReport must return early unless the report came from a tool:\n{clear}"
    );
    assert!(
        clear.contains("current = null"),
        "clearToolReport must drop the report state:\n{clear}"
    );
    assert!(
        clear.contains("reportSection.hidden = true"),
        "clearToolReport must hide the report:\n{clear}"
    );
    let is_tool = function_body(&main, "isToolSource");
    assert!(
        is_tool.contains("\"paste\"") && is_tool.contains("\"baas\""),
        "tool reports are paste and baas:\n{is_tool}"
    );
    assert!(
        !is_tool.contains("\"folder\"") && !is_tool.contains("\"zip\""),
        "folder and zip scan reports must stay:\n{is_tool}"
    );
}

/// The page follows the system theme, so each brand image is a `<picture>`:
/// ink-only files for the light page, steel and purple for the dark one.
#[test]
fn brand_images_follow_the_color_scheme() {
    let index = read(&web_root().join("index.html"));
    for (dark, light) in [
        ("zweihander-logo-dark.svg", "zweihander-logo.svg"),
        ("zweihander-mark-purple.svg", "zweihander-mark.svg"),
    ] {
        let source = format!("<source media=\"(prefers-color-scheme: dark)\" srcset=\"./{dark}\">");
        let at = index
            .find(&source)
            .unwrap_or_else(|| panic!("index.html must offer {dark} for the dark scheme"));
        let picture = index[..at]
            .rfind("<picture>")
            .unwrap_or_else(|| panic!("{dark} must sit in a <picture>"));
        let close = at + index[at..].find("</picture>").expect("</picture>");
        let inner = &index[picture..close];
        assert!(
            inner.contains(&format!("src=\"./{light}\"")),
            "the <picture> for {dark} must fall back to the ink-only {light}"
        );
    }
    let main = read(&web_root().join("src/main.ts"));
    let select_tab = function_body(&main, "selectTab");
    assert!(
        select_tab.contains("getAttribute(\"aria-selected\") !== \"true\""),
        "clicking the tab that is already open must keep its report:\n{select_tab}"
    );
    let clear = function_body(&main, "clearToolReport");
    assert!(
        clear.contains("statusLine.textContent = \"\";"),
        "clearing a tool report must clear its status line too"
    );
}

#[test]
fn report_heading_names_the_actual_source() {
    let main = read(&web_root().join("src/main.ts"));
    let display = function_body(&main, "displayReport");
    assert!(
        display.contains("source: sourceLabel(source)"),
        "the Report heading must use the source of this report:\n{display}"
    );
    let label = function_body(&main, "sourceLabel");
    for (kind, key) in [
        ("\"supabase_sql\"", "report.source.supabaseSql"),
        ("\"firestore_rules\"", "report.source.firestoreRules"),
        ("\"rtdb_json\"", "report.source.rtdbJson"),
    ] {
        let at = label
            .find(kind)
            .unwrap_or_else(|| panic!("sourceLabel must handle {kind}"));
        let next = label[at..]
            .find("return ")
            .map(|i| &label[at + i..])
            .expect("return after case");
        assert!(
            next.starts_with(&format!("return t(\"{key}\")")),
            "{kind} must map to {key}"
        );
    }
    assert!(
        label.contains("return source.name;"),
        "folder and zip reports must show their name"
    );
}

/// TypeScript source with `//` and `/* */` comments removed, so a call that is
/// commented out does not count as present.
fn without_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut rest = source;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("//") {
            rest = after.find('\n').map_or("", |i| &after[i..]);
        } else if let Some(after) = rest.strip_prefix("/*") {
            rest = after.find("*/").map_or("", |i| &after[i + 2..]);
        } else {
            let c = rest.chars().next().expect("non-empty");
            out.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    out
}

#[test]
fn translate_inserts_values_literally() {
    let i18n = read(&web_root().join("src/i18n.ts"));
    let translate = without_comments(function_body(&i18n, "translate"));
    assert!(
        translate.contains("replaceAll(`{${name}}`, () => value)"),
        "a string replacement expands `$&`, `$`` and `$'` in folder or zip names; \
         use a replacer function:\n{translate}"
    );
}
