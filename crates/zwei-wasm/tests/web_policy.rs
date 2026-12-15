//! Acceptance tests for M6W.5: the static web shell under `web/` and its
//! Content-Security-Policy (ADR 0011).
//!
//! The page claims that nothing leaves the browser. These checks keep the
//! claim honest: the CSP meta tag is exact, the npm dependency list holds
//! only TypeScript, the sources do not use network APIs, and when
//! `ZWEI_WEB_DIST` is set the built `.html`, `.js` and `.css` files pass the
//! same checks. `package-lock.json` is excluded from the URL scan because npm
//! always records the registry tarball URL and its integrity hash. The Wasm
//! binary itself is not scanned for URLs because it embeds Rule text with
//! documentation links and cannot make requests on its own.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde_json::Value;

const CSP: &str = "default-src 'self'; connect-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'none'";
const REPO_URL: &str = "https://github.com/aangwijaya/zweihander";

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
            Some("html" | "js" | "css")
        )
    });
    files.sort();
    files
}

/// Parses the attributes of one start tag (`<tag ...>`).
fn parse_attrs(tag: &str) -> Vec<(String, String)> {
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
                if i < bytes.len() {
                    i += 1;
                }
            } else {
                let vstart = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                value = tag[vstart..i].to_string();
            }
        }
        if !name.is_empty() {
            out.push((name, value));
        }
    }
    out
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
    let mut allowed_ranges = Vec::new();
    for (start, end) in tag_ranges(text) {
        let tag = &text[start..end];
        let name = tag_name(tag);
        if name != "a" {
            continue;
        }
        let attrs = parse_attrs(tag);
        if attr(&attrs, "href") == Some(REPO_URL) {
            for (attr_name, value) in &attrs {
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

    let mut sanitized = String::with_capacity(text.len());
    let mut pos = 0;
    for &(start, end) in &allowed_ranges {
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

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$'
}

/// Start offsets of every `fetch` call, tolerating whitespace before `(`.
fn fetch_calls(text: &str) -> Vec<usize> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 5 <= bytes.len() {
        if &bytes[i..i + 5] == b"fetch" {
            let before_is_ident = i > 0 && is_ident_byte(bytes[i - 1]);
            let mut j = i + 5;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if !before_is_ident && j < bytes.len() && bytes[j] == b'(' {
                out.push(i);
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

fn is_wasm_loader_call(text: &str, start: usize) -> bool {
    let bytes = text.as_bytes();
    let mut i = start + 5;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() || bytes[i] != b'(' {
        return false;
    }
    i += 1;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let arg = "module_or_path";
    if !text[i..].starts_with(arg) {
        return false;
    }
    i += arg.len();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i < bytes.len() && bytes[i] == b')'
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
    let calls = fetch_calls(text);
    if calls.is_empty() {
        return;
    }
    let is_glue =
        allow_wasm_glue && path.file_name().and_then(|n| n.to_str()) == Some("zwei_wasm.js");
    assert!(
        is_glue,
        "{}: fetch( is only allowed for the relative wasm path",
        path.display()
    );
    let allowed = calls
        .iter()
        .filter(|&&start| is_wasm_loader_call(text, start))
        .count();
    assert_eq!(
        calls.len(),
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
    let lock_typescript = packages
        .get("node_modules/typescript")
        .and_then(Value::as_object)
        .expect("package-lock typescript entry");
    assert_eq!(
        lock_typescript.get("version").and_then(Value::as_str),
        Some("6.0.3"),
        "package-lock must resolve typescript 6.0.3"
    );
    assert_eq!(
        lock_typescript.get("resolved").and_then(Value::as_str),
        Some("https://registry.npmjs.org/typescript/-/typescript-6.0.3.tgz"),
        "package-lock must keep the npm resolved URL"
    );
    assert!(
        lock_typescript
            .get("integrity")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with("sha512-")),
        "package-lock must keep the npm integrity hash"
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
fn folder_scan_reads_ignores_and_scans_only_selected_files() {
    let main = read(&web_root().join("src/main.ts"));
    let ignores_call = "const ignores = await readIgnores(picked);";
    let ignores_pos = main
        .find(ignores_call)
        .unwrap_or_else(|| panic!("main.ts must read .gitignore files from the picked folder"));
    let select_message = "session.send({ type: \"select\", listing, ignores });";
    let select_pos = main
        .find(select_message)
        .unwrap_or_else(|| panic!("main.ts must send the read ignores with the select listing"));
    assert!(
        ignores_pos < select_pos,
        "main.ts must read ignore files before sending the listing to select"
    );

    let selected_wait = "await session.wait(\"selected\")";
    let selected_pos = main
        .find(selected_wait)
        .expect("main.ts must await the worker's selected files");
    let selected_loop = "for (const path of selected.files)";
    let loop_pos = main
        .find(selected_loop)
        .unwrap_or_else(|| panic!("main.ts must read only the files returned in selected.files"));
    assert!(
        selected_pos < loop_pos,
        "main.ts must wait for selected.files before choosing files to read"
    );
    let read_call = "await item.file.arrayBuffer()";
    let read_pos = main
        .find(read_call)
        .expect("main.ts must read chosen files as ArrayBuffer");
    assert!(
        loop_pos < read_pos,
        "main.ts must read bytes only after filtering to selected.files"
    );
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
        let is_lockfile = path.file_name().and_then(|n| n.to_str()) == Some("package-lock.json");
        if !is_lockfile {
            check_urls(&path, &text);
        }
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
