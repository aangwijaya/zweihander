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
const BRAND_FILES: [&str; 4] = [
    "zweihander-icon-16.png",
    "zweihander-icon-32.png",
    "zweihander-mark.svg",
    "zweihander-mark-purple.svg",
];
const LOGO_FILES: [&str; 2] = ["zweihander-logo.svg", "zweihander-logo-dark.svg"];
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

fn all_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    collect_files(dir, &mut files);
    files.sort();
    files
}

/// Returns the original file name of `<name>.<10 hex>.<ext>`.
fn original_name_from_hashed(name: &str) -> Option<String> {
    let (stem_and_hash, ext) = name.rsplit_once('.')?;
    let (stem, hash) = stem_and_hash.rsplit_once('.')?;
    if stem.is_empty()
        || ext.is_empty()
        || hash.len() != 10
        || !hash.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
    {
        return None;
    }
    Some(format!("{stem}.{ext}"))
}

fn file_original_name(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_else(|| panic!("non-UTF-8 file name {}", path.display()));
    original_name_from_hashed(name).unwrap_or_else(|| name.to_string())
}

fn find_hashed_file(dist: &Path, original: &str) -> PathBuf {
    let mut matches: Vec<PathBuf> = all_files(dist)
        .into_iter()
        .filter(|path| {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            original_name_from_hashed(name).as_deref() == Some(original)
        })
        .collect();
    assert_eq!(
        matches.len(),
        1,
        "dist must contain exactly one hashed file for {original}, found {matches:?}"
    );
    matches.remove(0)
}

fn sha256_hex_prefix(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (bytes.len() as u64) * 8;
    let mut message = bytes.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for block in 0..message.len() / 64 {
        let chunk = &message[block * 64..(block + 1) * 64];
        let mut w = [0u32; 64];
        for i in 0..16 {
            let word = &chunk[i * 4..i * 4 + 4];
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(value);
        }
    }
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::new();
    for byte in &h {
        for b in byte.to_be_bytes() {
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0x0f)] as char);
        }
    }
    out.truncate(10);
    out
}

fn resolve_dist() -> Option<(String, PathBuf)> {
    let raw = env::var("ZWEI_WEB_DIST").ok()?;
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
    Some((raw, dist))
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
    let is_glue = allow_wasm_glue
        && path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("zwei_wasm.") && n.ends_with(".js"));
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
    let relative_wasm = (text.contains("new URL('zwei_wasm_bg.")
        && text.contains(".wasm', import.meta.url)"))
        || (text.contains("new URL(\"zwei_wasm_bg.") && text.contains(".wasm\", import.meta.url)"));
    assert!(
        relative_wasm,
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
    let Some((_raw, dist)) = resolve_dist() else {
        return;
    };
    assert!(
        dist.join("index.html").is_file(),
        "missing built file {}",
        dist.join("index.html").display()
    );
    for rel in [
        "main.js",
        "worker.js",
        "i18n.js",
        "protocol.js",
        "zwei_wasm.js",
        "zwei_wasm_bg.wasm",
        "style.css",
    ] {
        find_hashed_file(&dist, rel);
    }
    for file in BRAND_FILES {
        let built = find_hashed_file(&dist, file);
        let source = workspace_root().join("assets/brand/v2").join(file);
        assert_eq!(
            fs::read(&built).unwrap_or_else(|e| panic!("read {}: {e}", built.display())),
            fs::read(&source).unwrap_or_else(|e| panic!("read {}: {e}", source.display())),
            "{file} in dist must be byte-identical to assets/brand/v2/{file}"
        );
    }
    for file in LOGO_FILES {
        for path in all_files(&dist) {
            assert_ne!(
                file_original_name(&path),
                file,
                "logo {file} must not be copied into dist ({})",
                path.display()
            );
        }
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

fn relative_ref(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty()
        || value.starts_with('#')
        || value.starts_with('/')
        || value.starts_with("data:")
        || value.starts_with("mailto:")
        || value.contains("://")
    {
        return None;
    }
    let without_query = value.split(['?', '#']).next().unwrap_or(value);
    let cleaned = without_query
        .strip_prefix("./")
        .unwrap_or(without_query)
        .to_string();
    Some(cleaned)
}

fn html_relative_refs(html: &str) -> Vec<String> {
    let mut refs = Vec::new();
    for (start, end) in tag_ranges(html) {
        let tag = &html[start..end];
        for (name, value) in parse_attrs(tag) {
            if name == "href" || name == "src" {
                if let Some(reference) = relative_ref(&value) {
                    refs.push(reference);
                }
            } else if name == "srcset" {
                for candidate in value.split(',') {
                    let url = candidate.split_whitespace().next().unwrap_or("");
                    if let Some(reference) = relative_ref(url) {
                        refs.push(reference);
                    }
                }
            }
        }
    }
    refs
}

fn quoted_values(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' && bytes[i] != b'\'' {
            i += 1;
            continue;
        }
        let quote = bytes[i];
        i += 1;
        let start = i;
        let mut escaped = false;
        let mut end = None;
        while i < bytes.len() {
            if escaped {
                escaped = false;
                i += 1;
                continue;
            }
            if bytes[i] == b'\\' {
                escaped = true;
                i += 1;
                continue;
            }
            if bytes[i] == quote {
                end = Some(i);
                break;
            }
            i += 1;
        }
        let Some(end) = end else {
            break;
        };
        out.push(text[start..end].to_string());
        i = end + 1;
    }
    out
}

fn looks_like_relative_file(value: &str) -> Option<String> {
    let cleaned = value.strip_prefix("./").unwrap_or(value);
    if cleaned == "zwei_wasm_bg.js" || value == "./zwei_wasm_bg.js" {
        return None;
    }
    if value.contains("://")
        || value.starts_with('/')
        || value.starts_with('#')
        || value.contains(char::is_whitespace)
    {
        return None;
    }
    let extensions = [".js", ".css", ".wasm", ".png", ".svg", ".html"];
    if extensions.iter().any(|ext| cleaned.ends_with(ext)) {
        Some(cleaned.to_string())
    } else {
        None
    }
}

fn css_relative_refs(css: &str) -> Vec<String> {
    let mut refs: Vec<String> = quoted_values(css)
        .iter()
        .filter_map(|value| looks_like_relative_file(value))
        .collect();
    let lower = css.to_ascii_lowercase();
    let mut search = 0;
    while let Some(found) = lower[search..].find("url(") {
        let start = search + found + "url(".len();
        let Some(close) = css[start..].find(')') else {
            break;
        };
        let end = start + close;
        let inner = css[start..end]
            .trim()
            .trim_matches(|c| c == '"' || c == '\'');
        if let Some(reference) = relative_ref(inner) {
            refs.push(reference);
        }
        search = end + 1;
    }
    refs
}

#[test]
fn built_dist_hash_names_and_resolve_relative_references() {
    let Some((_raw, dist)) = resolve_dist() else {
        return;
    };
    let files = all_files(&dist);
    assert!(
        dist.join("index.html").is_file(),
        "index.html must keep its name"
    );
    for path in &files {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_else(|| panic!("non-UTF-8 file name {}", path.display()));
        if name == "index.html" {
            continue;
        }
        assert!(
            original_name_from_hashed(name).is_some(),
            "unhashed file in dist: {name}"
        );
        let (stem_and_hash, _) = name.rsplit_once('.').expect("hashed name has extension");
        let (_, hash) = stem_and_hash
            .rsplit_once('.')
            .expect("hashed name has hash");
        let bytes = fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        assert_eq!(
            hash,
            sha256_hex_prefix(&bytes),
            "{name} must carry the first 10 hex chars of its SHA-256"
        );
        for fixed in [
            "main.js",
            "worker.js",
            "i18n.js",
            "protocol.js",
            "zwei_wasm.js",
            "zwei_wasm_bg.wasm",
            "style.css",
        ] {
            assert_ne!(name, fixed, "dist must not keep the unhashed name {fixed}");
        }
    }

    let index = read(&dist.join("index.html"));
    for reference in html_relative_refs(&index) {
        let resolved = dist.join(&reference);
        assert!(
            resolved.is_file(),
            "index.html references missing relative file {reference}"
        );
    }

    for path in &files {
        let extension = path.extension().and_then(|e| e.to_str());
        let text = match extension {
            Some("js") => read(path),
            Some("css") => read(path),
            _ => continue,
        };
        let refs = if extension == Some("css") {
            css_relative_refs(&text)
        } else {
            quoted_values(&text)
                .iter()
                .filter_map(|value| looks_like_relative_file(value))
                .collect()
        };
        for reference in refs {
            let resolved = dist.join(&reference);
            assert!(
                resolved.is_file(),
                "{} references missing relative file {reference}",
                path.display()
            );
        }
    }

    let glue = find_hashed_file(&dist, "zwei_wasm.js");
    let glue_text = read(&glue);
    assert!(
        glue_text.contains("\"./zwei_wasm_bg.js\"") || glue_text.contains("'./zwei_wasm_bg.js'"),
        "the wasm import namespace './zwei_wasm_bg.js' must stay in the glue"
    );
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

    let mut favicons = Vec::new();
    let mut mark = false;
    for (start, end) in tag_ranges(&index) {
        let tag = &index[start..end];
        let name = tag_name(tag);
        let attrs = parse_attrs(tag);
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
            if src.ends_with("zweihander-mark.svg") {
                mark = true;
                assert_eq!(attr(&attrs, "alt"), Some(""), "mark is decorative");
                let width = attr(&attrs, "width").and_then(|v| v.parse::<u32>().ok());
                assert_eq!(width, Some(48), "mark is about 48 px wide");
            }
        }
    }
    for file in LOGO_FILES {
        assert!(
            !index.contains(file),
            "index.html must not reference the header logo {file}"
        );
    }
    assert!(mark, "drop area must use zweihander-mark.svg");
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
    for file in LOGO_FILES {
        assert!(
            !build.contains(file),
            "build.mjs must not copy the header logo `{file}`"
        );
    }
}

#[test]
fn header_is_text_without_logo_and_drop_zone_keeps_the_mark() {
    let root = web_root();
    let index = read(&root.join("index.html"));
    let mut in_header = false;
    let mut saw_title = false;
    for (start, end) in tag_ranges(&index) {
        let tag = &index[start..end];
        let trimmed = tag.trim_start_matches('<').trim_start();
        let closing = trimmed.starts_with('/');
        let name = tag_name(tag);
        if name == "header" && !closing {
            in_header = true;
            continue;
        }
        if closing
            && trimmed[1..]
                .chars()
                .take_while(|c| c.is_ascii_alphabetic())
                .collect::<String>()
                == "header"
        {
            in_header = false;
            continue;
        }
        if in_header {
            assert!(
                name != "img" && name != "picture",
                "the header must not contain <{name}>: {tag}"
            );
            if name == "h1" {
                let attrs = parse_attrs(tag);
                assert_eq!(
                    attr(&attrs, "data-i18n"),
                    Some("app.title"),
                    "the header <h1> must take its text from app.title"
                );
                let close = index[end..]
                    .to_ascii_lowercase()
                    .find("</h1>")
                    .map(|i| end + i)
                    .expect("</h1> closes");
                let text = index[end..close].trim();
                assert_eq!(text, "Zweihander", "the header title must be plain text");
                saw_title = true;
            }
        }
    }
    assert!(
        saw_title,
        "index.html must have the text <h1>Zweihander</h1>"
    );

    let drop_start = index
        .find("id=\"drop-zone\"")
        .expect("index.html must have the drop zone");
    let drop_tag_start = index[..drop_start]
        .rfind('<')
        .expect("drop-zone opening tag");
    let drop_tag_end = index[drop_start..]
        .find('>')
        .map(|i| drop_start + i + 1)
        .expect("drop-zone opening tag closes");
    let drop_end = index[drop_tag_end..]
        .find("</div>")
        .map(|i| drop_tag_end + i)
        .expect("drop-zone closes");
    let drop = &index[drop_tag_start..drop_end];
    assert!(
        drop.contains("<picture>")
            && drop.contains("srcset=\"./zweihander-mark-purple.svg\"")
            && drop.contains("src=\"./zweihander-mark.svg\""),
        "the drop area must keep the theme-aware mark <picture>:\n{drop}"
    );
}

#[test]
fn drop_zone_has_busy_done_and_error_states() {
    let root = web_root();
    let index = read(&root.join("index.html"));
    let main = read(&root.join("src/main.ts"));
    let code = without_comments(&main);
    let style = read(&root.join("style.css"));
    let i18n = read(&root.join("src/i18n.ts"));
    let entries = parse_text_entries(&i18n);

    let drop_start = index
        .find("id=\"drop-zone\"")
        .expect("index.html must have the drop zone");
    let drop_tag_end = index[drop_start..]
        .find('>')
        .map(|i| drop_start + i + 1)
        .expect("drop-zone opening tag closes");
    let drop_end = index[drop_tag_end..]
        .find("</div>")
        .map(|i| drop_tag_end + i)
        .expect("drop-zone closes");
    let drop = &index[drop_tag_end..drop_end];
    assert!(
        drop.contains("class=\"spinner\""),
        "the drop area needs a CSS-only spinner element"
    );
    assert!(
        drop.contains("id=\"drop-state-text\""),
        "the drop area needs a text slot for the selection state"
    );
    for name in ["busy", "done", "error"] {
        assert!(
            style.contains(&format!(".drop-zone.{name}")),
            "style.css must style .drop-zone.{name}"
        );
        assert!(
            code.contains(&format!("dropZone.classList.toggle(\"{name}\"")),
            "main.ts must set the drop-zone {name} class"
        );
    }

    assert!(
        style.contains(".spinner"),
        "style.css must style the spinner"
    );
    assert!(
        style.contains("@keyframes"),
        "the spinner needs a CSS animation"
    );
    assert!(
        style.contains("@media (prefers-reduced-motion: reduce)"),
        "the spinner must honour reduced motion"
    );
    let reduce_at = style
        .find("@media (prefers-reduced-motion: reduce)")
        .expect("reduced motion media query");
    let reduce_block = &style[reduce_at..];
    assert!(
        reduce_block.contains(".spinner") && reduce_block.contains("animation: none"),
        "prefers-reduced-motion: reduce must stop the spinner animation"
    );
    let spinner_at = style.find(".spinner").expect("spinner rule");
    let spinner_block_end = style[spinner_at..]
        .find('}')
        .map(|i| spinner_at + i)
        .expect("spinner rule closes");
    let spinner_block = &style[spinner_at..spinner_block_end];
    assert!(
        !spinner_block.contains("url(") && !spinner_block.contains("background-image"),
        "the spinner must be CSS-only, without an image:\n{spinner_block}"
    );
    assert!(
        spinner_block.contains("border-radius: 50%") && spinner_block.contains("animation:"),
        "the spinner must be a rotating CSS ring:\n{spinner_block}"
    );

    let entry = |key: &str| {
        entries
            .iter()
            .find(|(k, _, _)| k == key)
            .unwrap_or_else(|| panic!("missing i18n key {key}"))
    };
    for key in ["scan.selected", "scan.done", "scan.error"] {
        let (_, en, id) = entry(key);
        assert!(!en.trim().is_empty(), "{key}: empty en");
        assert!(!id.trim().is_empty(), "{key}: empty id");
        assert!(
            code.contains(&format!("t(\"{key}\"")),
            "main.ts must render `{key}` via t()"
        );
    }
    let (_, en_selected, _) = entry("scan.selected");
    assert!(
        en_selected.contains("{name}") && en_selected.contains("{detail}"),
        "scan.selected must name the selection"
    );
    let (_, en_done, _) = entry("scan.done");
    assert!(
        en_done.contains("{name}") && en_done.contains("scanned") && en_done.contains('✓'),
        "scan.done must show the scanned selection with a check mark"
    );
    assert!(
        code.contains("formatNumber(picked.length)"),
        "the folder busy state must name the file count"
    );
    assert!(
        code.contains("formatBytes(file.size)"),
        "the zip busy state must name the archive size"
    );
    assert!(
        code.contains("folderInput.disabled = value;")
            && code.contains("zipInput.disabled = value;"),
        "the pickers must be disabled while busy and usable again afterwards"
    );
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

/// The page follows the system theme, so the drop-area mark is a `<picture>`:
/// the ink-only file for the light page, steel and purple for the dark one.
#[test]
fn brand_images_follow_the_color_scheme() {
    let index = read(&web_root().join("index.html"));
    let (dark, light) = ("zweihander-mark-purple.svg", "zweihander-mark.svg");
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
    for file in LOGO_FILES {
        assert!(
            !index.contains(file),
            "the header must not use the logo image {file}"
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

#[test]
fn a_scan_ends_in_a_done_or_error_drop_state() {
    let main = read(&web_root().join("src/main.ts"));
    let run = without_comments(function_body(&main, "runWithSession"));
    let task = run
        .find("await task(session);")
        .expect("runWithSession awaits the scan task");
    let done = run
        .find("setDropState(\"done\", selection.name);")
        .expect("a finished scan must show the done state");
    let catch = run.find("} catch (error) {").expect("catch block");
    let error = run
        .find("setDropState(\"error\", selection.name);")
        .expect("a failed scan must show the error state");
    assert!(
        task < done && done < catch && catch < error,
        "done follows the task, error is in the catch:\n{run}"
    );
}

#[test]
fn page_sends_the_context_file_and_shows_applied_context_and_suppressed() {
    let root = web_root();
    let main = read(&root.join("src/main.ts"));
    let worker = read(&root.join("src/worker.ts"));
    let protocol = read(&root.join("src/protocol.ts"));
    let types = read(&root.join("src/zwei_wasm.d.ts"));
    let index = read(&root.join("index.html"));
    let entries = parse_text_entries(&read(&root.join("src/i18n.ts")));
    let entry = |key: &str| {
        entries
            .iter()
            .find(|(k, _, _)| k == key)
            .unwrap_or_else(|| panic!("missing i18n key {key}"))
    };

    // A folder scan sends root zwei.toml through add_context when select left
    // it out, for example because .gitignore excluded it.
    assert!(main.contains("zwei.toml"), "main.ts must name zwei.toml");
    assert!(
        main.contains("!selected.files.includes(\"zwei.toml\")"),
        "main.ts must check whether select left out zwei.toml"
    );
    assert!(
        main.contains("picked.find((item) => item.path === \"zwei.toml\")"),
        "main.ts must look up the root zwei.toml in the picked folder"
    );
    assert!(
        !main.contains("\"sub/zwei.toml\""),
        "main.ts must not take sub/zwei.toml as the context file"
    );
    assert!(
        main.contains("type: \"scan-context\""),
        "main.ts must send the context file to the worker"
    );
    assert!(
        worker.contains("add_context(new Uint8Array") && worker.contains("case \"scan-context\":"),
        "worker.ts must call Scanner.add_context for scan-context"
    );
    assert!(
        protocol.contains("type: \"scan-context\"; bytes: ArrayBuffer"),
        "protocol.ts must carry the context bytes to the worker"
    );
    assert!(
        types.contains("add_context(bytes: Uint8Array): void;"),
        "zwei_wasm.d.ts must declare Scanner.add_context"
    );

    // The report shows applied_context and the suppressed count as text.
    let display = without_comments(function_body(&main, "displayReport"));
    assert!(
        display.contains("renderReportContext(report);"),
        "displayReport must render the context block:\n{display}"
    );
    let render = without_comments(function_body(&main, "renderReportContext"));
    assert!(
        render.contains("report.applied_context"),
        "renderReportContext must read applied_context:\n{render}"
    );
    assert!(
        render.contains("report.suppressed.length"),
        "renderReportContext must read the suppressed count:\n{render}"
    );
    assert!(
        render.contains("makeElement(\"li\", undefined,"),
        "applied_context values must be inserted as text nodes:\n{render}"
    );
    assert!(
        render.contains("textContent = t(\"report.suppressedCount\""),
        "the suppressed count must use an i18n string:\n{render}"
    );
    assert!(
        !main.contains("innerHTML"),
        "main.ts must never insert report values as HTML"
    );
    for id in [
        "report-context",
        "report-applied-wrap",
        "report-applied-context",
        "report-suppressed-count",
    ] {
        assert!(
            index.contains(&format!("id=\"{id}\"")),
            "index.html needs element #{id}"
        );
    }
    assert!(
        index.contains("data-i18n=\"report.appliedContext\""),
        "index.html must label applied_context via i18n"
    );

    for key in ["report.appliedContext", "report.suppressedCount"] {
        let (_, en, id) = entry(key);
        assert!(!en.trim().is_empty(), "{key}: empty en");
        assert!(!id.trim().is_empty(), "{key}: empty id");
        assert_ne!(en, id, "{key}: en and id must be translated");
    }
}

#[test]
fn page_refuses_unreadable_context_and_marks_unlistable_folders_as_directories() {
    let root = web_root();
    let main = read(&root.join("src/main.ts"));
    let worker = read(&root.join("src/worker.ts"));
    let protocol = read(&root.join("src/protocol.ts"));
    let dts = read(&root.join("src/zwei_wasm.d.ts"));

    let folder = without_comments(function_body(&main, "startFolderScan"));
    assert!(
        folder.contains("type: \"scan-context-unread\""),
        "startFolderScan must refuse the scan when the root zwei.toml is unreadable:\n{folder}"
    );
    assert!(
        folder.contains("if (contextFile.file === null) {")
            && folder.contains("contextUnread = true;"),
        "a selected or ignored zwei.toml with no File must refuse the context:\n{folder}"
    );
    assert!(
        folder.contains("if (path === \"zwei.toml\")")
            && folder.contains("if (item.path === \"zwei.toml\")"),
        "a selected zwei.toml with no readable File or a rejected read must refuse the context:\n{folder}"
    );
    assert!(
        !folder.contains("scan goes on"),
        "an unreadable zwei.toml must not continue as if it were absent:\n{folder}"
    );
    assert!(
        worker.contains("case \"scan-context-unread\":")
            && worker.contains("scanner.refuse_context(reason)"),
        "worker.ts must call Scanner.refuse_context for scan-context-unread:\n{worker}"
    );
    assert!(
        protocol.contains("type: \"scan-context-unread\"; reason: string"),
        "protocol.ts must carry scan-context-unread"
    );
    assert!(
        dts.contains("refuse_context(reason: string): void;"),
        "zwei_wasm.d.ts must declare Scanner.refuse_context"
    );

    let walk = without_comments(function_body(&main, "walkEntry"));
    assert!(
        walk.contains("out.push({ path: `${path}/`, file: null });"),
        "an unlistable dropped folder must be listed as a directory entry:\n{walk}"
    );
    let drop = without_comments(function_body(&main, "handleDrop"));
    assert!(
        drop.contains("picked.push({ path: `${normalizePath(entry.name)}/`, file: null });"),
        "a top-level unlistable dropped folder must be listed as a directory entry:\n{drop}"
    );
}

#[test]
fn page_sends_gitmodules_left_out_and_nested_repositories() {
    let root = web_root();
    let main = read(&root.join("src/main.ts"));
    let worker = read(&root.join("src/worker.ts"));
    let protocol = read(&root.join("src/protocol.ts"));
    let dts = read(&root.join("src/zwei_wasm.d.ts"));

    assert!(
        main.contains("async function readGitmodules"),
        "main.ts must read the root .gitmodules"
    );
    assert!(
        main.contains("entry.path === \".gitmodules\""),
        "main.ts must find .gitmodules at the root"
    );
    let folder_start = main
        .find("function startFolderScan")
        .expect("startFolderScan in main.ts");
    let folder_end = main[folder_start..]
        .find("function startZipScan")
        .map(|i| folder_start + i)
        .expect("startZipScan follows startFolderScan");
    let folder = &main[folder_start..folder_end];
    for needle in [
        "const gitmodules = await readGitmodules(picked);",
        "type: \"select\"",
        "gitmodules",
        "selected.nested_repos",
        "type: \"scan-nested\"",
        "selected.left_out",
        "if (item.size > MAX_FILE_BYTES)",
        "buffer: null",
        "type: \"scan-left-out\"",
        "await file.arrayBuffer()",
    ] {
        assert!(
            folder.contains(needle),
            "folder scan must send {needle}:\n{folder}"
        );
    }
    let over_branch = folder
        .find("if (item.size > MAX_FILE_BYTES)")
        .expect("over-limit branch");
    let read_file = folder[over_branch..]
        .find("await file.arrayBuffer()")
        .map(|i| over_branch + i)
        .expect("read branch");
    assert!(
        over_branch < read_file,
        "left-out files over the limit must be skipped before reading"
    );
    assert!(
        main.contains("entry.name === \".git\"")
            && main.contains("path: `${path}/`")
            && main.contains("new File([], \"\")"),
        "drag and drop must list the .git directory as `<path>/.git/`"
    );

    for needle in [
        "JSON.stringify(ignores)",
        "gitmodules",
        "parsed.nested_repos",
        "parsed.left_out",
        "scanner.add_nested_repo(path)",
        "scanner.add_left_out_file(file.path, file.size, bytes)",
        "message.gitmodules",
        "case \"scan-nested\"",
        "case \"scan-left-out\"",
    ] {
        assert!(
            worker.contains(needle),
            "worker.ts must handle {needle}:\n{worker}"
        );
    }
    for needle in [
        "gitmodules: string",
        "nested_repos: string[]",
        "left_out: ListingEntry[]",
        "export interface LeftOutScanFile",
        "type: \"scan-nested\"",
        "type: \"scan-left-out\"",
    ] {
        assert!(
            protocol.contains(needle),
            "protocol.ts must declare {needle}"
        );
    }
    assert!(
        dts.contains("gitmodules: string")
            && dts.contains("add_nested_repo(path: string)")
            && dts.contains("add_left_out_file("),
        "zwei_wasm.d.ts must declare the new wasm API:\n{dts}"
    );
    assert!(
        main.contains("unreadable: true"),
        "main.ts must mark a left-out file it could not read"
    );
    assert!(
        worker.contains("scanner.add_unreadable_file(file.path)"),
        "worker.ts must send unreadable left-out files with the fixed reason"
    );
    assert!(
        protocol.contains("unreadable?: boolean"),
        "protocol.ts must carry the unreadable flag"
    );
    assert!(
        dts.contains("add_unreadable_file(path: string)"),
        "zwei_wasm.d.ts must declare add_unreadable_file"
    );
}

#[test]
fn folder_with_only_nested_repositories_still_opens_a_report() {
    let main = read(&web_root().join("src/main.ts"));
    let folder = without_comments(function_body(&main, "startFolderScan"));
    let selected = folder
        .find("await session.wait(\"selected\")")
        .expect("startFolderScan awaits selected");
    let rest = &folder[selected..];
    assert!(
        !rest.contains("return"),
        "a folder with no selected files still finishes the scan and shows the report:\n{rest}"
    );
    assert!(
        folder.contains("if (selected.files.length === 0)"),
        "startFolderScan must still handle an empty selection:\n{folder}"
    );
    let guard = folder
        .find("if (selected.files.length === 0)")
        .expect("empty selection guard");
    let by_path = folder
        .find("const byPath = new Map<string, File>();")
        .expect("byPath built after the guard");
    assert!(guard < by_path);
    assert!(
        !folder[guard..by_path].contains("return"),
        "the empty-selection branch must not return early:\n{folder}"
    );
    for needle in [
        "type: \"scan-begin\"",
        "type: \"scan-nested\"",
        "type: \"scan-left-out\"",
        "type: \"scan-finish\"",
        "displayReport(",
    ] {
        let pos = folder
            .find(needle)
            .unwrap_or_else(|| panic!("startFolderScan must still send {needle}:\n{folder}"));
        assert!(
            pos > by_path,
            "startFolderScan must send {needle} even when no file is selected:\n{folder}"
        );
    }
}

#[test]
fn page_reads_large_files_in_slices_and_shows_report_coverage() {
    let root = web_root();
    let main = read(&root.join("src/main.ts"));
    let worker = read(&root.join("src/worker.ts"));
    let protocol = read(&root.join("src/protocol.ts"));
    let dts = read(&root.join("src/zwei_wasm.d.ts"));
    let index = read(&root.join("index.html"));
    let i18n = read(&root.join("src/i18n.ts"));

    // Large files are read through slice, never whole.
    assert!(
        main.contains("const BINARY_SNIFF_BYTES = 8 * 1024;"),
        "main.ts must read 8 KiB for the binary sniff"
    );
    assert!(
        main.contains("file.slice(0, BINARY_SNIFF_BYTES)"),
        "main.ts must send only the first 8 KiB of a too_large file"
    );
    let folder = without_comments(function_body(&main, "startFolderScan"));
    assert!(
        folder.contains("selected.too_large") && folder.contains("type: \"scan-large\""),
        "startFolderScan must send too_large heads:\n{folder}"
    );
    assert!(
        folder.contains("type: \"scan-unread\"") && folder.contains("catch"),
        "a rejected read must become scan-unread and the scan must go on:\n{folder}"
    );
    assert!(
        folder.contains("type: \"scan-depth-limit\""),
        "startFolderScan must send the depth limit:\n{folder}"
    );
    assert!(
        folder.contains("if (selected.git_root)") && folder.contains("type: \"scan-git-root\""),
        "startFolderScan must send that the root is a git repo:\n{folder}"
    );
    assert!(
        !folder.contains("Promise.all("),
        "one unreadable file must not reject the whole batch:\n{folder}"
    );

    // Drop handles an unreadable file and an unlistable folder by its path.
    let walk = without_comments(function_body(&main, "walkEntry"));
    assert!(
        walk.contains("file: null"),
        "walkEntry must list an unreadable file as null:\n{walk}"
    );
    let drop = without_comments(function_body(&main, "handleDrop"));
    assert!(
        drop.contains("file: null") && drop.contains("normalizePath(entry.name)"),
        "handleDrop must list an unreadable file or folder by its own path:\n{drop}"
    );

    // Worker uses the new Scanner methods and computes coverage from the Report.
    for needle in [
        "scanner.add_large_file(file.path",
        "scanner.add_unread_file(path)",
        "scanner.set_depth_limit()",
        "scanner.set_git_root()",
        "scanner.add_unreadable_file(file.path)",
        "scanner.add_left_out_file(file.path, file.size, bytes)",
        "coverage(report, lang)",
        "case \"scan-large\"",
        "case \"scan-unread\"",
        "case \"scan-depth-limit\"",
        "case \"scan-git-root\"",
    ] {
        assert!(worker.contains(needle), "worker.ts must contain {needle}");
    }
    assert!(
        !worker.contains(".skipped()"),
        "worker.ts must not read a skipped counter"
    );

    // Protocol and declarations carry the new API and no Skipped type.
    for needle in [
        "too_large: ListingEntry[]",
        "depth_limit: boolean",
        "git_root: boolean",
        "type: \"scan-large\"",
        "type: \"scan-unread\"",
        "type: \"scan-depth-limit\"",
        "type: \"scan-git-root\"",
        "export interface CoverageInfo",
        "coverage: CoverageInfo",
    ] {
        assert!(
            protocol.contains(needle),
            "protocol.ts must declare {needle}"
        );
    }
    for needle in [
        "add_large_file(path: string, head: Uint8Array): void;",
        "add_unread_file(path: string): void;",
        "set_depth_limit(): void;",
        "set_git_root(): void;",
        "export function coverage(report_json: string, lang: string): string;",
    ] {
        assert!(dts.contains(needle), "zwei_wasm.d.ts must declare {needle}");
    }
    assert!(
        !dts.contains("skipped()"),
        "zwei_wasm.d.ts must drop skipped()"
    );

    // The page shows coverage text and missed paths near the Report header.
    for id in [
        "report-coverage",
        "report-coverage-text",
        "report-missed-wrap",
        "report-missed",
    ] {
        assert!(
            index.contains(&format!("id=\"{id}\"")),
            "index.html needs element #{id}"
        );
    }
    assert!(
        index.contains("data-i18n=\"report.notChecked\""),
        "index.html must label the missed list via i18n"
    );
    let render = without_comments(function_body(&main, "renderCoverage"));
    assert!(
        render.contains("isToolSource(source)"),
        "coverage must be hidden for tool reports:\n{render}"
    );
    assert!(
        render.contains("info.text") && render.contains("missed.path"),
        "renderCoverage must show text and missed paths:\n{render}"
    );
    assert!(
        render.contains("textContent") && !render.contains("innerHTML"),
        "missed paths must be inserted with textContent only:\n{render}"
    );
    let display = without_comments(function_body(&main, "displayReport"));
    assert!(
        display.contains("renderCoverage(coverageInfo, source)"),
        "displayReport must render coverage:\n{display}"
    );
    let set_lang = without_comments(function_body(&main, "setLang"));
    assert!(
        set_lang.contains("reportCoverage(relabeled, currentLang)"),
        "a language change must recompute coverage wording:\n{set_lang}"
    );

    // No skipped counter is left in the page.
    for (name, text) in [
        ("main.ts", &main),
        ("protocol.ts", &protocol),
        ("worker.ts", &worker),
        ("i18n.ts", &i18n),
    ] {
        for forbidden in [
            "addSkipped",
            "zeroSkipped",
            "meta.skipped",
            "interface Skipped",
            "skipped: Skipped",
            "report.skipped",
            "selected.skipped",
        ] {
            assert!(
                !text.contains(forbidden),
                "{name} must not contain `{forbidden}`"
            );
        }
    }
    let key = "report.notChecked";
    let entries = parse_text_entries(&i18n);
    let (_, en, id) = entries
        .iter()
        .find(|(k, _, _)| k == key)
        .map(|(k, en, id)| (k, en, id))
        .unwrap_or_else(|| panic!("missing i18n key {key}"));
    assert!(!en.trim().is_empty() && !id.trim().is_empty());
    assert_ne!(en, id);
}
