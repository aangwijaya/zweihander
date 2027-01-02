//! Secrets in the JavaScript a site sends, its source maps, and BaaS project
//! URLs found in the bundle.

use std::collections::{BTreeSet, HashMap, HashSet};

use zwei_code::rules::{Rule as CodeRule, embedded_rules};
use zwei_code::secrets::scan_text;
use zwei_core::fingerprint;
use zwei_core::{Area, Category, Confidence, Exposure, Finding, Severity};

use crate::client::{Body, Client, Redirect, RequestError};
use crate::scan::{Ctx, LOCAL_ASSUMPTION, Rule, RuleDef};
use crate::scope::Origin;

const MAX_FILES: usize = 40;
const PIECE: usize = 64 * 1024;
const OVERLAP: usize = 8 * 1024;
const START_LIMIT_MAP: usize = 64 * 1024;

static BUNDLE_SECRETS: RuleDef = RuleDef {
    id: "bundle.secrets",
    category: Category::Secrets,
    severity: Severity::High,
    exposure: Exposure::Internet,
    cwe: &["CWE-798"],
    owasp: &["A07:2021"],
    title: ("Secrets in the browser bundle", "Secret di bundle browser"),
    description: (
        "The JavaScript that a site sends to visitors can hold tokens, keys, and other secrets.",
        "JavaScript yang dikirim situs ke pengunjung bisa berisi token, kunci, dan secret lain.",
    ),
    remediation: (
        "Remove secrets from client code, rotate any value that shipped, and keep credentials server-side.",
        "Keluarkan secret dari kode client, ganti nilai yang sudah terkirim, dan simpan kredensial di sisi server.",
    ),
};

static SOURCE_MAP: RuleDef = RuleDef {
    id: "exposed.source_map",
    category: Category::ExposedFiles,
    severity: Severity::Low,
    exposure: Exposure::Internet,
    cwe: &["CWE-540"],
    owasp: &["A05:2021"],
    title: ("Source map is public", "Source map terbuka"),
    description: (
        "A source map for the JavaScript is readable from the internet, showing file names and structure.",
        "Source map untuk JavaScript bisa dibaca dari internet, menunjukkan nama file dan strukturnya.",
    ),
    remediation: (
        "Do not publish source maps in production or block them at the reverse proxy.",
        "Jangan sajikan source map di produksi atau blokir di reverse proxy.",
    ),
};

static GOOGLE_API_KEY: RuleDef = RuleDef {
    id: "bundle.google_api_key",
    category: Category::Secrets,
    severity: Severity::Info,
    exposure: Exposure::Internet,
    cwe: &["CWE-798"],
    owasp: &["A07:2021"],
    title: (
        "Google API key is in the browser bundle",
        "Kunci API Google ada di bundle browser",
    ),
    description: (
        "Firebase and Maps need a Google API key in the browser. An unrestricted key can be used from any site.",
        "Firebase dan Maps membutuhkan kunci API Google di browser. Kunci tanpa batas bisa dipakai dari situs mana pun.",
    ),
    remediation: (
        "Restrict the key to the allowed APIs and websites (HTTP referrers) in the Google Cloud console, or use a server-side proxy.",
        "Batasi kunci ke API dan situs yang diizinkan (HTTP referrer) di konsol Google Cloud, atau pakai proxy di sisi server.",
    ),
};

static BUNDLE_JWT: RuleDef = RuleDef {
    id: "bundle.jwt",
    category: Category::Secrets,
    severity: Severity::High,
    exposure: Exposure::Internet,
    cwe: &["CWE-798"],
    owasp: &["A07:2021"],
    title: (
        "JSON Web Token is in the browser bundle",
        "JSON Web Token ada di bundle browser",
    ),
    description: (
        "A JSON Web Token in client code grants whatever access the token holds, and its signature was not checked.",
        "JSON Web Token di kode client memberi akses sesuai isi token, dan tanda tangannya tidak diperiksa.",
    ),
    remediation: (
        "Rotate or revoke the token at its issuer and keep it on the server.",
        "Rotasi atau cabut token di penerbitnya dan simpan hanya di server.",
    ),
};

static SUPABASE_ANON: RuleDef = RuleDef {
    id: "baas.supabase_anon_key",
    category: Category::Baas,
    severity: Severity::Info,
    exposure: Exposure::Internet,
    cwe: &["CWE-200"],
    owasp: &["A02:2021"],
    title: ("Supabase anon key is public", "Kunci anon Supabase publik"),
    description: (
        "The Supabase anon key is meant for the browser; Row Level Security is what protects the data.",
        "Kunci anon Supabase memang untuk browser; Row Level Security yang melindungi datanya.",
    ),
    remediation: (
        "Enable Row Level Security on every table with restrictive policies, and never put the service_role key in the browser.",
        "Aktifkan Row Level Security di setiap tabel dengan policy ketat, dan jangan pernah menaruh kunci service_role di browser.",
    ),
};

static SUPABASE_SERVICE_ROLE: RuleDef = RuleDef {
    id: "baas.supabase_service_role",
    category: Category::Baas,
    severity: Severity::Critical,
    exposure: Exposure::Internet,
    cwe: &["CWE-798"],
    owasp: &["A07:2021"],
    title: (
        "Supabase service_role key is in the browser bundle",
        "Kunci service_role Supabase ada di bundle browser",
    ),
    description: (
        "The service_role key bypasses Row Level Security and gives full access to the database.",
        "Kunci service_role melewati Row Level Security dan memberi akses penuh ke database.",
    ),
    remediation: (
        "Rotate the key in the Supabase dashboard, keep it server-side only, and remove it from client code.",
        "Rotasi kunci di dashboard Supabase, simpan hanya di server, dan keluarkan dari kode client.",
    ),
};

static SUPABASE_PROJECT: RuleDef = RuleDef {
    id: "baas.supabase_project",
    category: Category::Baas,
    severity: Severity::Info,
    exposure: Exposure::Internet,
    cwe: &["CWE-200"],
    owasp: &["A02:2021"],
    title: (
        "Supabase project URL is public",
        "URL proyek Supabase publik",
    ),
    description: (
        "The Supabase project URL is in the browser bundle. It is normal in a browser; the key and Row Level Security decide who can read data.",
        "URL proyek Supabase ada di bundle browser. Ini wajar di browser; kunci dan Row Level Security yang menentukan siapa yang bisa membaca data.",
    ),
    remediation: (
        "Keep Row Level Security enabled and use only the anon key in the browser.",
        "Biarkan Row Level Security aktif dan pakai hanya kunci anon di browser.",
    ),
};

static FIREBASE_PROJECT: RuleDef = RuleDef {
    id: "baas.firebase_project",
    category: Category::Baas,
    severity: Severity::Info,
    exposure: Exposure::Internet,
    cwe: &["CWE-200"],
    owasp: &["A02:2021"],
    title: (
        "Firebase project URL is public",
        "URL proyek Firebase publik",
    ),
    description: (
        "The Firebase project URL is in the browser bundle. It is normal in a browser; security rules decide who can read data.",
        "URL proyek Firebase ada di bundle browser. Ini wajar di browser; security rules yang menentukan siapa yang bisa membaca data.",
    ),
    remediation: (
        "Keep Firebase security rules restrictive and do not allow public read or write.",
        "Biarkan security rules Firebase ketat dan jangan izinkan baca atau tulis publik.",
    ),
};

pub fn rules() -> Vec<Rule> {
    vec![Rule {
        def: &BUNDLE_SECRETS,
        run,
    }]
}

#[derive(Clone)]
struct PendingFile {
    origin: Origin,
    path: String,
    display: String,
    depth: u8,
}

struct Source {
    origin: Origin,
    display_path: String,
    base_origin: Origin,
    base_path: String,
    text: String,
    depth: u8,
}

impl Source {
    fn url_without_query(&self) -> String {
        format!("{}{}", self.origin, self.display_path)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BucketKind {
    Secret,
    Project,
}

struct Bucket {
    kind: BucketKind,
    rule_id: String,
    fingerprint: String,
    category: Category,
    severity: Severity,
    confidence: Confidence,
    exposure: Exposure,
    title: String,
    description: String,
    remediation: String,
    evidence: Vec<String>,
    cwe: Vec<String>,
    owasp: Vec<String>,
    cvss: Option<String>,
    service: Option<String>,
    files: Vec<String>,
    web_host: String,
    web_path: String,
}

enum RootError {
    Request(RequestError),
    Skipped(String, String),
}

struct Run<'a, 'ctx> {
    ctx: &'a Ctx<'ctx>,
    target: &'a Client,
    code_rules: Vec<CodeRule>,
    file_name: String,
    seen_files: HashSet<String>,
    file_count: usize,
    seen_maps: HashSet<String>,
    skipped_hosts: BTreeSet<String>,
    skipped_paths: Vec<String>,
    map_refs: Vec<PendingFile>,
    buckets: Vec<Bucket>,
    bucket_index: HashMap<String, usize>,
    map_findings: Vec<Finding>,
    stopped: bool,
}

impl<'a, 'ctx> Run<'a, 'ctx> {
    fn new(ctx: &'a Ctx<'ctx>, target: &'a Client, code_rules: Vec<CodeRule>) -> Run<'a, 'ctx> {
        Run {
            ctx,
            target,
            code_rules,
            file_name: format!("{}/js", target.origin().authority()),
            seen_files: HashSet::new(),
            file_count: 0,
            seen_maps: HashSet::new(),
            skipped_hosts: BTreeSet::new(),
            skipped_paths: Vec::new(),
            map_refs: Vec::new(),
            buckets: Vec::new(),
            bucket_index: HashMap::new(),
            map_findings: Vec::new(),
            stopped: false,
        }
    }

    fn client_for_origin(&self, origin: &Origin) -> Option<&'ctx Client> {
        self.ctx.clients.iter().find(|c| c.origin() == origin)
    }

    fn queue_file(
        &mut self,
        origin: Origin,
        path: String,
        depth: u8,
        pending: &mut Vec<PendingFile>,
    ) {
        let display = display_path(&path);
        let key = format!("{origin}|{display}");
        if !self.seen_files.insert(key) {
            return;
        }
        if self.client_for_origin(&origin).is_none() {
            self.skipped_hosts.insert(origin.host().to_string());
            return;
        }
        if self.file_count >= MAX_FILES {
            self.skipped_paths
                .push(format!("{display}: over the limit of {MAX_FILES} files"));
            return;
        }
        self.file_count += 1;
        pending.push(PendingFile {
            origin,
            path,
            display,
            depth,
        });
    }

    fn queue_map(&mut self, origin: Origin, path: String) {
        let display = display_path(&path);
        let key = format!("{origin}|{display}");
        if !self.seen_maps.insert(key) {
            return;
        }
        if self.client_for_origin(&origin).is_none() {
            self.skipped_hosts.insert(origin.host().to_string());
            return;
        }
        self.map_refs.push(PendingFile {
            origin,
            path,
            display,
            depth: 0,
        });
    }

    fn process_files(&mut self, files: Vec<PendingFile>, follow_imports: bool) -> Vec<PendingFile> {
        let mut next = Vec::new();
        for file in files {
            if self.stopped {
                break;
            }
            self.process_file(file, follow_imports, &mut next);
        }
        next
    }

    fn process_file(
        &mut self,
        file: PendingFile,
        follow_imports: bool,
        next: &mut Vec<PendingFile>,
    ) {
        let Some(client) = self.client_for_origin(&file.origin) else {
            return;
        };
        let answer = match client.get(&file.path) {
            Ok(answer) => answer,
            Err(error) => {
                if matches!(error, RequestError::Stopped(_) | RequestError::RequestCap) {
                    self.stopped = true;
                }
                return;
            }
        };
        if answer.status != 200 {
            return;
        }
        match answer.body {
            Body::Unreadable => {
                self.skipped_paths.push(format!(
                    "{}: the answer is compressed and was not read",
                    file.display
                ));
            }
            Body::Read { bytes, cut } => {
                if cut {
                    self.skipped_paths.push(format!(
                        "{}: the answer was cut at the size limit",
                        file.display
                    ));
                    return;
                }
                let source = Source {
                    origin: file.origin.clone(),
                    display_path: file.display.clone(),
                    base_origin: file.origin,
                    base_path: file.path,
                    text: String::from_utf8_lossy(&bytes).into_owned(),
                    depth: file.depth,
                };
                self.process_source(&source, follow_imports, next);
            }
        }
    }

    fn process_source(
        &mut self,
        source: &Source,
        follow_imports: bool,
        next: &mut Vec<PendingFile>,
    ) {
        for (kind, host) in project_urls(&source.text) {
            self.project_finding(kind, &host, source);
        }
        if let Some(map) = source_mapping_url(&source.text)
            && !map.trim().to_ascii_lowercase().starts_with("data:")
            && let Some((origin, path)) = resolve_url(&source.base_origin, &source.base_path, &map)
        {
            self.queue_map(origin, path);
        }
        if follow_imports && source.depth == 0 {
            for spec in literal_imports(&source.text) {
                if let Some((origin, path)) =
                    resolve_url(&source.base_origin, &source.base_path, &spec)
                {
                    self.queue_file(origin, path, 1, next);
                }
            }
        }
        self.scan_pieces(source);
    }

    fn scan_pieces(&mut self, source: &Source) {
        let text = source.text.as_str();
        let len = text.len();
        if len == 0 {
            return;
        }
        let mut start = 0usize;
        while start < len {
            let mut end = (start + PIECE).min(len);
            while end > start && !text.is_char_boundary(end) {
                end -= 1;
            }
            if end >= len {
                end = len;
            } else {
                let low = end.saturating_sub(OVERLAP).max(start + 1);
                let mut cut = None;
                let mut pos = end;
                while pos > low {
                    pos -= 1;
                    if !text.is_char_boundary(pos) {
                        continue;
                    }
                    let ch = text[pos..].chars().next().expect("a character");
                    if matches!(ch, ';' | ',' | '{' | '}' | '(' | ')' | ' ') {
                        cut = Some(pos + ch.len_utf8());
                        break;
                    }
                }
                if let Some(c) = cut {
                    end = c;
                }
            }
            let next_start = if end >= len {
                len
            } else {
                let mut n = end.saturating_sub(OVERLAP);
                while n > start && !text.is_char_boundary(n) {
                    n -= 1;
                }
                if n <= start { start + 1 } else { n }
            };
            let owned = next_start.saturating_sub(start);
            let piece = &text[start..end];
            let hits = scan_text(&self.code_rules, &self.file_name, piece, self.ctx.lang);
            for matched in hits {
                let Some(location) = matched.location.as_ref() else {
                    continue;
                };
                let Some(offset) = offset_of(piece, location.line, location.column) else {
                    continue;
                };
                if offset >= owned {
                    continue;
                }
                self.secret_finding(source, piece, offset, matched);
            }
            if end >= len {
                break;
            }
            start = next_start;
        }
    }

    fn secret_finding(&mut self, source: &Source, piece: &str, offset: usize, matched: Finding) {
        let Some(classified) = self.classify(&matched, piece, offset) else {
            return;
        };
        let url = source.url_without_query();
        let fingerprint = matched.fingerprint.clone();
        if let Some(&index) = self.bucket_index.get(&fingerprint) {
            let bucket = &mut self.buckets[index];
            if !bucket.files.contains(&url) {
                bucket.files.push(url);
            }
            return;
        }
        let index = self.buckets.len();
        self.bucket_index.insert(fingerprint.clone(), index);
        self.buckets.push(Bucket {
            kind: BucketKind::Secret,
            rule_id: classified.id,
            fingerprint,
            category: classified.category,
            severity: classified.severity,
            confidence: classified.confidence,
            exposure: matched.exposure,
            title: classified.title,
            description: classified.description,
            remediation: classified.remediation,
            evidence: matched.evidence,
            cwe: matched.cwe,
            owasp: matched.owasp,
            cvss: matched.cvss,
            service: matched.service,
            files: vec![url],
            web_host: self.target.origin().authority(),
            web_path: source.display_path.clone(),
        });
    }

    fn classify(&self, matched: &Finding, piece: &str, offset: usize) -> Option<Classified> {
        let id = matched.rule_id.as_str();
        let same = |id: String,
                    category: Category,
                    severity: Severity,
                    confidence: Confidence,
                    title: String,
                    description: String,
                    remediation: String| {
            Some(Classified {
                id,
                category,
                severity,
                confidence,
                title,
                description,
                remediation,
            })
        };
        match id {
            "secrets.gcp_api_key" => same(
                GOOGLE_API_KEY.id.to_string(),
                GOOGLE_API_KEY.category,
                GOOGLE_API_KEY.severity,
                matched.confidence,
                self.ctx.text(GOOGLE_API_KEY.title).to_string(),
                self.ctx.text(GOOGLE_API_KEY.description).to_string(),
                self.ctx.text(GOOGLE_API_KEY.remediation).to_string(),
            ),
            "secrets.generic_api_key" => same(
                "bundle.generic_api_key".to_string(),
                matched.category,
                Severity::Medium,
                Confidence::Low,
                matched.title.clone(),
                matched.description.clone(),
                matched.remediation.clone(),
            ),
            "secrets.jwt" => {
                let role = piece
                    .get(offset..)
                    .and_then(|rest| extract_jwt(rest))
                    .map(jwt_role)
                    .unwrap_or(JwtRole::Other);
                match role {
                    JwtRole::Anon => same(
                        SUPABASE_ANON.id.to_string(),
                        SUPABASE_ANON.category,
                        SUPABASE_ANON.severity,
                        matched.confidence,
                        self.ctx.text(SUPABASE_ANON.title).to_string(),
                        self.ctx.text(SUPABASE_ANON.description).to_string(),
                        self.ctx.text(SUPABASE_ANON.remediation).to_string(),
                    ),
                    JwtRole::ServiceRole => same(
                        SUPABASE_SERVICE_ROLE.id.to_string(),
                        SUPABASE_SERVICE_ROLE.category,
                        SUPABASE_SERVICE_ROLE.severity,
                        matched.confidence,
                        self.ctx.text(SUPABASE_SERVICE_ROLE.title).to_string(),
                        self.ctx.text(SUPABASE_SERVICE_ROLE.description).to_string(),
                        self.ctx.text(SUPABASE_SERVICE_ROLE.remediation).to_string(),
                    ),
                    JwtRole::Other => same(
                        BUNDLE_JWT.id.to_string(),
                        BUNDLE_JWT.category,
                        BUNDLE_JWT.severity,
                        matched.confidence,
                        self.ctx.text(BUNDLE_JWT.title).to_string(),
                        self.ctx.text(BUNDLE_JWT.description).to_string(),
                        self.ctx.text(BUNDLE_JWT.remediation).to_string(),
                    ),
                }
            }
            "client_exposure.public_env_secret" => same(
                "bundle.public_env_secret".to_string(),
                matched.category,
                matched.severity,
                matched.confidence,
                matched.title.clone(),
                matched.description.clone(),
                matched.remediation.clone(),
            ),
            other if other.starts_with("secrets.") => same(
                format!("bundle.{}", &other["secrets.".len()..]),
                matched.category,
                matched.severity,
                matched.confidence,
                matched.title.clone(),
                matched.description.clone(),
                matched.remediation.clone(),
            ),
            _ => None,
        }
    }

    fn project_finding(&mut self, kind: &'static str, host: &str, source: &Source) {
        let def = match kind {
            "supabase" => &SUPABASE_PROJECT,
            "firebase" => &FIREBASE_PROJECT,
            _ => return,
        };
        let fingerprint = fingerprint::web(def.id, host, "/");
        let url = source.url_without_query();
        if let Some(&index) = self.bucket_index.get(&fingerprint) {
            let bucket = &mut self.buckets[index];
            if !bucket.files.contains(&url) {
                bucket.files.push(url);
            }
            return;
        }
        let index = self.buckets.len();
        self.bucket_index.insert(fingerprint.clone(), index);
        self.buckets.push(Bucket {
            kind: BucketKind::Project,
            rule_id: def.id.to_string(),
            fingerprint,
            category: def.category,
            severity: def.severity,
            confidence: Confidence::High,
            exposure: def.exposure,
            title: self.ctx.text(def.title).to_string(),
            description: self.ctx.text(def.description).to_string(),
            remediation: self.ctx.text(def.remediation).to_string(),
            evidence: vec![format!("url: https://{host}")],
            cwe: def.cwe.iter().map(|c| (*c).to_string()).collect(),
            owasp: def.owasp.iter().map(|o| (*o).to_string()).collect(),
            cvss: None,
            service: None,
            files: vec![url],
            web_host: host.to_string(),
            web_path: "/".to_string(),
        });
    }

    fn process_maps(&mut self) {
        let maps = std::mem::take(&mut self.map_refs);
        for map in maps {
            if self.stopped {
                break;
            }
            let Some(client) = self.client_for_origin(&map.origin) else {
                continue;
            };
            let answer = match client.get_start(&map.path, START_LIMIT_MAP) {
                Ok(answer) => answer,
                Err(error) => {
                    if matches!(error, RequestError::Stopped(_) | RequestError::RequestCap) {
                        self.stopped = true;
                    }
                    continue;
                }
            };
            if answer.status != 200 {
                continue;
            }
            let (bytes, cut) = match answer.body {
                Body::Unreadable => {
                    self.skipped_paths.push(format!(
                        "{}: the answer is compressed and was not read",
                        map.display
                    ));
                    continue;
                }
                Body::Read { bytes, cut } => (bytes, cut),
            };
            let Some(has_code) = source_map_proof(&bytes, cut) else {
                continue;
            };
            let (severity, proof) = if has_code {
                (Severity::Medium, "source map with sourcesContent")
            } else {
                (Severity::Low, "source map with sources and mappings")
            };
            let finding = SOURCE_MAP
                .finding(self.ctx, client, Some(severity), &map.display)
                .evidence(&format!("path: {}", map.display))
                .evidence("status: 200")
                .evidence(&format!("proof: {proof}"))
                .fail();
            self.map_findings.push(finding);
        }
    }

    fn finish_bucket(&self, bucket: Bucket) -> Finding {
        let mut builder = Finding::new(
            &bucket.rule_id,
            Area::Web,
            bucket.category,
            bucket.severity,
            bucket.exposure,
            &bucket.title,
        )
        .confidence(bucket.confidence)
        .describe(&bucket.description)
        .fix(&bucket.remediation)
        .web(&bucket.web_host, &bucket.web_path);
        if let Some(cvss) = &bucket.cvss {
            builder = builder.cvss(cvss);
        }
        for cwe in &bucket.cwe {
            builder = builder.cwe(cwe);
        }
        for owasp in &bucket.owasp {
            builder = builder.owasp(owasp);
        }
        if let Some(service) = &bucket.service {
            builder = builder.service(service);
        }
        for line in &bucket.evidence {
            builder = builder.evidence(line);
        }
        for file in &bucket.files {
            builder = match bucket.kind {
                BucketKind::Secret => builder.evidence(&format!("url: {file}")),
                BucketKind::Project => builder.evidence(&format!("source: {file}")),
            };
        }
        if self.target.is_local() {
            builder = builder.assume(self.ctx.text(LOCAL_ASSUMPTION));
        }
        let mut finding = builder.fail();
        finding.fingerprint = bucket.fingerprint;
        finding
    }
}

struct Classified {
    id: String,
    category: Category,
    severity: Severity,
    confidence: Confidence,
    title: String,
    description: String,
    remediation: String,
}

fn run(ctx: &Ctx<'_>, client: &Client) -> Vec<Finding> {
    let rules: Vec<CodeRule> = match embedded_rules() {
        Ok(all) => all
            .into_iter()
            .filter(|rule| {
                rule.id.starts_with("secrets.") || rule.id == "client_exposure.public_env_secret"
            })
            .collect(),
        Err(_) => {
            return vec![
                BUNDLE_SECRETS
                    .finding(ctx, client, None, "/")
                    .skipped("cannot load the embedded Rules"),
            ];
        }
    };
    let (doc_path, page) = match fetch_root(client) {
        Ok(found) => found,
        Err(RootError::Request(error)) => {
            return vec![BUNDLE_SECRETS.unanswered(ctx, client, "/", &error)];
        }
        Err(RootError::Skipped(reason, path)) => {
            return vec![
                BUNDLE_SECRETS
                    .finding(ctx, client, None, &path)
                    .skipped(&reason),
            ];
        }
    };
    let html = String::from_utf8_lossy(&page);
    let parsed = parse_html(&html);
    let (base_origin, base_path) = match parsed.base_href.as_deref() {
        Some(href) => resolve_url(client.origin(), &doc_path, href)
            .unwrap_or_else(|| (client.origin().clone(), doc_path.clone())),
        None => (client.origin().clone(), doc_path.clone()),
    };
    let doc_display = display_path(&doc_path);

    let mut run = Run::new(ctx, client, rules);
    let mut initial = Vec::new();
    for reference in parsed.references {
        if let Some((origin, path)) = resolve_url(&base_origin, &base_path, &reference) {
            run.queue_file(origin, path, 0, &mut initial);
        }
    }
    let mut imports = Vec::new();
    for inline in parsed.inline_scripts {
        let source = Source {
            origin: client.origin().clone(),
            display_path: doc_display.clone(),
            base_origin: base_origin.clone(),
            base_path: base_path.clone(),
            text: inline,
            depth: 0,
        };
        run.process_source(&source, true, &mut imports);
    }
    let discovered = run.process_files(initial, true);
    imports.extend(discovered);
    let _ = run.process_files(imports, false);
    run.process_maps();

    let buckets = std::mem::take(&mut run.buckets);
    let mut findings: Vec<Finding> = buckets
        .into_iter()
        .map(|bucket| run.finish_bucket(bucket))
        .collect();
    findings.extend(std::mem::take(&mut run.map_findings));
    if !run.skipped_hosts.is_empty() || !run.skipped_paths.is_empty() {
        let mut skipped = BUNDLE_SECRETS
            .finding(ctx, client, None, &doc_display)
            .skipped("some files were not scanned");
        for host in &run.skipped_hosts {
            skipped.evidence.push(format!("host: {host}"));
        }
        for line in &run.skipped_paths {
            skipped.evidence.push(line.clone());
        }
        findings.push(skipped);
    }
    if findings.is_empty() {
        findings.push(BUNDLE_SECRETS.finding(ctx, client, None, "/").pass());
    }
    findings
}

fn fetch_root(client: &Client) -> Result<(String, Vec<u8>), RootError> {
    let origin = client.origin();
    let mut path = "/".to_string();
    for attempt in 0..2 {
        let answer = client.get(&path).map_err(RootError::Request)?;
        if (300..400).contains(&answer.status) {
            if attempt == 0
                && matches!(answer.redirect, Some(Redirect::SameOrigin))
                && let Some(location) = answer.header("location").next()
                && let Some((new_origin, new_path)) = resolve_url(origin, &path, location)
                && new_origin == *origin
            {
                path = new_path;
                continue;
            }
            let shown = display_path(&path);
            return Err(RootError::Skipped(
                format!("{origin}{shown}: status {}", answer.status),
                shown,
            ));
        }
        if answer.status != 200 {
            let shown = display_path(&path);
            return Err(RootError::Skipped(
                format!("{origin}{shown}: status {}", answer.status),
                shown,
            ));
        }
        match answer.body {
            Body::Unreadable => {
                let shown = display_path(&path);
                return Err(RootError::Skipped(
                    format!("{origin}{shown}: the answer is compressed and was not read"),
                    shown,
                ));
            }
            Body::Read { bytes, .. } => return Ok((path, bytes)),
        }
    }
    let shown = display_path(&path);
    Err(RootError::Skipped(
        format!("{origin}{shown}: too many redirects"),
        shown,
    ))
}

struct ParsedHtml {
    base_href: Option<String>,
    inline_scripts: Vec<String>,
    references: Vec<String>,
}

fn parse_html(html: &str) -> ParsedHtml {
    let base_href = find_base_href(html);
    let mut inline_scripts = Vec::new();
    let mut references = Vec::new();
    let bytes = html.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i < len {
        if bytes[i] == b'<' {
            if html[i..].starts_with("<!--") {
                if let Some(end) = html[i + 4..].find("-->") {
                    i += 4 + end + 3;
                } else {
                    break;
                }
                continue;
            }
            let Some(tag_end) = find_tag_end(html, i) else {
                break;
            };
            let inside = &html[i + 1..tag_end];
            if inside.starts_with('/') || inside.starts_with('!') || inside.starts_with('?') {
                i = tag_end + 1;
                continue;
            }
            let mut split = inside.splitn(2, char::is_whitespace);
            let name = split.next().unwrap_or_default().to_ascii_lowercase();
            let attrs = parse_attrs(split.next().unwrap_or_default());
            match name.as_str() {
                "script" => {
                    let src = attr(&attrs, "src");
                    let content_start = tag_end + 1;
                    let close = find_close_tag(html, content_start, "script");
                    let content_end = close.map(|(start, _)| start).unwrap_or(len);
                    if let Some(src) = src {
                        references.push(src.to_string());
                    } else {
                        inline_scripts.push(html[content_start..content_end].to_string());
                    }
                    i = close.map(|(_, end)| end + 1).unwrap_or(len);
                }
                "link" => {
                    let rel = attr(&attrs, "rel").unwrap_or_default();
                    let as_value = attr(&attrs, "as").unwrap_or_default();
                    let rels: BTreeSet<String> = rel
                        .split_whitespace()
                        .map(|r| r.to_ascii_lowercase())
                        .collect();
                    let preload_script = rels.contains("modulepreload")
                        || (rels.contains("preload") && as_value.eq_ignore_ascii_case("script"));
                    if preload_script && let Some(href) = attr(&attrs, "href") {
                        references.push(href.to_string());
                    }
                    i = tag_end + 1;
                }
                _ => {
                    i = tag_end + 1;
                }
            }
        } else {
            i += 1;
        }
    }
    ParsedHtml {
        base_href,
        inline_scripts,
        references,
    }
}

fn find_base_href(html: &str) -> Option<String> {
    let bytes = html.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if html[i..].starts_with("<!--") {
                let end = html[i + 4..].find("-->")?;
                i += 4 + end + 3;
                continue;
            }
            let tag_end = find_tag_end(html, i)?;
            let inside = &html[i + 1..tag_end];
            let mut split = inside.splitn(2, char::is_whitespace);
            let name = split.next().unwrap_or_default().to_ascii_lowercase();
            if name == "base" {
                let attrs = parse_attrs(split.next().unwrap_or_default());
                if let Some(href) = attr(&attrs, "href") {
                    return Some(href.to_string());
                }
            }
            i = tag_end + 1;
        } else {
            i += 1;
        }
    }
    None
}

fn find_tag_end(html: &str, start: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = start + 1;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'\'' || b == b'"' {
                    quote = Some(b);
                } else if b == b'>' {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

fn find_close_tag(html: &str, start: usize, name: &str) -> Option<(usize, usize)> {
    let needle = format!("</{name}");
    let needle = needle.as_bytes();
    let bytes = html.as_bytes();
    let mut i = start;
    while i + needle.len() <= bytes.len() {
        if bytes[i..i + needle.len()].eq_ignore_ascii_case(needle)
            && (i + needle.len() == bytes.len() || !bytes[i + needle.len()].is_ascii_alphanumeric())
        {
            let end = html[i..].find('>')? + i;
            return Some((i, end));
        }
        i += 1;
    }
    None
}

fn parse_attrs(text: &str) -> Vec<(String, String)> {
    let bytes = text.as_bytes();
    let mut attrs = Vec::new();
    let mut i = 0;
    let len = bytes.len();
    while i < len {
        while i < len && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= len {
            break;
        }
        let name_start = i;
        while i < len
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'/'
            && bytes[i] != b'>'
        {
            i += 1;
        }
        let name = text[name_start..i].to_ascii_lowercase();
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < len && bytes[i] == b'=' {
            i += 1;
            while i < len && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && (bytes[i] == b'\'' || bytes[i] == b'"') {
                let quote = bytes[i];
                i += 1;
                let value_start = i;
                while i < len && bytes[i] != quote {
                    i += 1;
                }
                value = text[value_start..i].to_string();
                if i < len {
                    i += 1;
                }
            } else {
                let value_start = i;
                while i < len && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                let raw = &text[value_start..i];
                value = raw.strip_suffix('/').unwrap_or(raw).to_string();
            }
        }
        if !name.is_empty() {
            attrs.push((name, value));
        }
    }
    attrs
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn resolve_url(base_origin: &Origin, base_path: &str, reference: &str) -> Option<(Origin, String)> {
    let reference = reference.trim();
    if reference.is_empty() {
        return None;
    }
    let lower = reference.to_ascii_lowercase();
    if lower.starts_with("data:")
        || lower.starts_with("javascript:")
        || lower.starts_with("mailto:")
        || lower.starts_with("blob:")
        || reference.starts_with('#')
    {
        return None;
    }
    if reference.starts_with("//") {
        let scheme = if base_origin.is_https() {
            "https"
        } else {
            "http"
        };
        return parse_absolute_url(&format!("{scheme}:{reference}"));
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return parse_absolute_url(reference);
    }
    if let Some((scheme, _)) = reference.split_once(':') {
        let looks_like_scheme = !scheme.is_empty()
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
        if looks_like_scheme {
            return None;
        }
    }
    let (raw_path, suffix) = split_query_fragment(reference);
    let base_no_query = base_path.split(['?', '#']).next().unwrap_or("/");
    let full_path = if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        let dir = match base_no_query.rfind('/') {
            Some(index) => &base_no_query[..=index],
            None => "/",
        };
        format!("{dir}{raw_path}")
    };
    let mut path = normalize_path(&full_path);
    path.push_str(suffix);
    Some((base_origin.clone(), path))
}

fn parse_absolute_url(url: &str) -> Option<(Origin, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    let origin = Origin::parse(&format!("{scheme}://{authority}")).ok()?;
    let tail = &rest[end..];
    let tail = tail.split('#').next().unwrap_or("");
    let path = if tail.is_empty() {
        "/".to_string()
    } else if tail.starts_with('?') {
        format!("/{tail}")
    } else {
        tail.to_string()
    };
    let (raw_path, suffix) = split_query_fragment(&path);
    let mut normalized = normalize_path(raw_path);
    normalized.push_str(suffix);
    Some((origin, normalized))
}

fn split_query_fragment(reference: &str) -> (&str, &str) {
    let without_fragment = reference.split('#').next().unwrap_or(reference);
    match without_fragment.split_once('?') {
        Some((path, _)) => (path, &without_fragment[path.len()..]),
        None => (without_fragment, ""),
    }
}

fn normalize_path(path: &str) -> String {
    let trailing = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut segments: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    let mut out = String::new();
    for segment in segments {
        out.push('/');
        out.push_str(segment);
    }
    if out.is_empty() || (trailing && !out.ends_with('/')) {
        out.push('/');
    }
    out
}

fn display_path(path: &str) -> String {
    let path = path.split(['?', '#']).next().unwrap_or("/");
    if path.is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    }
}

fn offset_of(text: &str, line: u32, column: u32) -> Option<usize> {
    if line == 0 || column == 0 {
        return None;
    }
    let line_start = if line == 1 {
        0
    } else {
        let mut seen = 1u32;
        let mut found = None;
        for (index, byte) in text.bytes().enumerate() {
            if byte == b'\n' {
                seen += 1;
                if seen == line {
                    found = Some(index + 1);
                    break;
                }
            }
        }
        found?
    };
    let rest = &text[line_start..];
    rest.char_indices()
        .nth((column - 1) as usize)
        .map(|(index, _)| line_start + index)
}

fn source_mapping_url(text: &str) -> Option<String> {
    let needle = "sourceMappingURL";
    let mut last = None;
    let mut search = 0usize;
    while let Some(relative) = text[search..].find(needle) {
        let position = search + relative;
        let before = text[..position].trim_end();
        let marker = before.ends_with("//#")
            || before.ends_with("//@")
            || before.ends_with("/*#")
            || before.ends_with("/*@");
        if marker {
            let after = text[position + needle.len()..].trim_start();
            if let Some(rest) = after.strip_prefix('=') {
                let rest = rest.trim_start();
                let end = rest
                    .find(|c: char| c.is_ascii_whitespace() || c == '*')
                    .unwrap_or(rest.len());
                let url = &rest[..end];
                if !url.is_empty() {
                    last = Some(url.to_string());
                }
            }
        }
        search = position + needle.len();
    }
    last
}

fn literal_imports(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut specs = Vec::new();
    let mut i = 0usize;
    while i < len {
        let keyword_len = if bytes[i..].starts_with(b"import") || bytes[i..].starts_with(b"export")
        {
            6
        } else {
            0
        };
        if keyword_len == 0 {
            i += 1;
            continue;
        }
        let before_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
        let after = i + keyword_len;
        let after_bad = after < len && is_ident_byte(bytes[after]);
        if !before_ok || after_bad {
            i += 1;
            continue;
        }
        let limit = (after + 512).min(len);
        let mut j = after;
        while j < limit {
            let byte = bytes[j];
            if byte == b';' || byte == b'\n' {
                break;
            }
            if byte == b'"' || byte == b'\'' {
                let quote = byte;
                let start = j + 1;
                let mut k = start;
                while k < limit {
                    if bytes[k] == b'\\' {
                        k += 2;
                        continue;
                    }
                    if bytes[k] == quote {
                        break;
                    }
                    k += 1;
                }
                if k < len && bytes[k] == quote {
                    let value = &text[start..k];
                    let relative = value.starts_with("./")
                        || value.starts_with("../")
                        || (value.starts_with('/') && !value.starts_with("//"));
                    if relative {
                        specs.push(value.to_string());
                    }
                }
                break;
            }
            j += 1;
        }
        i = after;
    }
    specs
}

fn is_ident_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$'
}

fn project_urls(text: &str) -> Vec<(&'static str, String)> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    let mut i = 0usize;
    while i + 8 <= len {
        if bytes[i..i + 8].eq_ignore_ascii_case(b"https://") {
            let before_ok = i == 0 || !bytes[i - 1].is_ascii_alphanumeric();
            if before_ok {
                let start = i + 8;
                let mut end = start;
                while end < len {
                    let byte = bytes[end];
                    if byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.' {
                        end += 1;
                    } else {
                        break;
                    }
                }
                if end > start {
                    let host = text[start..end].to_ascii_lowercase();
                    let host = host.trim_end_matches('.').to_string();
                    if let Some(kind) = project_kind(&host)
                        && seen.insert((kind, host.clone()))
                    {
                        found.push((kind, host));
                    }
                }
                i = end.max(i + 8);
                continue;
            }
        }
        i += 1;
    }
    found
}

fn project_kind(host: &str) -> Option<&'static str> {
    if let Some(label) = host.strip_suffix(".supabase.co")
        && valid_project_label(label)
    {
        return Some("supabase");
    }
    if let Some(label) = host
        .strip_suffix(".firebaseio.com")
        .or_else(|| host.strip_suffix(".firebaseapp.com"))
        && valid_project_label(label)
    {
        return Some("firebase");
    }
    None
}

fn valid_project_label(label: &str) -> bool {
    !label.is_empty()
        && !label.contains('.')
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

enum JwtRole {
    Anon,
    ServiceRole,
    Other,
}

fn extract_jwt(rest: &str) -> Option<&str> {
    if !rest.starts_with("ey") {
        return None;
    }
    let end = rest
        .find(|c: char| {
            !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+' | '/' | '='))
        })
        .unwrap_or(rest.len());
    let token = &rest[..end];
    if token.contains('.') {
        Some(token)
    } else {
        None
    }
}

fn jwt_role(token: &str) -> JwtRole {
    let mut parts = token.split('.');
    let Some(header) = parts.next() else {
        return JwtRole::Other;
    };
    let Some(payload) = parts.next() else {
        return JwtRole::Other;
    };
    let Some(_signature) = parts.next() else {
        return JwtRole::Other;
    };
    if parts.next().is_some() {
        return JwtRole::Other;
    }
    let Some(header_bytes) = decode_base64url(header) else {
        return JwtRole::Other;
    };
    let Some(payload_bytes) = decode_base64url(payload) else {
        return JwtRole::Other;
    };
    let Ok(header_text) = std::str::from_utf8(&header_bytes) else {
        return JwtRole::Other;
    };
    let Ok(payload_text) = std::str::from_utf8(&payload_bytes) else {
        return JwtRole::Other;
    };
    let Ok(header_value) = serde_json::from_str::<serde_json::Value>(header_text) else {
        return JwtRole::Other;
    };
    let Ok(payload_value) = serde_json::from_str::<serde_json::Value>(payload_text) else {
        return JwtRole::Other;
    };
    if !header_value.is_object() || !payload_value.is_object() {
        return JwtRole::Other;
    }
    match payload_value.get("role").and_then(|value| value.as_str()) {
        Some("anon") => JwtRole::Anon,
        Some("service_role") => JwtRole::ServiceRole,
        _ => JwtRole::Other,
    }
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if !input.is_ascii() {
        return None;
    }
    let mut end = bytes.len();
    let mut padding = 0;
    while end > 0 && bytes[end - 1] == b'=' {
        end -= 1;
        padding += 1;
        if padding > 2 {
            return None;
        }
    }
    let body = &bytes[..end];
    if body.contains(&b'=') {
        return None;
    }
    if padding > 0 {
        if !bytes.len().is_multiple_of(4) {
            return None;
        }
        let expected = (4 - body.len() % 4) % 4;
        if padding != expected {
            return None;
        }
    }
    let remainder = body.len() % 4;
    if remainder == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(body.len() / 4 * 3 + 2);
    let mut i = 0;
    while i + 4 <= body.len() {
        let a = base64url_value(body[i])?;
        let b = base64url_value(body[i + 1])?;
        let c = base64url_value(body[i + 2])?;
        let d = base64url_value(body[i + 3])?;
        out.push((a << 2) | (b >> 4));
        out.push(((b & 0x0f) << 4) | (c >> 2));
        out.push(((c & 0x03) << 6) | d);
        i += 4;
    }
    match remainder {
        2 => {
            let a = base64url_value(body[i])?;
            let b = base64url_value(body[i + 1])?;
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let a = base64url_value(body[i])?;
            let b = base64url_value(body[i + 1])?;
            let c = base64url_value(body[i + 2])?;
            out.push((a << 2) | (b >> 4));
            out.push(((b & 0x0f) << 4) | (c >> 2));
        }
        _ => {}
    }
    Some(out)
}

fn base64url_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn source_map_proof(bytes: &[u8], cut: bool) -> Option<bool> {
    if cut {
        let text = String::from_utf8_lossy(bytes);
        let trimmed = text.trim_start_matches('\u{feff}').trim_start();
        if !trimmed.starts_with('{') {
            return None;
        }
        if !value_after_key(trimmed, "version").is_some_and(|rest| {
            rest.starts_with('3')
                && rest[1..]
                    .chars()
                    .next()
                    .is_none_or(|c| !(c.is_ascii_digit() || c == '.'))
        }) {
            return None;
        }
        if !value_after_key(trimmed, "sources").is_some_and(|rest| rest.starts_with('[')) {
            return None;
        }
        let has_code = value_after_key(trimmed, "sourcesContent")
            .is_some_and(|rest| rest.starts_with('[') && rest[1..].trim_start().starts_with('"'));
        Some(has_code)
    } else {
        let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        let object = value.as_object()?;
        if !object.contains_key("sources") || !object.contains_key("mappings") {
            return None;
        }
        let has_code = object
            .get("sourcesContent")
            .and_then(|value| value.as_array())
            .and_then(|array| array.first())
            .is_some_and(|entry| entry.is_string());
        Some(has_code)
    }
}

fn value_after_key<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut search = 0usize;
    while let Some(relative) = text[search..].find(&needle) {
        let position = search + relative + needle.len();
        let rest = text[position..].trim_start();
        if let Some(rest) = rest.strip_prefix(':') {
            return Some(rest.trim_start());
        }
        search = position;
    }
    None
}
