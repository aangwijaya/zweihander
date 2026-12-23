//! Supabase RLS check: judges every table's row level security by its final
//! state and the migration history, instead of looking for a nearby
//! `enable row level security`.
//!
//! Only `*.sql` directly in a `supabase/migrations/` folder is read; each such
//! folder is its own project. Files whose name matches `^[0-9]+_.*\.sql$` are
//! applied in byte order of their file name (the Supabase CLI skips any other
//! name: `apps/cli/src/command-internal/migration-list.ts`). Other files are
//! judged alone with an Assumption that the CLI does not apply them.
//!
//! The SQL lexer is one linear pass: `--` line comments, nested `/* */`
//! comments, `'…'` strings with `''`, `E'…'` strings with backslashes,
//! `"…"` quoted identifiers with `""`, and `$tag$…$tag$` dollar-quoted
//! strings. It never executes SQL and never uses the network.
//!
//! Sources:
//! https://supabase.com/docs/guides/api/using-custom-schemas
//! https://supabase.com/docs/guides/database/postgres/event-triggers

use std::collections::BTreeMap;

use zwei_core::fingerprint::Matched;
use zwei_core::{Area, Category, Confidence, Exposure, Finding, Location, Severity};

use crate::rules::Lang;

/// Rule id: a table ends without row level security (High; Medium when SQL
/// that cannot be judged may enable it).
pub const TABLE_WITHOUT_RLS_ID: &str = "client_exposure.supabase_table_without_rls";
/// Rule id: RLS is on at the end, but the table was off at the end of an
/// earlier migration (Info).
pub const RLS_ENABLED_LATER_ID: &str = "client_exposure.supabase_rls_enabled_later";
/// Ids of the Rules in this module.
pub const RLS_RULE_IDS: [&str; 2] = [TABLE_WITHOUT_RLS_ID, RLS_ENABLED_LATER_ID];

const SCHEMA_ASSUMPTION: &str = "schema is exposed by the Data API";
const GAP_ASSUMPTION: &str = "migrations were applied at different times";
const UNJUDGEABLE_ASSUMPTION: &str = "project has SQL that cannot be judged";
const NOT_APPLIED_ASSUMPTION: &str = "the Supabase CLI does not apply it";

const CWE: &str = "CWE-862";
const OWASP: &str = "A01:2021";

struct Texts {
    title: (&'static str, &'static str),
    description: (&'static str, &'static str),
    remediation: (&'static str, &'static str),
}

const TABLE_WITHOUT_RLS: Texts = Texts {
    title: (
        "Supabase table created without row level security",
        "Tabel Supabase dibuat tanpa row level security",
    ),
    description: (
        "Without enable row level security the table is reachable by any client that can query the project.",
        "Tanpa enable row level security, tabel bisa dijangkau client mana pun yang bisa query proyek.",
    ),
    remediation: (
        "Enable row level security on the table and add policies that restrict access per role.",
        "Aktifkan row level security pada tabel dan tambahkan policy yang membatasi akses per role.",
    ),
};

const RLS_ENABLED_LATER: Texts = Texts {
    title: (
        "Supabase table RLS enabled only after an earlier migration",
        "Row level security tabel Supabase baru aktif setelah migration sebelumnya",
    ),
    description: (
        "The table ends an earlier migration without row level security and may have been reachable by any client that could query the project before a later migration enabled it.",
        "Tabel berakhir di migration sebelumnya tanpa row level security dan mungkin pernah bisa dijangkau client mana pun yang bisa query proyek sebelum migration berikutnya mengaktifkannya.",
    ),
    remediation: (
        "Enable row level security in the same migration that creates the table so there is no window without it.",
        "Aktifkan row level security di migration yang sama dengan yang membuat tabel supaya tidak ada jeda tanpa RLS.",
    ),
};

fn pick(pair: (&'static str, &'static str), lang: Lang) -> &'static str {
    match lang {
        Lang::En => pair.0,
        Lang::Id => pair.1,
    }
}

/// Checks every Supabase migration project in `files` (path relative to the
/// repo root, text) and returns at most one Finding per table. Text is in
/// `lang`. Pure: no filesystem and no network.
pub fn check_rls(files: &[(String, String)], lang: Lang) -> Vec<Finding> {
    let mut valid: BTreeMap<&str, Vec<(&str, &str, &str)>> = BTreeMap::new();
    let mut invalid: Vec<(&str, &str)> = Vec::new();
    for (path, text) in files {
        let Some((folder, name)) = migration_file(path) else {
            continue;
        };
        if is_migration_name(name) {
            valid
                .entry(folder)
                .or_default()
                .push((name, path.as_str(), text.as_str()));
        } else {
            invalid.push((path.as_str(), text.as_str()));
        }
    }

    let mut out = Vec::new();
    for mut group in valid.into_values() {
        group.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let files: Vec<(&str, &str)> = group.iter().map(|&(_, path, text)| (path, text)).collect();
        out.extend(judge_project(&files, false, lang));
    }
    for file in invalid {
        out.extend(judge_project(&[file], true, lang));
    }
    out.sort_by(|a, b| {
        let place = |f: &Finding| {
            f.location
                .as_ref()
                .map(|l| (l.file.clone(), l.line, l.column))
        };
        place(a)
            .cmp(&place(b))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.evidence.cmp(&b.evidence))
    });
    out
}

/// `(folder, file name)` when `path` is a `.sql` file directly in a
/// `supabase/migrations/` folder at the root or below it.
fn migration_file(path: &str) -> Option<(&str, &str)> {
    let slash = path.rfind('/')?;
    let folder = &path[..slash];
    let name = &path[slash + 1..];
    if !name.ends_with(".sql") {
        return None;
    }
    if folder == "supabase/migrations" || folder.ends_with("/supabase/migrations") {
        Some((folder, name))
    } else {
        None
    }
}

/// `^[0-9]+_.*\.sql$`: the names the Supabase CLI applies.
fn is_migration_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".sql") else {
        return false;
    };
    let Some((digits, rest)) = stem.split_once('_') else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) && !rest.contains('\n')
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    schema: String,
    table: String,
}

impl Key {
    fn display(&self) -> String {
        format!("{}.{}", self.schema, self.table)
    }
}

#[derive(Debug, Clone)]
struct Event {
    file: String,
    line: u32,
    column: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OffKind {
    Create,
    Disable,
}

struct TableState {
    on: bool,
    off_event: Option<(Event, OffKind)>,
    from_create: bool,
    gap: Option<Event>,
}

fn judge_project(files: &[(&str, &str)], invalid_name: bool, lang: Lang) -> Vec<Finding> {
    let mut analyzer = Analyzer::new();
    for (path, text) in files {
        analyzer.analyze_file(path, text);
    }
    let unjudgeable = analyzer.unjudgeable;
    let mut out = Vec::new();
    for (key, state) in &analyzer.tables {
        let display = key.display();
        let non_public = key.schema != "public";
        if !state.on {
            let Some((event, kind)) = &state.off_event else {
                continue;
            };
            let soft = *kind == OffKind::Create && unjudgeable;
            let (severity, confidence) = if soft {
                (Severity::Medium, Confidence::Low)
            } else {
                (Severity::High, Confidence::Medium)
            };
            let mut b = Finding::new(
                TABLE_WITHOUT_RLS_ID,
                Area::Code,
                Category::ClientExposure,
                severity,
                Exposure::Internet,
                pick(TABLE_WITHOUT_RLS.title, lang),
            )
            .describe(pick(TABLE_WITHOUT_RLS.description, lang))
            .fix(pick(TABLE_WITHOUT_RLS.remediation, lang))
            .confidence(confidence)
            .cwe(CWE)
            .owasp(OWASP)
            .place(Location {
                file: event.file.clone(),
                line: event.line,
                column: event.column,
                snippet: Vec::new(),
            })
            .matched(Matched::Plain(&display))
            .evidence(&display);
            if soft {
                b = b.assume(UNJUDGEABLE_ASSUMPTION);
            }
            if non_public {
                b = b.assume(SCHEMA_ASSUMPTION);
            }
            if invalid_name {
                b = b.assume(NOT_APPLIED_ASSUMPTION);
            }
            out.push(b.fail());
        } else if let Some(gap) = &state.gap {
            let mut b = Finding::new(
                RLS_ENABLED_LATER_ID,
                Area::Code,
                Category::ClientExposure,
                Severity::Info,
                Exposure::Internet,
                pick(RLS_ENABLED_LATER.title, lang),
            )
            .describe(pick(RLS_ENABLED_LATER.description, lang))
            .fix(pick(RLS_ENABLED_LATER.remediation, lang))
            .confidence(Confidence::Low)
            .assume(GAP_ASSUMPTION)
            .cwe(CWE)
            .owasp(OWASP)
            .place(Location {
                file: gap.file.clone(),
                line: gap.line,
                column: gap.column,
                snippet: Vec::new(),
            })
            .matched(Matched::Plain(&display))
            .evidence(&display);
            if non_public {
                b = b.assume(SCHEMA_ASSUMPTION);
            }
            if invalid_name {
                b = b.assume(NOT_APPLIED_ASSUMPTION);
            }
            out.push(b.fail());
        }
    }
    out
}

struct Analyzer {
    tables: BTreeMap<Key, TableState>,
    unjudgeable: bool,
    file: String,
    search_path: Option<String>,
}

impl Analyzer {
    fn new() -> Self {
        Analyzer {
            tables: BTreeMap::new(),
            unjudgeable: false,
            file: String::new(),
            search_path: None,
        }
    }

    fn analyze_file(&mut self, path: &str, text: &str) {
        self.file = path.to_string();
        self.search_path = None;
        let tokens = lex(text);
        let mut start = 0usize;
        for i in 0..=tokens.len() {
            let at_end = i == tokens.len();
            let semi = !at_end && matches!(&tokens[i].kind, Kind::Semi);
            if at_end || semi {
                if start < i {
                    self.analyze_statement(&tokens[start..i]);
                }
                start = i + 1;
            }
        }
        for state in self.tables.values_mut() {
            if !state.on
                && state.gap.is_none()
                && let Some((event, _)) = &state.off_event
            {
                state.gap = Some(event.clone());
            }
        }
    }

    fn analyze_statement(&mut self, stmt: &[Token]) {
        if stmt.is_empty() {
            return;
        }
        if statement_is_unjudgeable(stmt) {
            self.unjudgeable = true;
        }
        if let Some(path) = parse_set_search_path(stmt) {
            self.search_path = Some(path);
            return;
        }
        if is_word(&stmt[0], "create") {
            if let Some(created) = parse_create_table(stmt, self.search_path.as_deref()) {
                match created {
                    CreateTable::Temporary => {}
                    CreateTable::Table { key, if_not_exists } => {
                        let event = token_event(&stmt[0], &self.file);
                        self.apply_create(key, if_not_exists, event);
                    }
                }
            }
            return;
        }
        if stmt.len() > 1 && is_word(&stmt[0], "alter") && is_word(&stmt[1], "table") {
            self.analyze_alter_table(stmt);
            return;
        }
        if stmt.len() > 1 && is_word(&stmt[0], "drop") {
            if is_word(&stmt[1], "table") {
                self.analyze_drop_table(stmt);
            } else if is_word(&stmt[1], "schema") {
                self.analyze_drop_schema(stmt);
            }
        }
    }

    fn apply_create(&mut self, key: Key, if_not_exists: bool, event: Event) {
        if if_not_exists {
            self.tables.entry(key).or_insert_with(|| TableState {
                on: false,
                off_event: Some((event, OffKind::Create)),
                from_create: true,
                gap: None,
            });
            return;
        }
        match self.tables.get_mut(&key) {
            Some(state) if state.from_create => {}
            Some(state) => {
                *state = TableState {
                    on: false,
                    off_event: Some((event, OffKind::Create)),
                    from_create: true,
                    gap: None,
                };
            }
            None => {
                self.tables.insert(
                    key,
                    TableState {
                        on: false,
                        off_event: Some((event, OffKind::Create)),
                        from_create: true,
                        gap: None,
                    },
                );
            }
        }
    }

    fn analyze_alter_table(&mut self, stmt: &[Token]) {
        let mut i = 2;
        loop {
            if i + 1 < stmt.len() && is_word(&stmt[i], "if") && is_word(&stmt[i + 1], "exists") {
                i += 2;
                continue;
            }
            if i < stmt.len() && is_word(&stmt[i], "only") {
                i += 1;
                continue;
            }
            break;
        }
        let Some((mut key, consumed)) = parse_qualified_name(stmt, i, self.search_path.as_deref())
        else {
            return;
        };
        i += consumed;
        if i < stmt.len() && matches!(&stmt[i].kind, Kind::Star) {
            i += 1;
        }
        let mut start = i;
        let mut depth = 0usize;
        for j in i..=stmt.len() {
            if j < stmt.len() {
                match &stmt[j].kind {
                    Kind::LParen => {
                        depth += 1;
                        continue;
                    }
                    Kind::RParen => {
                        depth = depth.saturating_sub(1);
                        continue;
                    }
                    Kind::Comma if depth == 0 => {
                        self.apply_action(&stmt[start..j], &mut key);
                        start = j + 1;
                        continue;
                    }
                    _ => {}
                }
            } else {
                self.apply_action(&stmt[start..j], &mut key);
            }
        }
    }

    fn apply_action(&mut self, action: &[Token], key: &mut Key) {
        if action.is_empty() {
            return;
        }
        let words: Vec<(usize, &str)> = action
            .iter()
            .enumerate()
            .filter_map(|(index, token)| match &token.kind {
                Kind::Word(word) => Some((index, word.as_str())),
                _ => None,
            })
            .collect();
        if words.len() == 4
            && words[0].1 == "enable"
            && words[1].1 == "row"
            && words[2].1 == "level"
            && words[3].1 == "security"
        {
            let event = token_event(&action[words[0].0], &self.file);
            self.apply_enable(key.clone(), event);
            return;
        }
        if words.len() == 4
            && words[0].1 == "disable"
            && words[1].1 == "row"
            && words[2].1 == "level"
            && words[3].1 == "security"
        {
            let event = token_event(&action[words[0].0], &self.file);
            self.apply_disable(key.clone(), event);
            return;
        }
        if action.len() >= 3 && is_word(&action[0], "rename") && is_word(&action[1], "to") {
            if let Some(new_name) = name_part(&action[2]) {
                let new_key = Key {
                    schema: key.schema.clone(),
                    table: new_name.to_string(),
                };
                if let Some(state) = self.tables.remove(key) {
                    self.tables.insert(new_key.clone(), state);
                }
                *key = new_key;
            }
            return;
        }
        if action.len() >= 3
            && is_word(&action[0], "set")
            && is_word(&action[1], "schema")
            && let Some(new_schema) = name_part(&action[2])
        {
            let new_key = Key {
                schema: new_schema.to_string(),
                table: key.table.clone(),
            };
            if let Some(state) = self.tables.remove(key) {
                self.tables.insert(new_key.clone(), state);
            }
            *key = new_key;
        }
    }

    fn apply_enable(&mut self, key: Key, _event: Event) {
        match self.tables.get_mut(&key) {
            Some(state) => {
                state.on = true;
                state.off_event = None;
            }
            None => {
                self.tables.insert(
                    key,
                    TableState {
                        on: true,
                        off_event: None,
                        from_create: false,
                        gap: None,
                    },
                );
            }
        }
    }

    fn apply_disable(&mut self, key: Key, event: Event) {
        match self.tables.get_mut(&key) {
            Some(state) => {
                state.on = false;
                state.off_event = Some((event, OffKind::Disable));
            }
            None => {
                self.tables.insert(
                    key,
                    TableState {
                        on: false,
                        off_event: Some((event, OffKind::Disable)),
                        from_create: false,
                        gap: None,
                    },
                );
            }
        }
    }

    fn analyze_drop_table(&mut self, stmt: &[Token]) {
        let mut i = 2;
        if i + 1 < stmt.len() && is_word(&stmt[i], "if") && is_word(&stmt[i + 1], "exists") {
            i += 2;
        }
        if i < stmt.len() && is_word(&stmt[i], "only") {
            i += 1;
        }
        while i < stmt.len() {
            if is_word(&stmt[i], "cascade") || is_word(&stmt[i], "restrict") {
                break;
            }
            if matches!(&stmt[i].kind, Kind::Comma) {
                i += 1;
                continue;
            }
            match parse_qualified_name(stmt, i, self.search_path.as_deref()) {
                Some((key, consumed)) => {
                    self.tables.remove(&key);
                    i += consumed;
                }
                None => i += 1,
            }
        }
    }

    fn analyze_drop_schema(&mut self, stmt: &[Token]) {
        let mut i = 2;
        if i + 1 < stmt.len() && is_word(&stmt[i], "if") && is_word(&stmt[i + 1], "exists") {
            i += 2;
        }
        while i < stmt.len() {
            if is_word(&stmt[i], "cascade") || is_word(&stmt[i], "restrict") {
                break;
            }
            if matches!(&stmt[i].kind, Kind::Comma) {
                i += 1;
                continue;
            }
            if let Some(name) = name_part(&stmt[i]) {
                let schema = name.to_string();
                self.tables.retain(|key, _| key.schema != schema);
            }
            i += 1;
        }
    }
}

fn token_event(token: &Token, file: &str) -> Event {
    Event {
        file: file.to_string(),
        line: token.line,
        column: token.column,
    }
}

fn statement_is_unjudgeable(stmt: &[Token]) -> bool {
    let has_phrase = stmt
        .iter()
        .any(|token| matches!(&token.kind, Kind::Str(text) if contains_rls_enable(text)));
    if !has_phrase {
        return false;
    }
    if is_word(&stmt[0], "do") {
        return true;
    }
    if is_word(&stmt[0], "create") {
        let mut i = 1;
        if i + 1 < stmt.len() && is_word(&stmt[i], "or") && is_word(&stmt[i + 1], "replace") {
            i += 2;
        }
        if i < stmt.len() && (is_word(&stmt[i], "function") || is_word(&stmt[i], "procedure")) {
            return true;
        }
    }
    false
}

enum CreateTable {
    Temporary,
    Table { key: Key, if_not_exists: bool },
}

fn parse_create_table(stmt: &[Token], search_path: Option<&str>) -> Option<CreateTable> {
    if !is_word(&stmt[0], "create") {
        return None;
    }
    let mut i = 1;
    let mut temporary = false;
    let mut saw_table = false;
    while i < stmt.len() {
        if is_word(&stmt[i], "global") || is_word(&stmt[i], "local") {
            i += 1;
        } else if is_word(&stmt[i], "temp") || is_word(&stmt[i], "temporary") {
            temporary = true;
            i += 1;
        } else if is_word(&stmt[i], "unlogged") {
            i += 1;
        } else if is_word(&stmt[i], "table") {
            i += 1;
            saw_table = true;
            break;
        } else {
            return None;
        }
    }
    if !saw_table {
        return None;
    }
    if temporary {
        return Some(CreateTable::Temporary);
    }
    let mut if_not_exists = false;
    if i + 2 < stmt.len()
        && is_word(&stmt[i], "if")
        && is_word(&stmt[i + 1], "not")
        && is_word(&stmt[i + 2], "exists")
    {
        if_not_exists = true;
        i += 3;
    }
    let (key, _) = parse_qualified_name(stmt, i, search_path)?;
    Some(CreateTable::Table { key, if_not_exists })
}

fn parse_set_search_path(stmt: &[Token]) -> Option<String> {
    if stmt.len() == 2 && is_word(&stmt[0], "reset") && is_word(&stmt[1], "search_path") {
        return Some("public".to_string());
    }
    if !is_word(&stmt[0], "set") {
        return None;
    }
    let mut i = 1;
    if i < stmt.len() && (is_word(&stmt[i], "local") || is_word(&stmt[i], "session")) {
        i += 1;
    }
    if i >= stmt.len() || !is_word(&stmt[i], "search_path") {
        return None;
    }
    i += 1;
    if i >= stmt.len() {
        return None;
    }
    if is_word(&stmt[i], "to") || matches!(&stmt[i].kind, Kind::Eq) {
        i += 1;
    } else {
        return None;
    }
    let mut first: Option<String> = None;
    let mut saw_entry = false;
    while i < stmt.len() {
        match &stmt[i].kind {
            Kind::Comma => i += 1,
            Kind::Word(word) if word == "default" => {
                saw_entry = true;
                if first.is_none() {
                    first = Some("public".to_string());
                }
                i += 1;
            }
            Kind::Word(value) | Kind::Ident(value) | Kind::Str(value) => {
                saw_entry = true;
                if !value.is_empty() && value != "$user" && first.is_none() {
                    first = Some(value.clone());
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    if !saw_entry {
        return None;
    }
    // An empty string (or only `"$user"`) leaves no schema for unqualified
    // names; `Some("")` distinguishes that from the default `public`.
    Some(first.unwrap_or_default())
}

fn parse_qualified_name(
    tokens: &[Token],
    start: usize,
    search_path: Option<&str>,
) -> Option<(Key, usize)> {
    let first = name_part(tokens.get(start)?)?;
    let mut parts = vec![first.to_string()];
    let mut i = start + 1;
    while i + 1 < tokens.len() && matches!(&tokens[i].kind, Kind::Dot) {
        let Some(next) = name_part(&tokens[i + 1]) else {
            break;
        };
        parts.push(next.to_string());
        i += 2;
    }
    let (schema, table) = if parts.len() == 1 {
        let schema = match search_path {
            None => "public",
            Some("") => return None,
            Some(schema) => schema,
        };
        (schema.to_string(), parts.pop().unwrap_or_default())
    } else {
        let table = parts.pop().unwrap_or_default();
        let schema = parts.pop().unwrap_or_default();
        (schema, table)
    };
    Some((Key { schema, table }, i - start))
}

fn is_word(token: &Token, word: &str) -> bool {
    matches!(&token.kind, Kind::Word(s) if s == word)
}

fn name_part(token: &Token) -> Option<&str> {
    match &token.kind {
        Kind::Word(s) | Kind::Ident(s) => Some(s),
        _ => None,
    }
}

#[derive(Debug)]
struct Token {
    kind: Kind,
    line: u32,
    column: u32,
}

#[derive(Debug)]
enum Kind {
    Word(String),
    Ident(String),
    Str(String),
    Semi,
    Comma,
    Dot,
    LParen,
    RParen,
    Star,
    Eq,
    Other,
}

fn lex(text: &str) -> Vec<Token> {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = Vec::new();
    let mut i = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        3
    } else {
        0
    };
    let mut line = 1u32;
    let mut col = 1u32;

    while i < len {
        let c = bytes[i];
        match c {
            b' ' | b'\t' | b'\r' | b'\x0b' | b'\x0c' => {
                i += 1;
                col += 1;
            }
            b'\n' => {
                i += 1;
                line += 1;
                col = 1;
            }
            b'-' if i + 1 < len && bytes[i + 1] == b'-' => {
                i += 2;
                col += 2;
                while i < len && bytes[i] != b'\n' {
                    i += 1;
                    col += 1;
                }
            }
            b'/' if i + 1 < len && bytes[i + 1] == b'*' => {
                i += 2;
                col += 2;
                let mut depth = 1usize;
                while i < len && depth > 0 {
                    if bytes[i] == b'\n' {
                        i += 1;
                        line += 1;
                        col = 1;
                    } else if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                        depth += 1;
                        i += 2;
                        col += 2;
                    } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                        depth -= 1;
                        i += 2;
                        col += 2;
                    } else {
                        i += 1;
                        col += 1;
                    }
                }
            }
            b'\'' => {
                let tok_line = line;
                let tok_col = col;
                let (content_start, end, next_i, next_line, next_col) =
                    scan_quoted(bytes, i, line, col, false);
                out.push(Token {
                    kind: Kind::Str(text[content_start..end].to_string()),
                    line: tok_line,
                    column: tok_col,
                });
                i = next_i;
                line = next_line;
                col = next_col;
            }
            b'"' => {
                let tok_line = line;
                let tok_col = col;
                i += 1;
                col += 1;
                let mut content = String::new();
                while i < len {
                    if bytes[i] == b'"' {
                        if i + 1 < len && bytes[i + 1] == b'"' {
                            content.push('"');
                            i += 2;
                            col += 2;
                        } else {
                            i += 1;
                            col += 1;
                            break;
                        }
                    } else {
                        let ch = text[i..].chars().next().unwrap_or('\u{fffd}');
                        if ch == '\n' {
                            line += 1;
                            col = 1;
                        } else {
                            col += 1;
                        }
                        content.push(ch);
                        i += ch.len_utf8();
                    }
                }
                out.push(Token {
                    kind: Kind::Ident(content),
                    line: tok_line,
                    column: tok_col,
                });
            }
            b'$' => {
                if let Some(open_end) = dollar_opener_end(bytes, i) {
                    let tok_line = line;
                    let tok_col = col;
                    let delim = &text[i..open_end];
                    let content_start = open_end;
                    let (content_end, next_i) = match text[content_start..].find(delim) {
                        Some(relative) => {
                            let end = content_start + relative;
                            (end, end + delim.len())
                        }
                        None => (len, len),
                    };
                    advance_position(&text.as_bytes()[i..next_i], &mut line, &mut col);
                    out.push(Token {
                        kind: Kind::Str(text[content_start..content_end].to_string()),
                        line: tok_line,
                        column: tok_col,
                    });
                    i = next_i;
                } else {
                    out.push(Token {
                        kind: Kind::Other,
                        line,
                        column: col,
                    });
                    i += 1;
                    col += 1;
                }
            }
            c if (c == b'e' || c == b'E') && i + 1 < len && bytes[i + 1] == b'\'' => {
                let tok_line = line;
                let tok_col = col;
                let quote = i + 1;
                let (content_start, end, next_i, next_line, next_col) =
                    scan_quoted(bytes, quote, line, col + 1, true);
                out.push(Token {
                    kind: Kind::Str(text[content_start..end].to_string()),
                    line: tok_line,
                    column: tok_col,
                });
                i = next_i;
                line = next_line;
                col = next_col;
            }
            b'(' => {
                out.push(Token {
                    kind: Kind::LParen,
                    line,
                    column: col,
                });
                i += 1;
                col += 1;
            }
            b')' => {
                out.push(Token {
                    kind: Kind::RParen,
                    line,
                    column: col,
                });
                i += 1;
                col += 1;
            }
            b';' => {
                out.push(Token {
                    kind: Kind::Semi,
                    line,
                    column: col,
                });
                i += 1;
                col += 1;
            }
            b',' => {
                out.push(Token {
                    kind: Kind::Comma,
                    line,
                    column: col,
                });
                i += 1;
                col += 1;
            }
            b'.' => {
                out.push(Token {
                    kind: Kind::Dot,
                    line,
                    column: col,
                });
                i += 1;
                col += 1;
            }
            b'*' => {
                out.push(Token {
                    kind: Kind::Star,
                    line,
                    column: col,
                });
                i += 1;
                col += 1;
            }
            b'=' => {
                out.push(Token {
                    kind: Kind::Eq,
                    line,
                    column: col,
                });
                i += 1;
                col += 1;
            }
            c if is_word_byte(c) => {
                let tok_line = line;
                let tok_col = col;
                let start = i;
                while i < len && is_word_byte(bytes[i]) {
                    i += 1;
                    col += 1;
                }
                let word = text[start..i].to_lowercase();
                out.push(Token {
                    kind: Kind::Word(word),
                    line: tok_line,
                    column: tok_col,
                });
            }
            _ => {
                out.push(Token {
                    kind: Kind::Other,
                    line,
                    column: col,
                });
                i += 1;
                col += 1;
            }
        }
    }
    out
}

fn scan_quoted(
    bytes: &[u8],
    quote: usize,
    mut line: u32,
    mut col: u32,
    escape_backslash: bool,
) -> (usize, usize, usize, u32, u32) {
    let len = bytes.len();
    let content_start = quote + 1;
    let mut i = content_start;
    col += 1;
    debug_assert_eq!(bytes.get(quote), Some(&b'\''));
    while i < len {
        let c = bytes[i];
        if escape_backslash && c == b'\\' {
            if i + 1 < len {
                if bytes[i + 1] == b'\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 2;
                }
                i += 2;
            } else {
                i += 1;
                col += 1;
            }
        } else if c == b'\'' {
            if i + 1 < len && bytes[i + 1] == b'\'' {
                i += 2;
                col += 2;
            } else {
                let end = i;
                i += 1;
                col += 1;
                return (content_start, end, i, line, col);
            }
        } else if c == b'\n' {
            i += 1;
            line += 1;
            col = 1;
        } else {
            i += 1;
            col += 1;
        }
    }
    (content_start, len, len, line, col)
}

fn dollar_opener_end(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    if i >= len || bytes[i] != b'$' {
        return None;
    }
    let mut j = i + 1;
    if j < len && bytes[j] == b'$' {
        return Some(j + 1);
    }
    if j >= len {
        return None;
    }
    let first = bytes[j];
    if !(first.is_ascii_alphabetic() || first == b'_' || first >= 0x80) {
        return None;
    }
    j += 1;
    while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] >= 0x80) {
        j += 1;
    }
    if j < len && bytes[j] == b'$' {
        Some(j + 1)
    } else {
        None
    }
}

fn advance_position(bytes: &[u8], line: &mut u32, col: &mut u32) {
    for &b in bytes {
        if b == b'\n' {
            *line += 1;
            *col = 1;
        } else {
            *col += 1;
        }
    }
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// True when `text` contains the words `enable row level security` in order,
/// case-insensitively, separated by any non-word characters.
fn contains_rls_enable(text: &str) -> bool {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    let mut phase = 0u8;
    while i < len {
        if bytes[i].is_ascii_alphabetic() {
            let start = i;
            i += 1;
            while i < len && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &bytes[start..i];
            let is_enable = word.eq_ignore_ascii_case(b"enable");
            match phase {
                0 => {
                    if is_enable {
                        phase = 1;
                    }
                }
                1 => {
                    if word.eq_ignore_ascii_case(b"row") {
                        phase = 2;
                    } else {
                        phase = if is_enable { 1 } else { 0 };
                    }
                }
                2 => {
                    if word.eq_ignore_ascii_case(b"level") {
                        phase = 3;
                    } else {
                        phase = if is_enable { 1 } else { 0 };
                    }
                }
                3 => {
                    if word.eq_ignore_ascii_case(b"security") {
                        return true;
                    }
                    phase = if is_enable { 1 } else { 0 };
                }
                _ => {}
            }
        } else {
            i += 1;
        }
    }
    false
}
