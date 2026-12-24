//! Acceptance tests for #186: Supabase RLS is judged per table, by final
//! state and by migration order, through the public scan API.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use zwei_code::rls::{RLS_ENABLED_LATER_ID, TABLE_WITHOUT_RLS_ID};
use zwei_code::{ScanOpts, scan_files};
use zwei_core::{Category, Confidence, Exposure, Finding, Report, ScanEvent, Severity, Target};

const WITHOUT: &str = TABLE_WITHOUT_RLS_ID;
const LATER: &str = RLS_ENABLED_LATER_ID;

fn target() -> Target {
    Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
        coverage: zwei_core::Coverage::default(),
    }
}

fn scan_files_with(
    files: &[(&str, &str)],
    zweiignore: Option<&str>,
    emit: &mut dyn FnMut(ScanEvent),
) -> Report {
    scan_files(
        files.iter().map(|(p, t)| (p.to_string(), t.to_string())),
        target(),
        zweiignore,
        &ScanOpts::default(),
        emit,
    )
    .expect("scan_files")
}

fn scan(files: &[(&str, &str)]) -> Report {
    scan_files_with(files, None, &mut |_| {})
}

fn is_rls_id(id: &str) -> bool {
    id == WITHOUT || id == LATER
}

fn rls_owned(report: &Report) -> Vec<Finding> {
    report
        .findings
        .iter()
        .filter(|f| is_rls_id(&f.rule_id))
        .cloned()
        .collect()
}

fn canonical(f: &Finding) -> impl Ord + '_ {
    let loc = f.location.as_ref();
    (
        f.rule_id.as_str(),
        f.severity,
        f.confidence,
        loc.map(|l| l.file.as_str()).unwrap_or(""),
        loc.map(|l| l.line).unwrap_or(0),
        loc.map(|l| l.column).unwrap_or(0),
        f.evidence.join("\n"),
        f.assumptions.join("\n"),
        f.fingerprint.as_str(),
    )
}

/// Scans `files` in the given order and in reverse order, requires the same
/// RLS Findings both times, and returns them.
fn scan_case(files: &[(&str, &str)]) -> Vec<Finding> {
    let fwd = rls_owned(&scan(files));
    let reversed: Vec<(&str, &str)> = files.iter().rev().copied().collect();
    let rev = rls_owned(&scan(&reversed));
    let mut fwd_sorted: Vec<&Finding> = fwd.iter().collect();
    let mut rev_sorted: Vec<&Finding> = rev.iter().collect();
    fwd_sorted.sort_by_key(|f| canonical(f));
    rev_sorted.sort_by_key(|f| canonical(f));
    assert_eq!(
        fwd_sorted, rev_sorted,
        "RLS Findings must not depend on file arrival order"
    );
    fwd
}

fn only_one(found: &[Finding]) -> &Finding {
    assert_eq!(found.len(), 1, "expected one RLS Finding, got {found:#?}");
    &found[0]
}

#[track_caller]
fn assert_row(
    f: &Finding,
    rule: &str,
    severity: Severity,
    confidence: Confidence,
    file: &str,
    line: u32,
    table: &str,
) {
    assert_eq!(f.rule_id, rule, "{f:#?}");
    assert_eq!(f.severity, severity, "{f:#?}");
    assert_eq!(f.confidence, confidence, "{f:#?}");
    assert_eq!(f.exposure, Exposure::Internet, "{f:#?}");
    assert_eq!(f.category, Category::ClientExposure, "{f:#?}");
    let loc = f
        .location
        .as_ref()
        .unwrap_or_else(|| panic!("no location: {f:#?}"));
    assert_eq!(loc.file, file, "{f:#?}");
    assert_eq!(loc.line, line, "{f:#?}");
    assert!(
        f.evidence.iter().any(|e| e == table),
        "evidence {:?} must name table `{table}`",
        f.evidence
    );
}

fn has_assumption(f: &Finding, needle: &str) -> bool {
    f.assumptions.iter().any(|a| a.contains(needle))
}

#[test]
fn high_cases_judge_each_table_and_its_final_state() {
    // Only `b` of `a` and `b` is enabled: `a` is High.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.a (id int);\ncreate table public.b (id int);\nalter table public.b enable row level security;\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.a",
    );

    // Never enabled.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.never (id int);\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.never",
    );

    // Enable only in a `--` comment.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.commented (id int);\n-- alter table public.commented enable row level security;\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.commented",
    );

    // Enable only in a nested block comment.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.blocked (id int);\n/* outer /* inner alter table public.blocked enable row level security; */ */\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.blocked",
    );

    // Enable only in a string literal.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.literal (id int);\nselect 'alter table public.literal enable row level security;';\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.literal",
    );

    // Quoted `"Users"` is not unquoted `users`.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table \"Users\" (id int);\nalter table users enable row level security;\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.Users",
    );

    // a.t and b.t, only b.t enabled.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table a.t (id int);\ncreate table b.t (id int);\nalter table b.t enable row level security;\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Low,
        "supabase/migrations/01_x.sql",
        1,
        "a.t",
    );
    assert!(has_assumption(f, "schema is exposed by the Data API"));

    // Drop, then create again without enable: location is the second create.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.t (id int);\nalter table public.t enable row level security;\ndrop table public.t;\ncreate table public.t (id int);\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        4,
        "public.t",
    );

    // Enabled, then disabled in a later file: High at the disable.
    let found = scan_case(&[
        (
            "supabase/migrations/01_x.sql",
            "create table public.t (id int);\nalter table public.t enable row level security;\n",
        ),
        (
            "supabase/migrations/02_y.sql",
            "alter table public.t disable row level security;\n",
        ),
    ]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/02_y.sql",
        1,
        "public.t",
    );

    // Disable of a table that no migration creates.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "alter table public.orphan disable row level security;\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.orphan",
    );

    // `unlogged` is still a table.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create unlogged table public.u (id int);\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.u",
    );

    // `force` alone changes nothing: location is the create.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.f (id int);\nalter table public.f force row level security;\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.f",
    );

    // Renamed and never enabled: the new name is reported, at the create.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.old (id int);\nalter table public.old rename to new;\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.new",
    );

    // A new partition of an enabled table.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.base (id int);\nalter table public.base enable row level security;\ncreate table public.child partition of public.base for values in (1);\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        3,
        "public.child",
    );

    // `create table ... as` is a table like any other.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.t as select 1;\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.t",
    );

    // A DO block with enable, but `t` explicitly disabled: High at disable.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.t (id int);\ndo $$ begin execute 'alter table public.t enable row level security'; end $$;\nalter table public.t disable row level security;\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        3,
        "public.t",
    );

    // Byte order puts 10_b.sql before 2_a.sql: enable then plain create -> off.
    let found = scan_case(&[
        (
            "supabase/migrations/10_b.sql",
            "alter table public.t enable row level security;\n",
        ),
        (
            "supabase/migrations/2_a.sql",
            "create table public.t (id int);\n",
        ),
    ]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/2_a.sql",
        1,
        "public.t",
    );

    // `fix.sql` does not match the migration name pattern and is judged alone.
    let found = scan_case(&[
        (
            "supabase/migrations/01_x.sql",
            "create table public.t (id int);\n",
        ),
        (
            "supabase/migrations/fix.sql",
            "alter table public.t enable row level security;\n",
        ),
    ]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.t",
    );

    // An unclosed comment after the create runs to EOF and does not panic.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.t (id int);\n/* enable row level security later\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.t",
    );

    // A UTF-8 BOM before the first statement is skipped.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "\u{feff}create table public.t (id int);\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.t",
    );

    // `set search_path` with a quoted string moves unqualified names.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "set search_path to 'app';\ncreate table t (id int);\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Low,
        "supabase/migrations/01_x.sql",
        2,
        "app.t",
    );
    assert!(has_assumption(f, "schema is exposed by the Data API"));

    // A quoted search_path change makes a later unqualified enable miss
    // public.t, leaving a real High.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.t (id int);\nset search_path to 'app';\nalter table t enable row level security;\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.t",
    );

    // An empty search_path leaves unqualified names unresolved.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.t (id int);\nset search_path = '';\nalter table t enable row level security;\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.t",
    );

    // Backslash-escaped quotes in E'...' strings do not hide later SQL.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.t (id int);\nselect E'it\\'s';\ncreate table public.u (id int);\n",
    )]);
    assert_eq!(found.len(), 2, "{found:#?}");
    let mut lines: Vec<(u32, String)> = found
        .iter()
        .map(|f| {
            let loc = f.location.as_ref().expect("location");
            (loc.line, f.evidence.join(" "))
        })
        .collect();
    lines.sort();
    assert_eq!(
        lines,
        vec![(1, "public.t".to_string()), (3, "public.u".to_string())]
    );

    // Dropping several tables removes every name, not only the first.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.a (id int);\ncreate table public.b (id int);\nalter table public.b enable row level security;\ndrop table public.a, public.b;\ncreate table public.b (id int);\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        5,
        "public.b",
    );
}

#[test]
fn unjudgeable_sql_makes_off_after_create_medium() {
    // DO block with execute format.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.t (id int);\ndo $$\nbegin\n  execute format('alter table %I enable row level security', 't');\nend\n$$;\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::Medium,
        Confidence::Low,
        "supabase/migrations/01_x.sql",
        1,
        "public.t",
    );
    assert!(
        has_assumption(f, "cannot be judged"),
        "expected unjudgeable Assumption: {:?}",
        f.assumptions
    );

    // The Supabase `rls_auto_enable()` function.
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.t (id int);\ncreate or replace function public.rls_auto_enable()\nreturns event_trigger\nlanguage plpgsql\nas $$\nbegin\n  execute format('alter table %I.%I enable row level security', 'public', 't');\nend;\n$$;\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::Medium,
        Confidence::Low,
        "supabase/migrations/01_x.sql",
        1,
        "public.t",
    );
    assert!(
        has_assumption(f, "cannot be judged"),
        "expected unjudgeable Assumption: {:?}",
        f.assumptions
    );
}

#[test]
fn gap_between_migrations_is_info_with_assumption() {
    // Created in one file, enabled in a later one.
    let found = scan_case(&[
        (
            "supabase/migrations/01_x.sql",
            "create table public.t (id int);\n",
        ),
        (
            "supabase/migrations/02_y.sql",
            "alter table public.t enable row level security;\n",
        ),
    ]);
    let f = only_one(&found);
    assert_row(
        f,
        LATER,
        Severity::Info,
        Confidence::Low,
        "supabase/migrations/01_x.sql",
        1,
        "public.t",
    );
    assert!(
        has_assumption(f, "applied at different times"),
        "expected gap Assumption: {:?}",
        f.assumptions
    );

    // Disabled in one file, enabled in a later one: location is the disable.
    let found = scan_case(&[
        (
            "supabase/migrations/01_x.sql",
            "create table public.t (id int);\nalter table public.t enable row level security;\n",
        ),
        (
            "supabase/migrations/02_y.sql",
            "alter table public.t disable row level security;\n",
        ),
        (
            "supabase/migrations/03_z.sql",
            "alter table public.t enable row level security;\n",
        ),
    ]);
    let f = only_one(&found);
    assert_row(
        f,
        LATER,
        Severity::Info,
        Confidence::Low,
        "supabase/migrations/02_y.sql",
        1,
        "public.t",
    );
    assert!(
        has_assumption(f, "applied at different times"),
        "expected gap Assumption: {:?}",
        f.assumptions
    );
}

#[test]
fn none_cases_produce_no_rls_findings() {
    let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        (
            "22 lines between create and enable",
            vec![(
                "supabase/migrations/01_x.sql",
                Box::leak(
                    format!(
                        "create table public.t (id int);\n{}\nalter table public.t enable row level security;\n",
                        "\n".repeat(22)
                    )
                    .into_boxed_str(),
                ),
            )],
        ),
        (
            "quoted public.a and unquoted A",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table \"public\".\"a\" (id int);\nalter table A enable row level security;\n",
            )],
        ),
        (
            "quoted name contains a semicolon",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table \"a;b\" (id int);\nalter table \"a;b\" enable row level security;\n",
            )],
        ),
        (
            "commented-out create",
            vec![(
                "supabase/migrations/01_x.sql",
                "-- create table public.t (id int);\n/* create table public.u (id int); */\n",
            )],
        ),
        (
            "drop table if exists multiple names cascade",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table public.t (id int);\ncreate table x (id int);\nalter table public.t enable row level security;\nalter table public.x enable row level security;\ndrop table if exists public.t, x cascade;\n",
            )],
        ),
        (
            "disable then enable in one file",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table public.t (id int);\nalter table public.t disable row level security;\nalter table public.t enable row level security;\n",
            )],
        ),
        (
            "second create table if not exists",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table public.t (id int);\nalter table public.t enable row level security;\ncreate table if not exists public.t (id int);\n",
            )],
        ),
        (
            "temp and temporary tables",
            vec![(
                "supabase/migrations/01_x.sql",
                "create temp table public.t (id int);\ncreate temporary table public.u (id int);\n",
            )],
        ),
        (
            "alter table if exists only with several actions",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table public.t (id int);\nalter table if exists only public.t add column x int, enable row level security, force row level security;\n",
            )],
        ),
        (
            "rename to then enable new name",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table public.t (id int);\nalter table public.t rename to u;\nalter table public.u enable row level security;\n",
            )],
        ),
        (
            "set schema then enable new schema",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table public.t (id int);\nalter table public.t set schema api;\nalter table api.t enable row level security;\n",
            )],
        ),
        (
            "set search_path then enable app.t",
            vec![(
                "supabase/migrations/01_x.sql",
                "set search_path to app;\ncreate table t (id int);\nalter table app.t enable row level security;\n",
            )],
        ),
        (
            "quoted set search_path then enable app.t",
            vec![(
                "supabase/migrations/01_x.sql",
                "set search_path to 'app';\ncreate table t (id int);\nalter table app.t enable row level security;\n",
            )],
        ),
        (
            "default quoted $user then public search_path",
            vec![(
                "supabase/migrations/01_x.sql",
                "set search_path to \"$user\", public;\ncreate table t (id int);\nalter table public.t enable row level security;\n",
            )],
        ),
        (
            "E-string with disable phrase is not SQL",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table public.t (id int);\nalter table public.t enable row level security;\nselect E'alter table public.t disable row level security';\n",
            )],
        ),
        (
            "a second plain create keeps the known state",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table t (id int);\nalter table t enable row level security;\ncreate table t (id int);\n",
            )],
        ),
        (
            "search_path ends with its file",
            vec![
                (
                    "supabase/migrations/01_x.sql",
                    "set search_path to app;\nselect 1;\n",
                ),
                (
                    "supabase/migrations/02_y.sql",
                    "create table t (id int);\nalter table public.t enable row level security;\n",
                ),
            ],
        ),
        (
            "reset search_path",
            vec![(
                "supabase/migrations/01_x.sql",
                "set search_path to app;\nreset search_path;\ncreate table t (id int);\nalter table public.t enable row level security;\n",
            )],
        ),
        (
            "drop schema x cascade removes state",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table x.t (id int);\ndrop schema x cascade;\n",
            )],
        ),
        (
            "create table inside a function body",
            vec![(
                "supabase/migrations/01_x.sql",
                "create or replace function public.f() returns void language plpgsql as $$\nbegin\n  create table public.t (id int);\nend;\n$$;\n",
            )],
        ),
        (
            "CRLF line endings",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table public.t (id int);\r\nalter table public.t enable row level security;\r\n",
            )],
        ),
        (
            "upper case keywords and names",
            vec![(
                "supabase/migrations/01_x.sql",
                "CREATE TABLE PUBLIC.T (ID INT);\nALTER TABLE PUBLIC.T ENABLE ROW LEVEL SECURITY;\n",
            )],
        ),
        (
            "no last semicolon",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table public.t (id int);\nalter table public.t enable row level security",
            )],
        ),
        (
            "SQL outside supabase/migrations",
            vec![
                ("db/schema.sql", "create table public.t (id int);\n"),
                ("supabase/seed.sql", "create table public.t (id int);\n"),
                (
                    "supabase/migrations/sub/deep.sql",
                    "create table public.t (id int);\n",
                ),
            ],
        ),
        (
            "line comment between words of enable",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table public.t (id int);\nalter table public.t enable -- note\nrow level security;\n",
            )],
        ),
        (
            "block comment between words of enable",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table public.t (id int);\nalter table public.t enable /* note */ row level security;\n",
            )],
        ),
        (
            "nested block comment between words of enable",
            vec![(
                "supabase/migrations/01_x.sql",
                "create table public.t (id int);\nalter table public.t enable /* outer /* inner */ still */ row level security;\n",
            )],
        ),
    ];

    for (name, files) in cases {
        let found = scan_case(&files);
        assert!(found.is_empty(), "case `{name}`: unexpected {found:#?}");
    }
}

#[test]
fn schema_outside_public_adds_assumption_and_lowers_confidence() {
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table api.t (id int);\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Low,
        "supabase/migrations/01_x.sql",
        1,
        "api.t",
    );
    assert!(
        f.assumptions
            .iter()
            .any(|a| a == "schema is exposed by the Data API"),
        "{:?}",
        f.assumptions
    );
}

#[test]
fn invalid_file_name_is_judged_alone_with_assumption() {
    let found = scan_case(&[(
        "supabase/migrations/pasted.sql",
        "create table public.t (id int);\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Low,
        "supabase/migrations/pasted.sql",
        1,
        "public.t",
    );
    assert!(
        f.assumptions
            .iter()
            .any(|a| a.contains("CLI does not apply")),
        "{:?}",
        f.assumptions
    );
}

#[test]
fn nested_project_folder_is_scanned_as_its_own_project() {
    let found = scan_case(&[(
        "apps/web/supabase/migrations/01_x.sql",
        "create table public.j (id int);\n",
    )]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "apps/web/supabase/migrations/01_x.sql",
        1,
        "public.j",
    );
}

#[test]
fn separate_migration_folders_are_separate_projects() {
    let found = scan_case(&[
        (
            "supabase/migrations/01_x.sql",
            "create table public.t (id int);\n",
        ),
        (
            "apps/web/supabase/migrations/02_y.sql",
            "alter table public.t enable row level security;\n",
        ),
    ]);
    let f = only_one(&found);
    assert_row(
        f,
        WITHOUT,
        Severity::High,
        Confidence::Medium,
        "supabase/migrations/01_x.sql",
        1,
        "public.t",
    );
}

#[test]
fn two_tables_in_one_file_have_different_fingerprints() {
    let found = scan_case(&[(
        "supabase/migrations/01_x.sql",
        "create table public.a (id int);\ncreate table public.b (id int);\n",
    )]);
    assert_eq!(found.len(), 2, "{found:#?}");
    assert_ne!(
        found[0].fingerprint, found[1].fingerprint,
        "tables must not share a Fingerprint: {found:#?}"
    );
}

#[test]
fn inline_and_zweiignore_suppression_move_the_finding() {
    let inline = "create table public.t (id int); -- zwei-ignore: client_exposure.supabase_table_without_rls reason\n";
    let report = scan(&[("supabase/migrations/01_x.sql", inline)]);
    assert!(rls_owned(&report).is_empty(), "{:#?}", report.findings);
    let sup = report
        .suppressed
        .iter()
        .find(|s| s.rule_id == WITHOUT)
        .unwrap_or_else(|| panic!("suppressed RLS Finding missing: {:#?}", report.suppressed));
    assert!(sup.source.contains("01_x.sql:1"), "{}", sup.source);

    let report = scan_files_with(
        &[(
            "supabase/migrations/01_x.sql",
            "create table public.t (id int);\n",
        )],
        Some("supabase/migrations/01_x.sql\n"),
        &mut |_| {},
    );
    assert!(rls_owned(&report).is_empty(), "{:#?}", report.findings);
    assert!(
        report.suppressed.iter().any(|s| s.rule_id == WITHOUT),
        "{:#?}",
        report.suppressed
    );
}

#[test]
fn one_finding_event_per_kept_rls_finding_before_finished() {
    let mut events = Vec::new();
    let report = scan_files_with(
        &[(
            "supabase/migrations/01_x.sql",
            "create table public.a (id int);\ncreate table public.b (id int);\n",
        )],
        None,
        &mut |event| events.push(event),
    );
    let found = rls_owned(&report);
    assert_eq!(found.len(), 2);
    let finding_events: Vec<&Finding> = events
        .iter()
        .filter_map(|e| match e {
            ScanEvent::Finding { finding } if is_rls_id(&finding.rule_id) => Some(finding),
            _ => None,
        })
        .collect();
    assert_eq!(finding_events.len(), found.len());
    let last = events.last().expect("events");
    assert!(matches!(last, ScanEvent::Finished { .. }));
    let finished_at = events
        .iter()
        .position(|e| matches!(e, ScanEvent::Finished { .. }))
        .unwrap();
    for (index, event) in events.iter().enumerate() {
        if matches!(event, ScanEvent::Finding { .. }) {
            assert!(index < finished_at, "Finding after Finished");
        }
    }
}

#[test]
fn rls_fixtures_through_public_scan_api() {
    let vulnerable = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/client/supabase_table_without_rls/vulnerable.sql"),
    )
    .expect("vulnerable fixture");
    let safe = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/client/supabase_table_without_rls/safe.sql"),
    )
    .expect("safe fixture");
    let path = "supabase/migrations/20240101000000_init.sql";
    let found = rls_owned(&scan(&[(path, &vulnerable)]));
    assert_eq!(found.len(), 1, "{found:#?}");
    assert_eq!(found[0].rule_id, WITHOUT);
    assert_eq!(found[0].severity, Severity::High);
    assert!(
        rls_owned(&scan(&[(path, &safe)])).is_empty(),
        "safe fixture must have no RLS Finding"
    );

    let gap_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/client/supabase_rls_enabled_later");
    let gap_01 = std::fs::read_to_string(gap_dir.join("vulnerable_01.sql")).expect("gap fixture 1");
    let gap_02 = std::fs::read_to_string(gap_dir.join("vulnerable_02.sql")).expect("gap fixture 2");
    let gap_safe = std::fs::read_to_string(gap_dir.join("safe.sql")).expect("gap safe fixture");
    let gap_found = rls_owned(&scan(&[
        ("supabase/migrations/20240101000000_init.sql", &gap_01),
        ("supabase/migrations/20240102000000_more.sql", &gap_02),
    ]));
    assert_eq!(gap_found.len(), 1, "{gap_found:#?}");
    assert_eq!(gap_found[0].rule_id, LATER);
    assert_eq!(gap_found[0].severity, Severity::Info);
    assert!(
        rls_owned(&scan(&[(
            "supabase/migrations/20240101000000_init.sql",
            &gap_safe
        )]))
        .is_empty(),
        "gap safe fixture must have no RLS Finding"
    );
}

fn time_scan(text: &str) -> (Duration, Vec<Finding>) {
    let files = vec![("supabase/migrations/01_x.sql".to_string(), text.to_string())];
    let start = Instant::now();
    let report =
        scan_files(files, target(), None, &ScanOpts::default(), &mut |_| {}).expect("scan_files");
    let elapsed = start.elapsed();
    (elapsed, rls_owned(&report))
}

fn plain_text(len: usize) -> String {
    let line = "pppppppppppppppppppp\n";
    line.repeat(len / line.len())
}

fn assert_linear(name: &str, pathological: &str) {
    let plain = plain_text(pathological.len());
    let (pathological_time, _) = time_scan(pathological);
    let (plain_time, _) = time_scan(&plain);
    let limit = plain_time
        .saturating_mul(25)
        .saturating_add(Duration::from_secs(2));
    assert!(
        pathological_time <= limit,
        "case `{name}`: took {pathological_time:?}, plain file took {plain_time:?}, limit {limit:?}"
    );
}

#[test]
fn one_megabyte_of_create_table_statements_finishes() {
    let mut text = String::with_capacity(1_100_000);
    let mut tables = 0usize;
    while text.len() < 1_000_000 {
        writeln!(text, "create table public.t{tables} (id int);").expect("write");
        tables += 1;
    }
    assert!(tables > 10_000);
    let plain = plain_text(text.len());
    let (pathological_time, found) = time_scan(&text);
    assert_eq!(found.len(), tables);
    let (plain_time, _) = time_scan(&plain);
    let limit = plain_time
        .saturating_mul(25)
        .saturating_add(Duration::from_secs(2));
    assert!(
        pathological_time <= limit,
        "case `distinct create table`: took {pathological_time:?}, plain file took {plain_time:?}, limit {limit:?}"
    );
}

#[test]
fn one_megabyte_of_unclosed_block_comment_finishes() {
    let text = "/*".repeat(500_000);
    assert_eq!(text.len(), 1_000_000);
    assert_linear("repeated /*", &text);
}

#[test]
fn one_megabyte_of_dollar_quotes_finishes() {
    let text = "$a$".repeat(333_334);
    assert!(text.len() >= 1_000_000);
    assert_linear("repeated $a$", &text);
}
