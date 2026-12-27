//! M5.2: `report::markdown::to_markdown` through the public API.

use zwei_core::report::markdown::to_markdown;
use zwei_core::{
    Area, Category, Exposure, Finding, HostInfo, Lang, Location, REPORT_VERSION, Report, Severity,
    Suppression, Target,
};

fn report(findings: Vec<Finding>) -> Report {
    Report {
        version: REPORT_VERSION,
        zwei_version: "9.9.9".to_string(),
        targets: vec![
            Target::Codebase {
                path: "/work/repo".to_string(),
                git_commit: Some("abc1234".to_string()),
                files_scanned: 3,
                coverage: zwei_core::Coverage::default(),
            },
            Target::CodingAgents {
                users: vec!["alice".to_string()],
                platform: "linux".to_string(),
            },
        ],
        started_at: 0,
        finished_at: 86_400,
        findings,
        attack_paths: vec![],
        baseline_hidden: None,
        applied_context: vec![],
        suppressed: vec![],
    }
}

fn loc(file: &str, line: u32, snippet: &[&str]) -> Location {
    Location {
        file: file.to_string(),
        line,
        column: 2,
        snippet: snippet.iter().map(|s| s.to_string()).collect(),
    }
}

fn code_fail(rule: &str, sev: Severity, exp: Exposure, title: &str) -> Finding {
    Finding::new(rule, Area::Code, Category::Secrets, sev, exp, title)
        .describe("Why it matters.")
        .fix("Do the fix.")
        .evidence("evidence line")
        .place(loc("src/a.js", 7, &["let a = 1;", "let b = 2;"]))
        .matched(zwei_core::fingerprint::Matched::Plain(rule))
        .cwe("CWE-798")
        .owasp("A07:2021")
        .cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")
        .fail()
}

fn agent(rule: &str, sev: Severity, exp: Exposure) -> zwei_core::FindingBuilder {
    Finding::new(rule, Area::CodingAgents, Category::Sandbox, sev, exp, rule)
        .subject(Some("alice"), rule)
        .cwe("CWE-250")
}

fn full() -> Report {
    let mut findings = vec![
        code_fail(
            "c.crit",
            Severity::Critical,
            Exposure::Internet,
            "Crit title",
        ),
        code_fail("c.high", Severity::High, Exposure::Repo, "High title"),
        code_fail("c.med", Severity::Medium, Exposure::Content, "Med title"),
        code_fail("c.low", Severity::Low, Exposure::Repo, "Low title"),
        code_fail("c.info", Severity::Info, Exposure::Internet, "Info outside"),
        code_fail(
            "c.sixth",
            Severity::Info,
            Exposure::Content,
            "Sixth outside",
        ),
        code_fail("c.net", Severity::High, Exposure::Network, "Network title"),
        code_fail("c.loc", Severity::Low, Exposure::Local, "Local title"),
        agent("a.pass", Severity::Low, Exposure::Local).pass(),
        agent("a.fail", Severity::Critical, Exposure::Local)
            .assume("Assumed local")
            .fail(),
        agent("a.err", Severity::Medium, Exposure::Local).error("Broke here"),
        agent("a.skip", Severity::Medium, Exposure::Local)
            .evidence("second line")
            .skipped("stored in SQLite"),
        agent("a.info", Severity::Info, Exposure::Local).info(),
    ];
    for (rule, sev, pass) in [
        ("h.pass", Severity::High, true),
        ("h.fail", Severity::Medium, false),
    ] {
        let b = Finding::new(
            rule,
            Area::Host,
            Category::Ssh,
            sev,
            Exposure::Network,
            if pass { "Host ok" } else { "Host bad" },
        );
        findings.push(if pass { b.pass() } else { b.fail() });
    }
    let mut r = report(findings);
    r.targets.push(Target::Host(HostInfo {
        hostname: "box".to_string(),
        os: "Linux".to_string(),
        kernel: "6.1".to_string(),
        euid: 0,
    }));
    r.applied_context = vec!["exposure.x = local".to_string()];
    r.suppressed = vec![Suppression {
        fingerprint: "f".repeat(64),
        rule_id: "c.supp".to_string(),
        source: ".zweiignore: fixtures/**".to_string(),
        reason: "test data".to_string(),
    }];
    r
}

/// Level-2 headings, in order.
fn sections(md: &str) -> Vec<String> {
    headings(md, "## ")
}

fn headings(md: &str, level: &str) -> Vec<String> {
    md.lines()
        .filter(|l| l.starts_with(level))
        .map(str::to_string)
        .collect()
}

fn has_hex64(s: &str) -> bool {
    let mut run = 0;
    for c in s.chars() {
        if c.is_ascii_hexdigit() {
            run += 1;
            if run >= 64 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// What a tiny Markdown scanner sees outside code.
struct Scan {
    prose: String,
    headings: usize,
    balanced: bool,
}

fn scan(md: &str) -> Scan {
    let mut prose = String::new();
    let mut headings = 0;
    let mut open: Option<usize> = None;
    for line in md.lines() {
        let ticks = line.chars().take_while(|c| *c == '`').count();
        match open {
            Some(n) => {
                if ticks >= n && line.chars().all(|c| c == '`') {
                    open = None;
                }
                continue;
            }
            None if ticks >= 3 => {
                open = Some(ticks);
                continue;
            }
            None => {}
        }
        let trimmed = line.trim_start_matches(' ');
        let hashes = trimmed.chars().take_while(|c| *c == '#').count();
        if line.len() - trimmed.len() <= 3
            && (1..=6).contains(&hashes)
            && (trimmed.len() == hashes || trimmed[hashes..].starts_with([' ', '\t']))
        {
            headings += 1;
        }
        prose.push_str(&strip_inline_code(line));
        prose.push('\n');
    }
    Scan {
        prose,
        headings,
        balanced: open.is_none(),
    }
}

fn strip_inline_code(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            i += 2; // backslash escape: drop both
            continue;
        }
        if c == '`' {
            let n = chars[i..].iter().take_while(|c| **c == '`').count();
            // Find the next run of exactly n backticks.
            let mut j = i + n;
            let mut closed = None;
            while j < chars.len() {
                if chars[j] == '`' {
                    let m = chars[j..].iter().take_while(|c| **c == '`').count();
                    if m == n {
                        closed = Some(j + m);
                        break;
                    }
                    j += m;
                } else {
                    j += 1;
                }
            }
            match closed {
                Some(end) => i = end,
                None => {
                    out.push_str(&"`".repeat(n));
                    i += n;
                }
            }
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

fn assert_safe(md: &str) -> Scan {
    let s = scan(md);
    assert!(s.balanced, "unbalanced code fences:\n{md}");
    let lower = s.prose.to_lowercase();
    for bad in ["![", "](", "://", "www.", "@octocat"] {
        assert!(!lower.contains(bad), "`{bad}` outside code:\n{}", s.prose);
    }
    let without_comments = s.prose.replace("@<!-- -->", "");
    let chars: Vec<char> = without_comments.chars().collect();
    for w in chars.windows(2) {
        assert!(
            !(w[0] == '<' && (w[1].is_ascii_alphabetic() || w[1] == '/' || w[1] == '!')),
            "HTML outside code:\n{}",
            s.prose
        );
    }
    s
}

#[test]
fn full_report_has_every_section_and_correct_numbers() {
    let md = to_markdown(&full(), Lang::En);
    assert!(md.starts_with("# Zweihander report\n"));
    assert_eq!(
        sections(&md),
        [
            "## Target and time",
            "## Executive summary",
            "## Findings",
            "## Skipped and info",
            "## Context and suppressions",
            "## Notes"
        ]
    );
    assert!(md.contains("`/work/repo`"));
    assert!(md.contains("`abc1234`"));
    assert!(md.contains("`alice`"));
    assert!(md.contains("`1970-01-02T00:00:00Z`"));
    assert!(md.contains("`9.9.9`"));

    // Matrix: rows internet, repo, content, network, local; cols crit..info.
    assert!(md.contains("| Exposure / Severity | Critical | High | Medium | Low | Info |"));
    assert!(md.contains("| internet | 1 | 0 | 0 | 0 | 1 |"), "{md}");
    assert!(md.contains("| repo | 0 | 1 | 0 | 1 | 0 |"));
    assert!(md.contains("| content | 0 | 0 | 1 | 0 | 1 |"));
    assert!(md.contains("| network | 0 | 1 | 1 | 0 | 0 |"));
    assert!(md.contains("| local | 1 | 0 | 0 | 1 | 0 |"));

    // Top 5 outside: crit, high, med, low, then an info; the sixth is out.
    let top = md
        .split("### Top Outside Findings")
        .nth(1)
        .unwrap()
        .split("### Hardening")
        .next()
        .unwrap();
    let order: Vec<usize> = [
        "Crit title",
        "High title",
        "Med title",
        "Low title",
        "Info outside",
    ]
    .iter()
    .map(|t| top.find(t).unwrap_or_else(|| panic!("{t} missing:\n{top}")))
    .collect();
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{top}");
    assert!(!top.contains("Sixth outside"));
    assert!(top.contains("`src/a.js:7:2`"));

    // Scores: Host 6/9 = 67, Coding Agents 1/11 = 9.
    assert!(md.contains("- Coding Agents: 9/100"));
    assert!(md.contains("- Host: 67/100"));
    assert!(!md.contains("- Code: "));

    // Findings: fail and error only, with all fields.
    let findings = md
        .split("## Findings")
        .nth(1)
        .unwrap()
        .split("## Skipped and info")
        .next()
        .unwrap();
    for t in [
        "Crit title",
        "Sixth outside",
        "Network title",
        "a.fail",
        "a.err",
        "Host bad",
    ] {
        assert!(findings.contains(&format!("#### {t}")), "{t}");
    }
    assert!(!findings.contains("a.pass") && !findings.contains("a.skip"));
    assert!(!findings.contains("a.info") && !findings.contains("Host ok"));
    for needle in [
        "- Severity: Critical",
        "- Exposure: internet",
        "- Confidence: high",
        "- Rule: `c.crit`",
        "- Location: `src/a.js:7:2`",
        "- CWE: `CWE-798`",
        "- OWASP: `A07:2021`",
        "- CVSS (estimate): `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`",
        "Why it matters.",
        "Do the fix.",
        "evidence line",
        "let b = 2;",
        "Assumed local",
        "Broke here",
    ] {
        assert!(findings.contains(needle), "{needle}");
    }
    // Outside Findings are listed first.
    assert!(findings.find("### Code").unwrap() < findings.find("### Coding Agents").unwrap());

    // Skipped and info.
    let rest = md
        .split("## Skipped and info")
        .nth(1)
        .unwrap()
        .split("## Context")
        .next()
        .unwrap();
    assert!(
        rest.contains("- Skipped: `a.skip` — a.skip (reason: `stored in SQLite`): `second line`\n"),
        "{rest}"
    );
    assert!(rest.contains("`a.info`"));
    assert!(!rest.contains("a.fail"));

    // Context and suppression.
    assert!(md.contains("`exposure.x = local`"));
    assert!(md.contains("`c.supp`") && md.contains("`.zweiignore: fixtures/**`"));
    assert!(md.contains("`test data`"));
    assert!(md.trim_end().ends_with("not a CVSS score."));
    assert_safe(&md);
}

#[test]
fn empty_report_keeps_every_section_without_broken_tables() {
    let mut r = report(vec![]);
    r.targets.clear();
    for lang in [Lang::En, Lang::Id] {
        let md = to_markdown(&r, lang);
        assert_eq!(sections(&md).len(), 6, "{md}");
        let none = if lang == Lang::En {
            "none"
        } else {
            "tidak ada"
        };
        assert!(md.contains(&format!("\n{none}\n")));
        // The matrix is a complete table: header, separator, 5 rows, equal columns.
        let rows: Vec<&str> = md.lines().filter(|l| l.starts_with('|')).collect();
        assert_eq!(rows.len(), 7, "{md}");
        assert!(rows.iter().all(|r| r.matches('|').count() == 7), "{md}");
        assert!(
            rows[2..]
                .iter()
                .all(|r| r.contains("| 0 | 0 | 0 | 0 | 0 |"))
        );
        assert_safe(&md);
    }
    // Context section says "none" in both subsections.
    let md = to_markdown(&r, Lang::En);
    let ctx = md.split("## Context and suppressions").nth(1).unwrap();
    assert_eq!(ctx.matches("\nnone\n").count(), 2);
}

#[test]
fn no_fingerprint_appears() {
    let r = full();
    let md = to_markdown(&r, Lang::En);
    for f in &r.findings {
        assert!(!md.contains(&f.fingerprint));
    }
    for s in &r.suppressed {
        assert!(!md.contains(&s.fingerprint));
    }
    assert!(!has_hex64(&md));
}

const EVIL: &[&str] = &[
    "![x](http://evil.dev/x)",
    "<img src=x>",
    "```",
    "`",
    "a|b",
    "line1\n# heading\nline3",
    "</details>",
    "x\u{202E}y",
    "``` \n```` ",
    "<!-- c -->",
    "[l](http://evil.dev)",
    // Longer fences are needed here: markup behind a run of backticks.
    "`` <img src=x> ``",
    "a ``` ![x](http://evil.dev/x) ``` b",
    "visit https://evil.dev/x or www.evil.dev or ftp://evil.dev",
    "WWW.evil.dev @octocat",
];

fn injected(evil: &str) -> Report {
    let f = Finding::new(
        "r.evil",
        Area::Code,
        Category::Secrets,
        Severity::High,
        Exposure::Repo,
        evil,
    )
    .describe(evil)
    .fix(evil)
    .evidence(evil)
    .evidence("<img src=after>")
    .evidence("``")
    .place(loc(evil, 1, &[evil, "<img src=after>", "`"]))
    .matched(zwei_core::fingerprint::Matched::Plain("m"))
    .assume(evil)
    .fail();
    let skipped = Finding::new(
        "r.skip",
        Area::Code,
        Category::Secrets,
        Severity::Low,
        Exposure::Repo,
        evil,
    )
    .skipped(evil);
    let mut r = report(vec![f, skipped]);
    r.targets = vec![
        Target::Codebase {
            path: evil.to_string(),
            git_commit: Some(evil.to_string()),
            files_scanned: 1,
            coverage: zwei_core::Coverage::default(),
        },
        Target::CodingAgents {
            users: vec![evil.to_string()],
            platform: evil.to_string(),
        },
    ];
    r.zwei_version = evil.to_string();
    r.applied_context = vec![evil.to_string()];
    r.suppressed = vec![Suppression {
        fingerprint: "a".repeat(64),
        rule_id: evil.to_string(),
        source: evil.to_string(),
        reason: evil.to_string(),
    }];
    r
}

#[test]
fn injection_cannot_escape_code_or_make_markup() {
    let benign = to_markdown(&injected("benign"), Lang::En);
    let benign_headings = scan(&benign).headings;
    for evil in EVIL {
        for lang in [Lang::En, Lang::Id] {
            let md = to_markdown(&injected(evil), lang);
            let s = assert_safe(&md);
            assert_eq!(
                s.headings, benign_headings,
                "extra heading for {evil:?}:\n{md}"
            );
            assert!(!md.contains('\u{202E}'));
            assert!(!has_hex64(&md));
            // Table rows are only the matrix.
            assert_eq!(md.lines().filter(|l| l.starts_with('|')).count(), 7);
        }
    }
    let md = to_markdown(&injected("x\u{202E}y"), Lang::En);
    assert!(md.contains("\\u{202E}"));
}

#[test]
fn en_and_id_differ_on_every_section_heading() {
    let r = full();
    let en = sections(&to_markdown(&r, Lang::En));
    let id = sections(&to_markdown(&r, Lang::Id));
    assert_eq!(en.len(), 6);
    assert_eq!(id.len(), 6);
    for (e, i) in en.iter().zip(&id) {
        assert_ne!(e, i);
    }
    // Subheadings too, except the ones that name an Area.
    let r = report(vec![]);
    let en = headings(&to_markdown(&r, Lang::En), "### ");
    let id = headings(&to_markdown(&r, Lang::Id), "### ");
    assert_eq!(en.len(), 5);
    assert_eq!(id.len(), 5);
    for (e, i) in en.iter().zip(&id) {
        assert_ne!(e, i);
    }
    let r = full();
    let id_md = to_markdown(&r, Lang::Id);
    assert!(id_md.contains("| Exposure / Severity | Critical | High | Medium | Low | Info |"));
    assert!(id_md.contains("estimasi"));
    assert!(to_markdown(&r, Lang::En).contains("estimate"));
    assert!(id_md.trim_end().ends_with("bukan skor CVSS."));
}

#[test]
fn inline_code_shows_a_pipe_as_it_is() {
    let mut r = report(vec![]);
    r.applied_context = vec!["a|b".into()];
    assert!(to_markdown(&r, Lang::En).contains("- `a|b`\n"));
}

#[test]
fn the_order_of_findings_in_the_report_does_not_matter() {
    let mut reversed = full();
    reversed.findings.reverse();
    assert_eq!(
        to_markdown(&reversed, Lang::En),
        to_markdown(&full(), Lang::En)
    );
}
