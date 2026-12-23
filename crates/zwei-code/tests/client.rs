//! Acceptance tests for M2.5: Client exposure Rules (env publik, Supabase, Firebase).

use std::path::PathBuf;

use zwei_code::rules::{Rule, embedded_rules};
use zwei_code::secrets::scan_text;
use zwei_code::{ScanOpts, scan_files};
use zwei_core::report::markdown::to_markdown;
use zwei_core::{Category, Confidence, Exposure, Finding, Lang, Report, Severity, Target};

fn fixture(rule: &str, name: &str) -> String {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        "client",
        rule,
        name,
    ]
    .iter()
    .collect();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn rules() -> Vec<Rule> {
    embedded_rules().expect("embedded rules load")
}

fn scan_as(rule: &str, name: &str, rel_path: &str) -> Vec<Finding> {
    scan_text(&rules(), rel_path, &fixture(rule, name), Lang::En)
}

fn of_rule<'a>(findings: &'a [Finding], rule_id: &str) -> Vec<&'a Finding> {
    findings.iter().filter(|f| f.rule_id == rule_id).collect()
}

#[track_caller]
fn assert_vulnerable(rule: &str, rule_id: &str, name: &str, rel_path: &str, expected: usize) {
    let findings = scan_as(rule, name, rel_path);
    let hits = of_rule(&findings, rule_id);
    assert_eq!(
        hits.len(),
        expected,
        "{rule_id} must match {name} {expected} time(s), got {}: {findings:#?}",
        hits.len()
    );
}

#[track_caller]
fn assert_safe(rule: &str, rule_id: &str, name: &str, rel_path: &str) {
    let findings = scan_as(rule, name, rel_path);
    assert!(
        of_rule(&findings, rule_id).is_empty(),
        "{rule_id} must not match {name} at {rel_path}: {findings:#?}"
    );
}

/// No snippet line or evidence line of `findings` contains any of `values`.
#[track_caller]
fn assert_masked(findings: &[Finding], values: &[&str]) {
    for f in findings {
        let snippet = f.location.iter().flat_map(|l| l.snippet.iter());
        for line in snippet.chain(f.evidence.iter()) {
            for v in values {
                assert!(
                    !line.contains(v),
                    "{} printed {v:?} unmasked in {line:?}",
                    f.rule_id
                );
            }
        }
    }
}

const FOUR_CLIENT_RULES: [&str; 4] = [
    "client_exposure.public_env_secret",
    "client_exposure.public_env_secret_reference",
    "client_exposure.supabase_service_role_client",
    "client_exposure.supabase_service_role_reference",
];

fn scan_report(path: &str, text: &str) -> Report {
    let target = Target::Codebase {
        path: ".".into(),
        git_commit: None,
        files_scanned: 0,
    };
    scan_files(
        vec![(path.to_string(), text.to_string())],
        target,
        None,
        &ScanOpts::default(),
        &mut |_| {},
    )
    .expect("scan_files")
}

fn client_findings(report: &Report) -> Vec<&Finding> {
    report
        .findings
        .iter()
        .filter(|f| FOUR_CLIENT_RULES.contains(&f.rule_id.as_str()))
        .collect()
}

fn fake_value() -> String {
    format!("FAKE{}", "AbCd1234EfGh5678")
}

fn fake_jwt() -> String {
    [
        "eyJ",
        "FAKEheader",
        ".",
        "eyJ",
        "FAKEpayload",
        ".",
        "FAKEsignature",
    ]
    .concat()
}

fn fake_supabase_key() -> String {
    format!("{}_FAKEsupabaseSecretKey123", ["sb", "secret"].join("_"))
}

#[derive(Clone, Copy)]
struct ExpectedClientFinding {
    rule_id: &'static str,
    severity: Severity,
    confidence: Confidence,
    line: u32,
}

fn critical_public(line: u32) -> ExpectedClientFinding {
    ExpectedClientFinding {
        rule_id: "client_exposure.public_env_secret",
        severity: Severity::Critical,
        confidence: Confidence::High,
        line,
    }
}

fn critical_supabase(line: u32) -> ExpectedClientFinding {
    ExpectedClientFinding {
        rule_id: "client_exposure.supabase_service_role_client",
        severity: Severity::Critical,
        confidence: Confidence::Medium,
        line,
    }
}

/// Every Critical row of the issue: a credential value in a public env var or
/// client code gives exactly one Finding from the four client Rules, with the
/// right fields and line, and the value is masked in Report JSON and Markdown.
#[test]
fn critical_rows_require_a_value_and_mask_it() {
    let v = fake_value();
    let j = fake_jwt();
    let sb = fake_supabase_key();
    let bcrypt = ["$2b$10$", "FAKE", "hash.abc"].concat();
    let underscored = format!("_{v}");

    struct Case {
        name: &'static str,
        path: &'static str,
        text: String,
        value: String,
        expected: ExpectedClientFinding,
    }

    let cases = vec![
        Case {
            name: "env unquoted value",
            path: ".env",
            text: format!("NEXT_PUBLIC_SECRET_KEY={v}\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "env double-quoted value",
            path: ".env",
            text: format!("NEXT_PUBLIC_SECRET_KEY=\"{v}\"\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "env single-quoted value",
            path: ".env",
            text: format!("NEXT_PUBLIC_SECRET_KEY='{v}'\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "env value after blank lines",
            path: ".env",
            text: format!("\n\nNEXT_PUBLIC_SECRET_KEY={v}\n"),
            value: v.clone(),
            expected: critical_public(3),
        },
        Case {
            name: "env export private key",
            path: ".env",
            text: format!("export VITE_PRIVATE_KEY={v}\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "env private api key",
            path: ".env",
            text: format!("VITE_PRIVATE_API_KEY={v}\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "env public service role key",
            path: ".env",
            text: format!("PUBLIC_SERVICE_ROLE_KEY={j}\n"),
            value: j.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "env stripe secret with underscore value",
            path: ".env",
            text: format!("VITE_STRIPE_SECRET={underscored}\n"),
            value: underscored.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "env client secret prod",
            path: ".env",
            text: format!("VITE_CLIENTSECRET_PROD={v}\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "env app secret bcrypt hash",
            path: ".env",
            text: format!("NEXT_PUBLIC_APP_SECRET={bcrypt}\n"),
            value: bcrypt.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "compose list env value",
            path: "docker-compose.yml",
            text: format!("- NEXT_PUBLIC_APP_SECRET={v}\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "compose quoted mapping value",
            path: "docker-compose.yml",
            text: format!("NEXT_PUBLIC_APP_SECRET: \"{v}\"\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "dockerfile env value",
            path: "Dockerfile",
            text: format!("ENV NEXT_PUBLIC_APP_SECRET={v}\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "code spaced assignment",
            path: "src/config.ts",
            text: format!("NEXT_PUBLIC_SECRET_KEY = \"{v}\";\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "code colon single-quoted token",
            path: "src/config.ts",
            text: format!("VITE_PRIVATE_TOKEN: '{v}',\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "code quoted key assignment",
            path: "src/config.ts",
            text: format!("\"VITE_PRIVATE_TOKEN\": \"{v}\",\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "code typed assignment",
            path: "src/config.ts",
            text: format!("NEXT_PUBLIC_SECRET: string = \"{v}\";\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "code template string value",
            path: "src/config.ts",
            text: format!("NEXT_PUBLIC_SECRET_KEY = `{v}`;\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "code assignment in comment",
            path: "src/config.ts",
            text: format!("// NEXT_PUBLIC_SECRET_KEY = \"{v}\"\n"),
            value: v.clone(),
            expected: critical_public(1),
        },
        Case {
            name: "client sb_secret literal",
            path: "src/App.tsx",
            text: format!("\"{sb}\"\n"),
            value: sb.clone(),
            expected: critical_supabase(1),
        },
        Case {
            name: "client service_role jwt",
            path: "src/App.tsx",
            text: format!("service_role: \"{j}\",\n"),
            value: j.clone(),
            expected: critical_supabase(1),
        },
        Case {
            name: "client supabase env literal",
            path: "src/App.tsx",
            text: format!("SUPABASE_SERVICE_ROLE_KEY = \"{j}\";\n"),
            value: j.clone(),
            expected: critical_supabase(1),
        },
        Case {
            name: "client serviceRoleKey single quote",
            path: "src/App.tsx",
            text: format!("serviceRoleKey = '{j}';\n"),
            value: j.clone(),
            expected: critical_supabase(1),
        },
        Case {
            name: "client typed service role key",
            path: "src/App.tsx",
            text: format!("SERVICE_ROLE_KEY: string = \"{j}\";\n"),
            value: j.clone(),
            expected: critical_supabase(1),
        },
        Case {
            name: "client service role gets sb_secret key",
            path: "src/App.tsx",
            text: format!("SERVICE_ROLE = \"{sb}\";\n"),
            value: sb.clone(),
            expected: critical_supabase(1),
        },
        Case {
            name: "client service role assignment in comment",
            path: "src/App.tsx",
            text: format!("// const serviceRole = \"{j}\"\n"),
            value: j.clone(),
            expected: critical_supabase(1),
        },
    ];

    for case in cases {
        let report = scan_report(case.path, &case.text);
        let hits = client_findings(&report);
        assert_eq!(
            hits.len(),
            1,
            "case `{}`: expected one Finding from the four Rules",
            case.name
        );
        let hit = hits[0];
        assert_eq!(
            hit.rule_id, case.expected.rule_id,
            "case `{}`: rule id",
            case.name
        );
        assert_eq!(
            hit.severity, case.expected.severity,
            "case `{}`: severity",
            case.name
        );
        assert_eq!(
            hit.confidence, case.expected.confidence,
            "case `{}`: confidence",
            case.name
        );
        assert_eq!(
            hit.location.as_ref().expect("location").line,
            case.expected.line,
            "case `{}`: line",
            case.name
        );
        for line in hit
            .evidence
            .iter()
            .chain(hit.location.as_ref().expect("location").snippet.iter())
        {
            assert!(
                !line.contains(&case.value),
                "case `{}`: value leaked in the Finding",
                case.name
            );
        }
        let json = serde_json::to_string(&report).expect("serialize report");
        assert!(
            !json.contains(&case.value),
            "case `{}`: value leaked in JSON",
            case.name
        );
        let markdown = to_markdown(&report, Lang::En);
        assert!(
            !markdown.contains(&case.value),
            "case `{}`: value leaked in Markdown",
            case.name
        );
    }
}

/// Code without blanks around `=` is not a value, and a value that looks like
/// it is still one.
#[test]
fn unspaced_code_is_not_a_public_secret_value() {
    let v = fake_value();
    let cases = [
        ("strict comparison", "if(NAME===undefined){}".to_string(), 0),
        (
            "comparison with a name",
            "if(NAME==other.value){}".to_string(),
            0,
        ),
        ("arrow", "const f = NAME=>fetchIt".to_string(), 0),
        (
            "JSX expression",
            "<Cfg NAME={secretValue1} />".to_string(),
            0,
        ),
        ("call", "NAME=getSecret()".to_string(), 0),
        (
            "call with an argument",
            "NAME=vault.read(name)".to_string(),
            0,
        ),
        (
            "quoted value that starts with =",
            format!("NAME=\"={v}\""),
            1,
        ),
        ("value that starts with a brace", format!("NAME={{{v}"), 1),
        ("value with a parenthesis", format!("NAME={v}(x1"), 1),
    ];
    for (name, text, want) in cases {
        let text = text.replace("NAME", "NEXT_PUBLIC_API_SECRET");
        let report = scan_report("src/config.tsx", &text);
        let critical = client_findings(&report)
            .into_iter()
            .filter(|f| f.severity == Severity::Critical)
            .count();
        assert_eq!(critical, want, "case `{name}`");
    }
    let report = scan_report(
        "src/config.ts",
        "if(process.env.NEXT_PUBLIC_API_SECRET===undefined){}",
    );
    let found = client_findings(&report);
    assert_eq!(found.len(), 1, "unspaced reference");
    assert_eq!(found[0].severity, Severity::Low, "unspaced reference");
}

/// `secret_group` on each Critical Rule puts the value in the file's secret
/// list, so the same value repeated on a nearby line stays masked even where
/// no sensitive key names it.
#[test]
fn critical_rule_secret_group_masks_nearby_occurrences() {
    let v = fake_value();
    let j = fake_jwt();
    let cases = [
        (
            "public env value repeated nearby",
            "client_exposure.public_env_secret",
            "src/config.ts",
            format!("NEXT_PUBLIC_SECRET_KEY = \"{v}\";\necho \"{v}\";\n"),
            v.clone(),
        ),
        (
            "supabase service role value repeated nearby",
            "client_exposure.supabase_service_role_client",
            "src/App.tsx",
            format!("service_role: \"{j}\"\nconsole.log(\"{j}\");\n"),
            j.clone(),
        ),
    ];
    for (name, rule_id, path, text, value) in cases {
        let selected: Vec<Rule> = rules().into_iter().filter(|r| r.id == rule_id).collect();
        let findings = scan_text(&selected, path, &text, Lang::En);
        assert_eq!(
            findings.len(),
            1,
            "case `{name}`: expected one Finding from the selected Rule"
        );
        let snippet = findings[0]
            .location
            .as_ref()
            .expect("location")
            .snippet
            .join("\n");
        assert!(
            !snippet.contains(&value),
            "case `{name}`: value leaked in snippet"
        );
        assert!(
            !findings[0].evidence.iter().any(|l| l.contains(&value)),
            "case `{name}`: value leaked in evidence"
        );
    }
}

/// Every Low row of the issue: a suspicious reference without a value is Low
/// and never Critical.
#[test]
fn low_reference_rows_are_low_and_never_critical() {
    let pub_ref = "client_exposure.public_env_secret_reference";
    let supa_ref = "client_exposure.supabase_service_role_reference";
    let cases = [
        (
            "code process.env reference",
            "src/config.ts",
            "const key = process.env.NEXT_PUBLIC_SECRET_KEY;\n",
            pub_ref,
        ),
        (
            "code import.meta.env reference",
            "src/config.ts",
            "const key = import.meta.env.VITE_PRIVATE_TOKEN;\n",
            pub_ref,
        ),
        (
            "code bracketed env reference",
            "src/config.ts",
            "const key = process.env['NEXT_PUBLIC_API_SECRET'];\n",
            pub_ref,
        ),
        (
            "code comparison reference",
            "src/config.ts",
            "if (process.env.NEXT_PUBLIC_SECRET_KEY === undefined) {}\n",
            pub_ref,
        ),
        (
            "code unspaced comparison reference",
            "src/config.ts",
            "if(process.env.NEXT_PUBLIC_SECRET_KEY===undefined) {}\n",
            pub_ref,
        ),
        (
            "code unspaced comparison with variable",
            "src/config.ts",
            "if(process.env.NEXT_PUBLIC_SECRET_KEY===someVariable) {}\n",
            pub_ref,
        ),
        (
            "code assignment from env",
            "src/config.ts",
            "NEXT_PUBLIC_API_SECRET: process.env.NEXT_PUBLIC_API_SECRET,\n",
            pub_ref,
        ),
        (
            "code assignment from braced reference",
            "src/config.ts",
            "NEXT_PUBLIC_API_SECRET=${API_SECRET}\n",
            pub_ref,
        ),
        (
            "code assignment from dollar reference",
            "src/config.ts",
            "NEXT_PUBLIC_API_SECRET=$API_SECRET\n",
            pub_ref,
        ),
        (
            "code assignment from default reference",
            "src/config.ts",
            "NEXT_PUBLIC_API_SECRET: ${API_SECRET:-}\n",
            pub_ref,
        ),
        (
            "sveltekit public import",
            "src/lib/keys.ts",
            "import { PUBLIC_SECRET_KEY } from '$env/static/public';\n",
            pub_ref,
        ),
        (
            "client process.env supabase reference",
            "src/App.tsx",
            "const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n",
            supa_ref,
        ),
        (
            "client bracketed supabase reference",
            "src/App.tsx",
            "const key = process.env[\"SUPABASE_SERVICE_ROLE_KEY\"];\n",
            supa_ref,
        ),
    ];

    for (name, path, text, want) in cases {
        let report = scan_report(path, text);
        let hits = client_findings(&report);
        assert_eq!(
            hits.len(),
            1,
            "case `{name}`: expected one Finding from the four Rules"
        );
        let hit = hits[0];
        assert_eq!(hit.rule_id, want, "case `{name}`: rule id");
        assert_eq!(hit.severity, Severity::Low, "case `{name}`: severity");
        assert_eq!(
            hit.confidence,
            Confidence::Medium,
            "case `{name}`: confidence"
        );
        assert_eq!(
            hit.location.as_ref().expect("location").line,
            1,
            "case `{name}`: line"
        );
    }
}

/// Every No Finding row of the issue: mentions, safe names and placeholders
/// produce no Finding from the four client Rules.
#[test]
fn mentions_and_names_without_values_have_no_finding_from_the_four_rules() {
    let j = fake_jwt();
    let sb = fake_supabase_key();
    let empty_prefix = ["sb", "secret", ""].join("_");
    let cases: Vec<(&str, &str, String)> = vec![
        (
            "reproduction README mention",
            "README.md",
            "Never set NEXT_PUBLIC_SECRET in a browser.\n".to_string(),
        ),
        (
            "reproduction private mode name",
            "config.env",
            "VITE_PRIVATE_MODE=false\n".to_string(),
        ),
        (
            "reproduction client comment mention",
            "components/panel.tsx",
            "// never use service_role here\n".to_string(),
        ),
        (
            "markdown secret assignment placeholder",
            "README.md",
            "NEXT_PUBLIC_SECRET_KEY=your-key\n".to_string(),
        ),
        (
            "markdown env reference",
            "README.md",
            "process.env.NEXT_PUBLIC_SECRET_KEY\n".to_string(),
        ),
        (
            "env private beta name",
            ".env",
            "VITE_PRIVATE_BETA_NAME=summer-launch-1\n".to_string(),
        ),
        (
            "env private policy url",
            ".env",
            "NEXT_PUBLIC_PRIVATE_POLICY_URL=/legal/private-policy\n".to_string(),
        ),
        (
            "env secret santa name",
            ".env",
            "NEXT_PUBLIC_SECRET_SANTA=enabled-2026\n".to_string(),
        ),
        (
            "env secret name var",
            ".env",
            "NEXT_PUBLIC_SECRET_NAME=prod-db-main\n".to_string(),
        ),
        (
            "env show secret disabled",
            ".env",
            "NEXT_PUBLIC_SHOW_SECRET=disabled\n".to_string(),
        ),
        (
            "env supabase service role key",
            ".env",
            format!("SUPABASE_SERVICE_ROLE_KEY={j}\n"),
        ),
        (
            "env empty secret key",
            ".env",
            "NEXT_PUBLIC_SECRET_KEY=\n".to_string(),
        ),
        (
            "env changeme placeholder",
            ".env",
            "NEXT_PUBLIC_SECRET_KEY=changeme-please\n".to_string(),
        ),
        (
            "env angle placeholder",
            ".env",
            "NEXT_PUBLIC_SECRET_KEY=<your-secret>\n".to_string(),
        ),
        (
            "env asterisk placeholder",
            ".env",
            "NEXT_PUBLIC_SECRET_KEY=********\n".to_string(),
        ),
        (
            "env example put your key",
            ".env.example",
            "NEXT_PUBLIC_SECRET_KEY=put_your_key_here\n".to_string(),
        ),
        (
            "code zod schema",
            "src/config.ts",
            "NEXT_PUBLIC_API_SECRET: z.string().min(1),\n".to_string(),
        ),
        (
            "code readonly typed field",
            "src/config.ts",
            "readonly VITE_API_SECRET: string\n".to_string(),
        ),
        (
            "code variable assignment",
            "src/config.ts",
            "NEXT_PUBLIC_API_SECRET: serverSecret,\n".to_string(),
        ),
        (
            "code comment mention",
            "src/config.ts",
            "// NEXT_PUBLIC_SECRET is not allowed here\n".to_string(),
        ),
        (
            "code comparison literal",
            "src/config.ts",
            "NEXT_PUBLIC_SECRET === \"undefined-value\"\n".to_string(),
        ),
        (
            "code arrow after public secret name",
            "src/config.ts",
            format!("const fn = NEXT_PUBLIC_SECRET_KEY=>{};\n", fake_value()),
        ),
        (
            "jsx expression value",
            "src/config.ts",
            format!("NEXT_PUBLIC_SECRET={{{}}};\n", fake_value()),
        ),
        (
            "client service role type",
            "src/App.tsx",
            "service_role: string,\n".to_string(),
        ),
        (
            "client role comparison",
            "src/App.tsx",
            "role === \"service_role\"\n".to_string(),
        ),
        (
            "client service role placeholder",
            "src/App.tsx",
            "service_role: \"your-service-role-key-here\",\n".to_string(),
        ),
        (
            "client apikey variable",
            "src/App.tsx",
            "\"apikey\": serviceRoleKey\n".to_string(),
        ),
        (
            "client sb_secret prefix only",
            "src/App.tsx",
            format!("\"{empty_prefix}\"\n"),
        ),
        (
            "client sb_secret ellipsis",
            "src/App.tsx",
            format!("\"{empty_prefix}...\"\n"),
        ),
        (
            "client supabase anon key",
            "src/App.tsx",
            "NEXT_PUBLIC_SUPABASE_ANON_KEY\n".to_string(),
        ),
        (
            "server pages api reference",
            "pages/api/x.ts",
            "const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n".to_string(),
        ),
        (
            "server pages api literal sb_secret",
            "pages/api/x.ts",
            format!("const key = \"{sb}\";\n"),
        ),
        (
            "server app router reference",
            "src/app/api/route.ts",
            "const key = process.env.SUPABASE_SERVICE_ROLE_KEY;\n".to_string(),
        ),
        (
            "server app router literal sb_secret",
            "src/app/api/route.ts",
            format!("const key = \"{sb}\";\n"),
        ),
    ];

    for (name, path, text) in &cases {
        let report = scan_report(path, text);
        let hits = client_findings(&report);
        assert!(
            hits.is_empty(),
            "case `{name}`: expected no Finding from the four Rules"
        );
    }
}

/// A literal secret in a comment is still found by a `secrets.*` Rule.
#[test]
fn literal_secret_in_a_comment_is_still_found_by_a_secrets_rule() {
    let token = format!(
        "{}FAKEAbCdEfGhIjKlMnOpQrStUvWxYz012345",
        ["ghp", ""].join("_")
    );
    let report = scan_report("src/config.ts", &format!("// {token}\n"));
    let found: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "secrets.github_pat")
        .collect();
    assert_eq!(
        found.len(),
        1,
        "case `comment github token`: expected one secrets.github_pat Finding"
    );
    assert_eq!(
        found[0].severity,
        Severity::Critical,
        "case `comment github token`: severity"
    );
    let json = serde_json::to_string(&report).expect("serialize report");
    assert!(
        !json.contains(&token),
        "case `comment github token`: value leaked in JSON"
    );
}

#[test]
fn public_env_secret_detects_secret_named_public_vars() {
    let id = "client_exposure.public_env_secret";
    assert_vulnerable("public_env_secret", id, "assigned.ts", "src/config.ts", 2);
    assert_safe("public_env_secret", id, "safe.tsx", "src/app.tsx");
}

/// A public secret var committed in a .env* file ships to the browser too,
/// so .env* is scanned, and the value is masked through `secret_group`.
#[test]
fn public_env_secret_scans_dotenv_and_masks_the_value() {
    let id = "client_exposure.public_env_secret";
    let values = ["FAKEsecretvalue123", "FAKEprivate", "FAKErole"];
    for rel in [".env", ".env.local", ".env.production", "apps/web/.env"] {
        assert_vulnerable("public_env_secret", id, "vulnerable.env", rel, 3);
        assert_masked(
            &scan_as("public_env_secret", "vulnerable.env", rel),
            &values,
        );
        assert_safe("public_env_secret", id, "safe.env", rel);
    }
}

#[test]
fn public_env_secret_masks_values_assigned_in_code() {
    let id = "client_exposure.public_env_secret";
    assert_vulnerable("public_env_secret", id, "assigned.ts", "src/config.ts", 2);
    let findings = scan_as("public_env_secret", "assigned.ts", "src/config.ts");
    assert_masked(
        &findings,
        &["FAKEassignedSecretValue", "FAKEyamlStyleToken"],
    );
}

#[test]
fn public_env_secret_reference_is_low() {
    let id = "client_exposure.public_env_secret_reference";
    assert_vulnerable(
        "public_env_secret_reference",
        id,
        "vulnerable.tsx",
        "src/app.tsx",
        3,
    );
    assert_vulnerable(
        "public_env_secret_reference",
        id,
        "assigned.ts",
        "src/config.ts",
        1,
    );
    assert_safe("public_env_secret_reference", id, "safe.tsx", "src/app.tsx");
    let findings = scan_as(
        "public_env_secret_reference",
        "vulnerable.tsx",
        "src/app.tsx",
    );
    for hit in of_rule(&findings, id) {
        assert_eq!(hit.severity, Severity::Low, "reference severity");
        assert_eq!(hit.confidence, Confidence::Medium, "reference confidence");
    }
    let compare = scan_as(
        "public_env_secret_reference",
        "assigned.ts",
        "src/config.ts",
    );
    let hit = of_rule(&compare, id)
        .into_iter()
        .next()
        .expect("finding on comparison line");
    assert_eq!(
        hit.location.as_ref().expect("location").line,
        1,
        "comparison line"
    );
    assert!(
        hit.evidence
            .iter()
            .any(|l| l.contains("NEXT_PUBLIC_SECRET_KEY")),
        "reference evidence carries the name"
    );
}

#[test]
fn supabase_service_role_client_flags_only_client_files() {
    let id = "client_exposure.supabase_service_role_client";
    for rel in [
        "components/keys.tsx",
        "src/components/keys.ts",
        "src/App.svelte",
        "src/App.vue",
        "src/App.jsx",
        "pages/index.ts",
        "src/pages/index.ts",
        "app/page.ts",
        "src/app/dashboard/page.ts",
        "apps/web/app/page.js",
    ] {
        assert_vulnerable("supabase_service_role_client", id, "key.tsx", rel, 2);
    }
    // The same service role key is expected in server-only files, including
    // pages/api below a src/ or monorepo folder.
    for rel in [
        "src/routes/api/+server.ts",
        "pages/api/x.ts",
        "src/pages/api/x.ts",
        "src/pages/api/x.tsx",
        "apps/web/pages/api/admin/x.ts",
        "src/app/api/route.ts",
        "lib/supabase-admin.ts",
    ] {
        assert_safe("supabase_service_role_client", id, "safe.ts", rel);
        assert_safe("supabase_service_role_client", id, "key.tsx", rel);
    }
}

#[test]
fn supabase_service_role_reference_is_low() {
    let id = "client_exposure.supabase_service_role_reference";
    for rel in [
        "components/keys.tsx",
        "src/App.svelte",
        "src/App.vue",
        "src/App.jsx",
        "src/App.tsx",
        "pages/index.ts",
        "src/pages/index.ts",
        "app/page.ts",
        "src/app/dashboard/page.ts",
        "apps/web/app/page.js",
    ] {
        assert_vulnerable(
            "supabase_service_role_reference",
            id,
            "vulnerable.tsx",
            rel,
            1,
        );
    }
    for rel in [
        "src/routes/api/+server.ts",
        "pages/api/x.ts",
        "src/pages/api/x.ts",
        "src/pages/api/x.tsx",
        "apps/web/pages/api/admin/x.ts",
        "src/app/api/route.ts",
        "lib/supabase-admin.ts",
    ] {
        assert_safe("supabase_service_role_reference", id, "vulnerable.tsx", rel);
    }
    assert_safe(
        "supabase_service_role_reference",
        id,
        "safe.tsx",
        "src/App.tsx",
    );
    let findings = scan_as(
        "supabase_service_role_reference",
        "vulnerable.tsx",
        "src/App.tsx",
    );
    let hit = of_rule(&findings, id)
        .into_iter()
        .next()
        .expect("reference finding");
    assert_eq!(hit.severity, Severity::Low, "reference severity");
    assert_eq!(hit.confidence, Confidence::Medium, "reference confidence");
    assert_eq!(
        hit.location.as_ref().expect("location").line,
        3,
        "reference line"
    );
}

/// A Supabase secret key or a service role value assigned in client code is
/// the Finding's secret: it is masked in every snippet and evidence line.
#[test]
fn supabase_service_role_client_masks_the_key() {
    let id = "client_exposure.supabase_service_role_client";
    assert_vulnerable(
        "supabase_service_role_client",
        id,
        "key.tsx",
        "src/App.tsx",
        2,
    );
    assert_masked(
        &scan_as("supabase_service_role_client", "key.tsx", "src/App.tsx"),
        &[
            "FAKEsupabaseSecretKey123",
            "eyJFAKEheader.eyJFAKEpayload.FAKEsignature",
        ],
    );
}

/// A marker without a value (a role name, env reference or type) does not
/// match the Critical Rule.
#[test]
fn supabase_service_role_client_marker_does_not_match() {
    let id = "client_exposure.supabase_service_role_client";
    let rule = rules()
        .into_iter()
        .find(|r| r.id == id)
        .expect("rule loaded");
    for (name, marker) in [
        ("bare role name", "service_role)"),
        ("env reference", "process.env.SUPABASE_SERVICE_ROLE_KEY;"),
        ("type annotation", "service_role: string"),
        ("role suffix", "service_role-key"),
        ("role comparison", "role === \"service_role\""),
    ] {
        assert!(
            rule.pattern.captures(marker).is_none(),
            "case `{name}`: marker must not match"
        );
    }
}

#[test]
fn supabase_table_without_rls_detects_missing_row_level_security() {
    let id = "client_exposure.supabase_table_without_rls";
    assert_vulnerable(
        "supabase_table_without_rls",
        id,
        "vulnerable.sql",
        "supabase/migrations/20240101000000_init.sql",
        1,
    );
    assert_safe(
        "supabase_table_without_rls",
        id,
        "safe.sql",
        "supabase/migrations/20240101000000_init.sql",
    );
}

#[test]
fn supabase_policy_true_detects_open_policies() {
    let id = "client_exposure.supabase_policy_true";
    assert_vulnerable(
        "supabase_policy_true",
        id,
        "vulnerable.sql",
        "supabase/migrations/20240102000000_policies.sql",
        2,
    );
    assert_safe(
        "supabase_policy_true",
        id,
        "safe.sql",
        "supabase/migrations/20240102000000_policies.sql",
    );
}

#[test]
fn supabase_policy_true_authenticated_select_is_medium() {
    let medium = "client_exposure.supabase_policy_true_authenticated_select";
    let high = "client_exposure.supabase_policy_true";
    let rel = "supabase/migrations/20240103000000_policies.sql";

    let vulnerable = scan_as(
        "supabase_policy_true_authenticated_select",
        "vulnerable.sql",
        rel,
    );
    let medium_hits = of_rule(&vulnerable, medium);
    assert_eq!(medium_hits.len(), 2, "{vulnerable:#?}");
    for hit in &medium_hits {
        assert_eq!(hit.severity, Severity::Medium);
    }
    assert!(
        of_rule(&vulnerable, high).is_empty(),
        "select to authenticated using (true) must not stay High: {vulnerable:#?}"
    );

    let safe = scan_as("supabase_policy_true_authenticated_select", "safe.sql", rel);
    assert!(of_rule(&safe, medium).is_empty(), "{safe:#?}");
    assert!(of_rule(&safe, high).is_empty(), "{safe:#?}");

    let boundary = scan_as(
        "supabase_policy_true_authenticated_select",
        "boundary.sql",
        rel,
    );
    assert!(
        of_rule(&boundary, medium).is_empty(),
        "with check (true) must stay High, not Medium: {boundary:#?}"
    );
    assert_eq!(of_rule(&boundary, high).len(), 1, "{boundary:#?}");

    let commands = scan_as("supabase_policy_true", "high_commands.sql", rel);
    assert_eq!(
        of_rule(&commands, high).len(),
        8,
        "insert/update/delete/all, anon/public, default ALL and with check (true) stay High: {commands:#?}"
    );
    assert!(
        of_rule(&commands, medium).is_empty(),
        "non-select or anon/public policies are not Medium: {commands:#?}"
    );

    let existing = scan_as("supabase_policy_true", "vulnerable.sql", rel);
    assert_eq!(of_rule(&existing, high).len(), 2, "{existing:#?}");
    assert!(of_rule(&existing, medium).is_empty(), "{existing:#?}");

    let rule = rules()
        .into_iter()
        .find(|r| r.id == medium)
        .expect("new Rule is embedded");
    let description = rule.description.as_ref().expect("description");
    assert!(description.en.contains("sign up"), "{description:?}");
    assert!(description.en.contains("read-only"), "{description:?}");
}

#[test]
fn firebase_rules_if_true_detects_open_firestore_and_storage() {
    let id = "client_exposure.firebase_rules_if_true";
    assert_vulnerable(
        "firebase_rules_if_true",
        id,
        "vulnerable.rules",
        "firestore.rules",
        1,
    );
    assert_safe("firebase_rules_if_true", id, "safe.rules", "storage.rules");
}

#[test]
fn firebase_rtdb_public_detects_open_realtime_database() {
    let id = "client_exposure.firebase_rtdb_public";
    assert_vulnerable(
        "firebase_rtdb_public",
        id,
        "vulnerable.json",
        "database.rules.json",
        2,
    );
    assert_safe(
        "firebase_rtdb_public",
        id,
        "safe.json",
        "database.rules.json",
    );
}

/// Number of Findings and their lines for one Rule at one path.
#[track_caller]
fn assert_rule_lines(
    rules: &[Rule],
    case: &str,
    rule_id: &str,
    path: &str,
    text: &str,
    expected: &[u32],
) {
    let found = scan_text(rules, path, text, Lang::En);
    let hits = of_rule(&found, rule_id);
    let lines: Vec<u32> = hits
        .iter()
        .map(|f| f.location.as_ref().expect("location").line)
        .collect();
    assert_eq!(
        lines, expected,
        "case `{case}`: {rule_id} Finding lines at {path}, findings: {found:#?}"
    );
}

#[test]
fn firebase_rules_pattern_reports_only_active_if_true_rules() {
    let all = rules();
    let id = "client_exposure.firebase_rules_if_true";
    let open = "allow read, write: if true;";
    let closed = "allow read, write: if false;";
    let reported = vec![
        ("active open rule", format!("{open}\n"), vec![1]),
        (
            "commented closed rule then open rule",
            format!("// {closed}\n{open}\n"),
            vec![2],
        ),
        (
            "inline block-commented closed rule then open rule",
            format!("/* {closed} */ {open}\n"),
            vec![1],
        ),
        (
            "multiline block-commented closed rule then open rule",
            format!("/*\n{closed}\n*/\n{open}\n"),
            vec![4],
        ),
        (
            "open rule with trailing TODO comment",
            format!("{open} // TODO\n"),
            vec![1],
        ),
        (
            "apostrophe line comment then open rule",
            format!("// don't\n{open}\n"),
            vec![2],
        ),
        (
            "apostrophe block comment then open rule",
            format!("/* don't */\n{open}\n"),
            vec![2],
        ),
        (
            "comment marker with asterisk then open rule",
            format!("//* {closed}\n{open}\n"),
            vec![2],
        ),
        ("two open rules", format!("{open}\n{open}\n"), vec![1, 2]),
        (
            "colon then newline before if true",
            "allow read, write:\nif true;\n".to_string(),
            vec![1],
        ),
        (
            "uppercase allow and if true",
            "ALLOW read: IF TRUE;\n".to_string(),
            vec![1],
        ),
        ("leading blank lines", format!("\n\n{open}\n"), vec![3]),
        (
            "CRLF comment then open rule",
            format!("// {open}\r\n{open}\r\n"),
            vec![2],
        ),
        (
            "double-quoted URL string then open rule",
            format!("allow get: if request.auth.token.iss == \"https://a.example.com\"; {open}\n"),
            vec![1],
        ),
        (
            "single-quoted URL string then open rule",
            format!("allow get: if request.auth.token.iss == 'https://a.example.com'; {open}\n"),
            vec![1],
        ),
        (
            "string with block comment marker then open rule",
            format!("allow get: if request.auth.token.iss == \"/*\"; {open}\n"),
            vec![1],
        ),
        (
            "block comment inside rule condition",
            "allow read: if /* temp */ true;\n".to_string(),
            vec![1],
        ),
        (
            "line comment between allow columns and write",
            "allow read, // note: x\nwrite: if true;\n".to_string(),
            vec![1],
        ),
        (
            "line comment after true before semicolon",
            "allow read: if true // now\n;\n".to_string(),
            vec![1],
        ),
    ];
    for (case, text, expected) in &reported {
        for path in ["firestore.rules", "storage.rules"] {
            assert_rule_lines(&all, case, id, path, text, expected);
        }
    }

    let safe = vec![
        (
            "commented open rule then closed rule",
            format!("// {open}\n{closed}\n"),
        ),
        (
            "block-commented open rule then closed rule",
            format!("/* {open} */\n{closed}\n"),
        ),
        (
            "multiline block-commented open rule then closed rule",
            format!("/*\n{open}\n*/\n{closed}\n"),
        ),
        (
            "closed rule with trailing commented open rule",
            format!("{closed} // {open}\n"),
        ),
        (
            "closed rule then unclosed block-commented open rule",
            format!("{closed}\n/* {open}\n"),
        ),
        (
            "open rule inside a string",
            format!("const x = \"{open}\";\n"),
        ),
        (
            "if true with extra condition",
            "allow read: if true && isOwner();\n".to_string(),
        ),
        (
            "closed rule between block comments",
            format!("/* a */ {closed} /* b */\n"),
        ),
    ];
    for (case, text) in &safe {
        for path in ["firestore.rules", "storage.rules"] {
            assert_rule_lines(&all, case, id, path, text, &[]);
        }
    }
}

#[test]
fn firebase_rtdb_pattern_reports_only_active_public_rules() {
    let all = rules();
    let id = "client_exposure.firebase_rtdb_public";
    let reported = vec![
        (
            "read and write true",
            "\".read\": true,\n\".write\": true\n",
            vec![1, 2],
        ),
        (
            "commented closed read then active read",
            "// \".read\": false,\n\".read\": true\n",
            vec![2],
        ),
        (
            "URL string then active read on the same line",
            "\"a\": \"https://x.example.com\", \".read\": true\n",
            vec![1],
        ),
        (
            "block comment between key and true",
            "\".read\": /* x */ true\n",
            vec![1],
        ),
        (
            "compact nested JSON",
            "{\"rules\":{\".read\":true}}\n",
            vec![1],
        ),
    ];
    for (case, text, expected) in &reported {
        assert_rule_lines(&all, case, id, "database.rules.json", text, expected);
    }

    let safe = vec![
        (
            "commented open read then closed read",
            "// \".read\": true,\n\".read\": false\n",
        ),
        ("block-commented open read", "/* \".read\": true, */\n"),
        (
            "escaped string holding read true",
            "\"note\": \"\\\".read\\\": true\"\n",
        ),
        (
            "read expression is not true",
            "\".read\": \"auth != null\"\n",
        ),
    ];
    for (case, text) in &safe {
        assert_rule_lines(&all, case, id, "database.rules.json", text, &[]);
    }
}

#[test]
fn existing_vulnerable_firebase_fixtures_keep_their_fingerprints() {
    let cases: [(&str, &str, &str, &str, &[&str]); 3] = [
        (
            "firestore.rules",
            "client_exposure.firebase_rules_if_true",
            "firebase_rules_if_true",
            "vulnerable.rules",
            &["69d0285c9a14bcc7137b454af7dba1ef3ff9d92bebd171caf782fb40ea2598de"],
        ),
        (
            "storage.rules",
            "client_exposure.firebase_rules_if_true",
            "firebase_rules_if_true",
            "vulnerable.rules",
            &["4b67e8748a071da27f2d7f323d79ddb47a1b3a4716e4649e64a40544c67d85ce"],
        ),
        (
            "database.rules.json",
            "client_exposure.firebase_rtdb_public",
            "firebase_rtdb_public",
            "vulnerable.json",
            &[
                "884e8d17a18866940573d8153c2fa68046f53c508479490af0798587742fe439",
                "6c1fe9ec6c89bd7dbdc2373cc7c5fb16d2e286d2f7cd890ea2aee647ca40d47c",
            ],
        ),
    ];
    for (path, rule_id, fixture_rule, fixture_name, expected) in cases {
        let found = scan_as(fixture_rule, fixture_name, path);
        let hits = of_rule(&found, rule_id);
        let got: Vec<&str> = hits.iter().map(|f| f.fingerprint.as_str()).collect();
        assert_eq!(
            got, expected,
            "case `{rule_id}` at {path}: existing vulnerable fixture fingerprint changed"
        );
    }
}

/// A fake secret inside a comment of `firestore.rules` is still found by its
/// `secrets.*` Rule, and appears nowhere in the serialized Report.
#[test]
fn fake_secret_in_firestore_rules_comment_is_found_and_masked_in_report() {
    let secret = format!("ghp_FAKE{}", "AbCd1234".repeat(4));
    let text = format!(
        "// allow read, write: if true; {secret}\nservice cloud.firestore {{\n  match /databases/{{database}}/documents {{\n    allow read, write: if false;\n  }}\n}}\n"
    );
    let report = scan_report("firestore.rules", &text);
    let hits: Vec<&Finding> = report
        .findings
        .iter()
        .filter(|f| f.rule_id == "secrets.github_pat")
        .collect();
    assert_eq!(
        hits.len(),
        1,
        "case `github token in firestore comment`: expected one secrets.github_pat Finding: {:#?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.rule_id != "client_exposure.firebase_rules_if_true"),
        "case `github token in firestore comment`: commented open rule must not be reported: {:#?}",
        report.findings
    );
    let json = serde_json::to_string(&report).expect("serialize report");
    let tail = secret.trim_start_matches("ghp_");
    assert!(
        !json.contains(&secret),
        "case `github token in firestore comment`: full fake secret appeared in serialized Report"
    );
    assert!(
        !json.contains(tail),
        "case `github token in firestore comment`: secret value appeared in serialized Report"
    );
}

/// A 1 MB file of repeated `allow read:/**/` must not take much longer than a
/// plain file of the same size; the comments inside the Rule are bounded.
#[test]
fn firebase_rules_pattern_finishes_on_one_megabyte_of_repeated_allow_comments() {
    use std::time::{Duration, Instant};

    let all = rules();
    let firebase: Vec<Rule> = all
        .into_iter()
        .filter(|r| r.id == "client_exposure.firebase_rules_if_true")
        .collect();
    assert_eq!(firebase.len(), 1, "firebase Rules missing");

    let pathological_line = "allow read:/**/\n";
    assert!(pathological_line.len() < 1000);
    let lines = 1_000_000 / pathological_line.len();
    let pathological = pathological_line.repeat(lines);
    assert!(pathological.len() >= 999_968, "1 MB input");
    let plain_line = format!("{}\n", "p".repeat(pathological_line.len() - 1));
    let plain = plain_line.repeat(lines);
    assert_eq!(pathological.len(), plain.len(), "plain file same size");

    let start = Instant::now();
    let found = scan_text(&firebase, "firestore.rules", &pathological, Lang::En);
    let pathological_time = start.elapsed();
    assert!(
        found.is_empty(),
        "case `repeated allow comments`: expected no Finding, got {found:#?}"
    );

    let start = Instant::now();
    let plain_found = scan_text(&firebase, "firestore.rules", &plain, Lang::En);
    let plain_time = start.elapsed();
    assert!(
        plain_found.is_empty(),
        "case `plain comparison file`: expected no Finding, got {plain_found:#?}"
    );

    let limit = plain_time
        .saturating_mul(25)
        .saturating_add(Duration::from_secs(2));
    assert!(
        pathological_time <= limit,
        "case `repeated allow comments`: took {pathological_time:?}, plain file took {plain_time:?}, limit {limit:?}"
    );
}

/// Every client_exposure Rule has the severity, confidence and internet
/// Exposure the "Client exposure" table promises, and its id starts with the
/// category prefix.
#[test]
fn client_exposure_rules_have_expected_fields() {
    let rules = rules();
    let client: Vec<&Rule> = rules
        .iter()
        .filter(|r| r.category == Category::ClientExposure)
        .collect();
    assert_eq!(
        client.len(),
        9,
        "{:#?}",
        client.iter().map(|r| &r.id).collect::<Vec<_>>()
    );

    let expected: &[(&str, Severity, Confidence)] = &[
        (
            "client_exposure.public_env_secret",
            Severity::Critical,
            Confidence::High,
        ),
        (
            "client_exposure.public_env_secret_reference",
            Severity::Low,
            Confidence::Medium,
        ),
        (
            "client_exposure.supabase_service_role_client",
            Severity::Critical,
            Confidence::Medium,
        ),
        (
            "client_exposure.supabase_service_role_reference",
            Severity::Low,
            Confidence::Medium,
        ),
        (
            "client_exposure.supabase_table_without_rls",
            Severity::High,
            Confidence::Medium,
        ),
        (
            "client_exposure.supabase_policy_true",
            Severity::High,
            Confidence::High,
        ),
        (
            "client_exposure.supabase_policy_true_authenticated_select",
            Severity::Medium,
            Confidence::High,
        ),
        (
            "client_exposure.firebase_rules_if_true",
            Severity::Critical,
            Confidence::High,
        ),
        (
            "client_exposure.firebase_rtdb_public",
            Severity::Critical,
            Confidence::High,
        ),
    ];

    for (id, severity, confidence) in expected {
        let rule = client
            .iter()
            .find(|r| r.id == *id)
            .unwrap_or_else(|| panic!("missing rule {id}"));
        assert_eq!(rule.severity, *severity, "{id}: severity");
        assert_eq!(rule.confidence, *confidence, "{id}: confidence");
        assert_eq!(rule.exposure, Exposure::Internet, "{id}: exposure");
    }

    for id in [
        "client_exposure.public_env_secret",
        "client_exposure.supabase_service_role_client",
    ] {
        let rule = client
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("missing rule {id}"));
        assert_eq!(
            rule.secret_group,
            Some(1),
            "{id}: secret_group must stay set"
        );
    }

    for id in [
        "client_exposure.public_env_secret_reference",
        "client_exposure.supabase_service_role_reference",
    ] {
        let rule = client
            .iter()
            .find(|r| r.id == id)
            .unwrap_or_else(|| panic!("missing rule {id}"));
        assert!(
            rule.message.en.contains("looks like a secret"),
            "{id}: en message must say the name looks like a secret"
        );
        assert!(
            rule.message.en.contains("check"),
            "{id}: en message must say a check is needed"
        );
        assert!(
            !rule.message.en.to_lowercase().contains("leak"),
            "{id}: en message must not claim a leak"
        );
        assert!(
            rule.message.id.contains("tampak seperti secret"),
            "{id}: id message must say the name looks like a secret"
        );
        assert!(
            rule.message.id.contains("cek"),
            "{id}: id message must say a check is needed"
        );
        assert!(
            !rule.message.id.contains("bocor"),
            "{id}: id message must not claim a leak"
        );
    }
}

/// Each policy shape and the Rule (and severity) it must give. A policy with
/// no TO clause applies to PUBLIC (PostgreSQL CREATE POLICY), so anyone,
/// signed in or not, reads every row: High.
#[test]
fn supabase_policy_shapes_get_the_right_rule() {
    let rules = rules();
    let cases = [
        (
            "create policy \"a\" on public.docs for select to authenticated using (true);",
            Some((
                "client_exposure.supabase_policy_true_authenticated_select",
                Severity::Medium,
            )),
        ),
        (
            "create policy \"b\" on public.docs for select to anon using (true);",
            Some(("client_exposure.supabase_policy_true", Severity::High)),
        ),
        (
            "create policy \"c\" on public.docs for all to authenticated using (true);",
            Some(("client_exposure.supabase_policy_true", Severity::High)),
        ),
        (
            "create policy \"d\" on public.docs to authenticated using (true);",
            Some(("client_exposure.supabase_policy_true", Severity::High)),
        ),
        (
            "create policy \"e\" on public.docs for select to authenticated, anon using (true);",
            Some(("client_exposure.supabase_policy_true", Severity::High)),
        ),
        (
            "create policy \"f\" on public.docs for select using (true);",
            Some(("client_exposure.supabase_policy_true", Severity::High)),
        ),
        (
            "create policy f2 on docs using (true);",
            Some(("client_exposure.supabase_policy_true", Severity::High)),
        ),
        (
            "create policy \"g\" on public.docs for insert to authenticated with check (true);",
            Some(("client_exposure.supabase_policy_true", Severity::High)),
        ),
        (
            "create policy \"h\" on public.docs for select to authenticated using (auth.uid() = owner);",
            None,
        ),
        (
            "create policy \"i\" on public.docs for select using (auth.uid() = owner);",
            None,
        ),
    ];
    for (sql, want) in cases {
        let found: Vec<(String, Severity)> =
            scan_text(&rules, "supabase/migrations/1.sql", sql, Lang::En)
                .into_iter()
                .filter(|f| f.rule_id.starts_with("client_exposure.supabase_policy"))
                .map(|f| (f.rule_id, f.severity))
                .collect();
        match want {
            Some((id, sev)) => assert_eq!(found, vec![(id.to_string(), sev)], "{sql}"),
            None => assert!(found.is_empty(), "{sql}: {found:?}"),
        }
    }
}
