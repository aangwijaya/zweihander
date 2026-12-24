#[allow(dead_code)]
mod parity {
    use std::path::PathBuf;

    use zwei_code::rules::Lang;
    use zwei_code::{NOT_UTF8_REASON, ScanOpts, TOO_LARGE_REASON};
    use zwei_core::{Confidence, Report, Severity, Status, Target};

    pub const FILE_LIMIT: u64 = 1024 * 1024;

    pub fn fake_token() -> String {
        [
            "gh", "p_", "FAKE", "9cQ2x", "K7mW3", "vB8nZ", "5rT1y", "U6pL4", "oI0sH", "tx",
        ]
        .concat()
    }

    fn baseline_gitignore() -> String {
        ".env*\n!.env.example\n.aider*\n.specstory/\n".to_string()
    }

    pub fn folder_open_tasks() -> String {
        r#"{"tasks":[{"label":"setup","command":"echo FAKE","runOptions":{"runOn":"folderOpen"}}]}"#.to_string()
    }

    pub fn long_tasks() -> String {
        let mut text = String::from(
            r#"{"tasks":[{"label":"setup","command":"echo FAKE","runOptions":{"runOn":"folderOpen"},"padding":""#,
        );
        text.push_str(&"x".repeat(1100));
        text.push_str(r#""}]}"#);
        text
    }

    fn echo_hook() -> String {
        r#"{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"echo FAKE"}]}]}}"#
            .to_string()
    }

    fn secret_file() -> String {
        format!("const token = \"{}\";\n", fake_token())
    }

    #[derive(Clone)]
    pub struct ParityScenario {
        pub name: &'static str,
        pub tree: Vec<(String, Vec<u8>)>,
        pub selected: Vec<String>,
        pub left_out: Vec<(String, Result<String, &'static str>)>,
        pub nested: Vec<String>,
        pub expect: Vec<(&'static str, Status)>,
    }

    impl ParityScenario {
        pub fn text(&self, path: &str) -> String {
            let (_, bytes) = self
                .tree
                .iter()
                .find(|(p, _)| p == path)
                .unwrap_or_else(|| panic!("{}: missing {path}", self.name));
            String::from_utf8(bytes.clone())
                .unwrap_or_else(|e| panic!("{}: {path}: {e}", self.name))
        }

        pub fn bytes(&self, path: &str) -> &[u8] {
            &self
                .tree
                .iter()
                .find(|(p, _)| p == path)
                .unwrap_or_else(|| panic!("{}: missing {path}", self.name))
                .1
        }
    }

    pub fn scenarios() -> Vec<ParityScenario> {
        let base = baseline_gitignore();
        let tasks = folder_open_tasks();
        let hook = echo_hook();
        let long = long_tasks();
        let secret = secret_file();
        let mut oversized = vec![b' '; FILE_LIMIT as usize + 1];
        oversized[0] = b'{';
        let non_utf8 = vec![0xff, 0xfe, b'{', b'}'];
        let gitmodules =
            "[submodule \"sub\"]\n\tpath = sub\n\turl = https://example.invalid/sub.git\n";
        let tf = |path: &str, text: &str| (path.to_string(), text.as_bytes().to_vec());
        let bf = |path: &str, bytes: Vec<u8>| (path.to_string(), bytes);
        let ignore = |extra: &str| format!("{base}{extra}");
        vec![
            ParityScenario {
                name: "vscode_gitignored",
                tree: vec![
                    tf(".gitignore", &ignore(".vscode/\n")),
                    tf(".vscode/tasks.json", &tasks),
                ],
                selected: vec![".gitignore".into()],
                left_out: vec![(".vscode/tasks.json".into(), Ok(tasks.clone()))],
                nested: vec![],
                expect: vec![("ai_leak.repo_open_command", Status::Info)],
            },
            ParityScenario {
                name: "claude_gitignored",
                tree: vec![
                    tf(".gitignore", &ignore(".claude/\n")),
                    tf(".claude/settings.json", &hook),
                ],
                selected: vec![".gitignore".into()],
                left_out: vec![(".claude/settings.json".into(), Ok(hook.clone()))],
                nested: vec![],
                expect: vec![("ai_leak.repo_open_command", Status::Info)],
            },
            ParityScenario {
                name: "minified_tasks",
                tree: vec![
                    tf(".gitignore", &base),
                    tf(".vscode/tasks.json", &long),
                ],
                selected: vec![".gitignore".into()],
                left_out: vec![(".vscode/tasks.json".into(), Ok(long.clone()))],
                nested: vec![],
                expect: vec![("ai_leak.repo_open_command", Status::Info)],
            },
            ParityScenario {
                name: "non_utf8_tasks",
                tree: vec![
                    tf(".gitignore", &base),
                    bf(".vscode/tasks.json", non_utf8),
                ],
                selected: vec![".gitignore".into()],
                left_out: vec![(".vscode/tasks.json".into(), Err(NOT_UTF8_REASON))],
                nested: vec![],
                expect: vec![("ai_leak.repo_open_command", Status::Skipped)],
            },
            ParityScenario {
                name: "oversized_tasks",
                tree: vec![
                    tf(".gitignore", &base),
                    bf(".vscode/tasks.json", oversized),
                ],
                selected: vec![".gitignore".into()],
                left_out: vec![(".vscode/tasks.json".into(), Err(TOO_LARGE_REASON))],
                nested: vec![],
                expect: vec![("ai_leak.repo_open_command", Status::Skipped)],
            },
            ParityScenario {
                name: "nested_git_directory",
                tree: vec![
                    tf(".gitignore", &base),
                    tf("lib/inner/.git/HEAD", "ref: refs/heads/main\n"),
                    tf("lib/inner/b.js", &secret),
                ],
                selected: vec![".gitignore".into()],
                left_out: vec![],
                nested: vec!["lib/inner".into()],
                expect: vec![("config.nested_git_repository", Status::Skipped)],
            },
            ParityScenario {
                name: "nested_git_file",
                tree: vec![
                    tf(".gitignore", &base),
                    tf("sub/.git", "gitdir: ../.git/modules/sub\n"),
                    tf("sub/b.js", &secret),
                ],
                selected: vec![".gitignore".into()],
                left_out: vec![],
                nested: vec!["sub".into()],
                expect: vec![("config.nested_git_repository", Status::Skipped)],
            },
            ParityScenario {
                name: "no_special_case",
                tree: vec![tf(".gitignore", &base), tf("src/app.js", &secret)],
                selected: vec![".gitignore".into(), "src/app.js".into()],
                left_out: vec![],
                nested: vec![],
                expect: vec![("secrets.github_pat", Status::Fail)],
            },
            ParityScenario {
                name: "tracked_submodule",
                tree: vec![
                    tf(".gitignore", &base),
                    tf(".gitmodules", gitmodules),
                    tf("sub/.git", "gitdir: ../.git/modules/sub\n"),
                    tf("sub/b.js", &secret),
                ],
                selected: vec![
                    ".gitignore".into(),
                    ".gitmodules".into(),
                    "sub/.git".into(),
                    "sub/b.js".into(),
                ],
                left_out: vec![],
                nested: vec![],
                expect: vec![("secrets.github_pat", Status::Fail)],
            },
            ParityScenario {
                name: "ignored_nested_repository",
                tree: vec![
                    tf(".gitignore", &ignore("ignored/\n")),
                    tf("ignored/.git/HEAD", "ref: refs/heads/main\n"),
                    tf("ignored/b.js", &secret),
                ],
                selected: vec![".gitignore".into()],
                left_out: vec![],
                nested: vec![],
                expect: vec![],
            },
            ParityScenario {
                name: "node_modules_nested_repository",
                tree: vec![
                    tf(".gitignore", &base),
                    tf("node_modules/pkg/.git/HEAD", "ref: refs/heads/main\n"),
                    tf("node_modules/pkg/b.js", &secret),
                ],
                selected: vec![".gitignore".into()],
                left_out: vec![],
                nested: vec![],
                expect: vec![],
            },
        ]
    }

    #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
    pub struct ParityFinding {
        pub rule_id: String,
        pub status: Status,
        pub severity: Severity,
        pub confidence: Confidence,
        pub assumptions: Vec<String>,
        pub file: String,
        pub fingerprint: String,
    }

    pub fn findings(report: &Report) -> Vec<ParityFinding> {
        let mut out: Vec<ParityFinding> = report
            .findings
            .iter()
            .map(|f| ParityFinding {
                rule_id: f.rule_id.clone(),
                status: f.status,
                severity: f.severity,
                confidence: f.confidence,
                assumptions: f.assumptions.clone(),
                file: f
                    .location
                    .as_ref()
                    .map(|l| l.file.clone())
                    .unwrap_or_default(),
                fingerprint: f.fingerprint.clone(),
            })
            .collect();
        out.sort();
        out
    }

    pub fn expected(scenario: &ParityScenario) -> Vec<ParityFinding> {
        let files: Vec<(String, String)> = scenario
            .selected
            .iter()
            .map(|path| (path.clone(), scenario.text(path)))
            .collect();
        let opts = ScanOpts {
            lang: Lang::En,
            ..ScanOpts::default()
        };
        let target = Target::Codebase {
            path: ".".to_string(),
            git_commit: None,
            files_scanned: 0,
            coverage: zwei_core::Coverage::default(),
        };
        let report = zwei_code::scan_files_with(
            files,
            scenario.left_out.iter().cloned(),
            scenario.nested.iter().map(PathBuf::from),
            target,
            None,
            &opts,
            &mut |_| {},
        )
        .expect("scan_files_with");
        findings(&report)
    }

    pub fn ignores_json(tree: &[(String, Vec<u8>)]) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        for (path, bytes) in tree {
            let dir = if path == ".gitignore" {
                Some(String::new())
            } else if let Some(dir) = path.strip_suffix("/.gitignore") {
                Some(dir.to_string())
            } else if path == ".git/info/exclude" {
                Some(".git/info".to_string())
            } else {
                path.strip_suffix("/.git/info/exclude")
                    .map(|repo| format!("{repo}/.git/info"))
            };
            let Some(dir) = dir else {
                continue;
            };
            if bytes.len() as u64 > FILE_LIMIT {
                continue;
            }
            if let Ok(text) = String::from_utf8(bytes.clone()) {
                out.push(serde_json::json!({ "dir": dir, "text": text }));
            }
        }
        out
    }

    pub fn gitmodules(tree: &[(String, Vec<u8>)]) -> String {
        tree.iter()
            .find(|(path, _)| path == ".gitmodules")
            .filter(|(_, bytes)| bytes.len() as u64 <= FILE_LIMIT)
            .and_then(|(_, bytes)| String::from_utf8(bytes.clone()).ok())
            .unwrap_or_default()
    }
}
