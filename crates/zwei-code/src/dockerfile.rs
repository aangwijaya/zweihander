//! Parses Dockerfile `USER` instructions: only the last `USER` of the last
//! stage (each `FROM` starts a stage) counts.

/// The last `USER` instruction of the last Dockerfile stage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LastUser {
    /// The value after `USER`, e.g. `root` or `app:app`.
    pub value: String,
    /// 1-based line where the `USER` instruction starts.
    pub line: u32,
}

/// Returns the last `USER` of the last stage, or `None` when that stage has no
/// `USER`. Comment lines are skipped, instructions are case-insensitive and
/// may have leading whitespace, and lines ending in `\` are joined.
pub fn last_user(text: &str) -> Option<LastUser> {
    let mut last = None;
    let mut instruction = String::new();
    let mut start_line = 0usize;
    let mut continuing = false;

    for (idx, raw) in text.lines().enumerate() {
        if raw.trim_start().starts_with('#') {
            continue;
        }
        if !continuing {
            if raw.trim().is_empty() {
                continue;
            }
            instruction.clear();
            start_line = idx + 1;
        }
        let trimmed = raw.trim_end();
        if let Some(without) = trimmed.strip_suffix('\\') {
            instruction.push_str(without);
            continuing = true;
            continue;
        }
        instruction.push_str(trimmed);
        continuing = false;
        apply_instruction(&instruction, start_line, &mut last);
        instruction.clear();
    }
    if continuing {
        apply_instruction(&instruction, start_line, &mut last);
    }
    last
}

fn apply_instruction(instruction: &str, line: usize, last: &mut Option<LastUser>) {
    let (keyword, rest) = split_instruction(instruction);
    if keyword.eq_ignore_ascii_case("FROM") {
        *last = None;
    } else if keyword.eq_ignore_ascii_case("USER")
        && let Some(value) = rest.split_whitespace().next()
    {
        *last = Some(LastUser {
            value: value.to_string(),
            line: u32::try_from(line).unwrap_or(u32::MAX),
        });
    }
}

fn split_instruction(instruction: &str) -> (&str, &str) {
    let instruction = instruction.trim_start();
    match instruction.find(char::is_whitespace) {
        Some(at) => (&instruction[..at], instruction[at..].trim_start()),
        None => (instruction, ""),
    }
}

/// True when a `USER` value (`user` or `user:group`) names root: user `root`
/// or uid `0`.
pub fn is_root(value: &str) -> bool {
    let user = value.split(':').next().unwrap_or(value);
    user == "0" || user.eq_ignore_ascii_case("root")
}
