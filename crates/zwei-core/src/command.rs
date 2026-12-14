//! Classification of a command line that downloads code and runs it.
//!
//! Shared by Area Code (a repo that runs commands when opened) and Area
//! Coding Agents (hooks). Plain string checks, no `regex`, and the command
//! text is never returned: [`download_and_run`] reports only a short, static
//! phrase naming the form.

/// The command downloads code and runs it: `curl … | sh`,
/// `bash <(curl …)`, `eval "$(curl …)"`, or a similar form. Returns a short,
/// static phrase naming the form; the command text is never returned.
pub fn download_and_run(cmd: &str) -> Option<&'static str> {
    let joined = cmd.replace("\\\n", " ");
    let cmd = joined.as_str();
    // `curl ... | sh`, also with filters in between
    for pipeline in pipelines(cmd) {
        let mut segments = pipeline
            .split('|')
            .map(|s| s.strip_prefix('&').unwrap_or(s));
        if segments.any(downloads) && segments.any(|s| command_word(s).is_some_and(is_interpreter))
        {
            return Some("pipes a download into an interpreter");
        }
    }
    // `bash <(curl ...)`
    if substitution(cmd, "<(", |prefix| {
        let w = last_word(prefix);
        is_interpreter(w) || matches!(w, "source" | ".")
    }) {
        return Some("runs the output of a download");
    }
    // `eval "$(curl ...)"`, `sh -c "$(curl ...)"`
    for marker in ["$(", "`"] {
        if substitution(cmd, marker, |prefix| {
            let mut words = prefix.split_whitespace().rev();
            match words.next() {
                Some("eval") => true,
                Some(f) if f.starts_with('-') && f.ends_with('c') => {
                    words.next().is_some_and(is_interpreter)
                }
                _ => false,
            }
        }) {
            return Some("runs the output of a download");
        }
    }
    None
}

/// True when `word` names `curl` or `wget`, ignoring a path and quotes or
/// parentheses.
pub fn is_downloader(word: &str) -> bool {
    matches!(word_base(word), "curl" | "wget")
}

/// True when any part of `cmd` runs `curl` or `wget`, including a process or
/// command substitution such as `bash <(curl …)`.
pub fn runs_downloader(cmd: &str) -> bool {
    let joined = cmd.replace("\\\n", " ");
    let cmd = joined.as_str();
    let in_pipeline = pipelines(cmd).any(|pipeline| {
        pipeline
            .split('|')
            .map(|s| s.strip_prefix('&').unwrap_or(s))
            .any(downloads)
    });
    if in_pipeline {
        return true;
    }
    ["<(", "$(", "`"]
        .iter()
        .any(|marker| substitution(cmd, marker, |_| true))
}

const INTERPRETERS: [&str; 7] = ["sh", "bash", "zsh", "python", "python3", "node", "perl"];

fn word_base(w: &str) -> &str {
    let w = w.trim_matches(['"', '\'', '(', ')', '`', '{', '}']);
    w.rsplit('/').next().unwrap_or(w)
}

fn is_interpreter(word: &str) -> bool {
    let b = word_base(word);
    INTERPRETERS.contains(&b)
        || b.strip_prefix("python")
            .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

/// Words that start a command without being the command.
const PREFIXES: [&str; 11] = [
    "sudo", "env", "exec", "command", "nohup", "time", "then", "do", "else", "if", "!",
];
/// Flags of `sudo` and `env` that take a value.
const VALUE_FLAGS: [&str; 6] = ["-u", "-g", "-h", "-p", "-C", "-D"];

/// The command word of a pipeline segment, skipping [`PREFIXES`], their flags,
/// and `NAME=value` assignments.
fn command_word(segment: &str) -> Option<&str> {
    let mut words = segment.split_whitespace();
    while let Some(w) = words.next() {
        let w = w.trim_start_matches(['(', '{']);
        if VALUE_FLAGS.contains(&w) {
            words.next();
        } else if !w.is_empty()
            && !PREFIXES.contains(&word_base(w))
            && !w.starts_with('-')
            && !w.contains('=')
        {
            return Some(w);
        }
    }
    None
}

/// The segment runs `curl` or `wget`: as its command, or right after a quote
/// or parenthesis, as in `sh -c "curl ...`.
fn downloads(segment: &str) -> bool {
    command_word(segment).is_some_and(is_downloader)
        || segment.split_whitespace().any(|w| {
            let bare = w.trim_start_matches(['"', '\'', '(', '`', '$', '{']);
            bare.len() < w.len() && is_downloader(bare)
        })
}

/// The pipelines of a command list. A single `&` does not split: it is more
/// often part of a URL.
fn pipelines(cmd: &str) -> impl Iterator<Item = &str> {
    cmd.split("&&")
        .flat_map(|s| s.split("||"))
        .flat_map(|s| s.split([';', '\n']))
}

fn last_word(prefix: &str) -> &str {
    prefix.split_whitespace().next_back().unwrap_or("")
}

/// True when `marker` is followed by a downloader and the text before it
/// (quotes stripped) satisfies `ok`.
fn substitution(cmd: &str, marker: &str, ok: impl Fn(&str) -> bool) -> bool {
    cmd.match_indices(marker).any(|(i, _)| {
        let after = cmd[i + marker.len()..].trim_start();
        let first = after
            .split(|c: char| c.is_whitespace() || matches!(c, ';' | '|' | '&' | ')' | '"' | '\''))
            .next()
            .unwrap_or("");
        let prefix =
            cmd[..i].trim_end_matches(|c: char| c.is_whitespace() || c == '"' || c == '\'');
        is_downloader(first) && ok(prefix)
    })
}
