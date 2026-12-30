//! `zwei-web init <URL>`: add a target to `zwei.toml` and make its secret. It
//! opens no socket and resolves no name.

use std::fmt;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

use zwei_core::verify::VERIFY_PATH;

use crate::address::{self, Refusal, Verdict};
use crate::cli::{EXIT_USAGE, EXIT_WRITE};
use crate::scope::{self, FILE_NAME, Label, Origin, Scope, ScopeError, Target};
use crate::state::{State, StateError};
use crate::user::{self, UserError};
use crate::{Env, files, shown};

/// Why `init` stopped.
#[derive(Debug)]
pub enum InitError {
    User(UserError),
    Refused(Refusal),
    Scope(ScopeError),
    /// The target is listed with this label, not with the one asked for.
    OtherLabel(Label),
    /// Adding the entry at the end of the file does not give a valid Scope.
    /// Holds the entry.
    CannotAdd(String),
    State(StateError),
    Write(PathBuf, io::Error),
}

impl InitError {
    pub fn exit_code(&self) -> u8 {
        match self {
            InitError::State(e) => e.exit_code(),
            InitError::Write(..) => EXIT_WRITE,
            _ => EXIT_USAGE,
        }
    }
}

impl fmt::Display for InitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InitError::User(e) => e.fmt(f),
            InitError::Refused(reason) => write!(f, "this target is never scanned: {reason}"),
            InitError::Scope(e) => e.fmt(f),
            InitError::OtherLabel(label) => write!(
                f,
                "{FILE_NAME} already lists this target with the label {label}; change it there"
            ),
            InitError::CannotAdd(entry) => write!(
                f,
                "cannot add the target to {FILE_NAME} without rewriting it. Write [scope] as a \
                 section of its own, with this entry:\n{entry}"
            ),
            InitError::State(e) => e.fmt(f),
            InitError::Write(path, e) => write!(f, "cannot write {}: {e}", shown(path)),
        }
    }
}

impl std::error::Error for InitError {}

impl From<ScopeError> for InitError {
    fn from(e: ScopeError) -> Self {
        InitError::Scope(e)
    }
}

impl From<StateError> for InitError {
    fn from(e: StateError) -> Self {
        InitError::State(e)
    }
}

/// Add `origin` and return what to tell the user. `label` is `None` when the
/// user gave none: `production`, or what the file already says. `lookup` is the
/// one of [`user::refuse_root`].
pub fn init(
    origin: Origin,
    label: Option<Label>,
    env: &Env,
    lookup: &dyn Fn() -> Option<u32>,
) -> Result<String, InitError> {
    let env = &user::refuse_root(env, lookup).map_err(InitError::User)?;
    let local = match origin.address() {
        Some(address) => match address::judge(origin.host(), &[address]) {
            Verdict::Refused(reason) => return Err(InitError::Refused(reason)),
            verdict => verdict == Verdict::Local,
        },
        None => address::is_local_name(origin.host()),
    };

    // Everything that can be refused is checked before the first write.
    let state = State::locate(env)?;
    let before = scope::read(&env.cwd, env.euid)?;
    let bytes = before.as_deref().unwrap_or_default();
    let section = scope::parse_section(bytes)?;
    let listed = section
        .iter()
        .flat_map(|scope| &scope.targets)
        .find(|target| target.origin == origin)
        .map(|target| target.label);
    let (label, added) = match (listed, label) {
        (Some(listed), Some(asked)) if listed != asked => {
            return Err(InitError::OtherLabel(listed));
        }
        (Some(listed), _) => (listed, None),
        (None, asked) => {
            let label = asked.unwrap_or(Label::Production);
            let target = Target {
                origin: origin.clone(),
                label,
            };
            (label, Some(with_target(bytes, section, target)?))
        }
    };

    let secret = state.secret_or_new(&origin)?;
    let path = env.cwd.join(FILE_NAME);
    let done = if let Some(text) = &added {
        let mode = match before {
            Some(_) => fs::symlink_metadata(&path).ok().map(|m| m.mode() & 0o777),
            None => None,
        };
        files::replace(&path, text, mode).map_err(|e| InitError::Write(path.clone(), e))?;
        "Added"
    } else {
        "Already listed"
    };

    let next = if local {
        "No file is needed on this target, as long as its address is loopback or private.\n"
            .to_string()
    } else {
        format!(
            "Next: publish this line at {origin}{VERIFY_PATH}\n\n  {}\n\n\
             It shows that you control the site. The line is public; the secret behind it stays \
             on this computer.\n",
            secret.verify_line(&origin)
        )
    };
    Ok(format!(
        "{done} in {}: {origin} ({label})\n{next}Scan only systems that are yours or that you have \
         permission to scan.\n",
        shown(&path)
    ))
}

/// The content of `zwei.toml` with `target` added at its end; what was there
/// stays byte for byte. The result is read again, because a file that writes
/// `scope` in another way cannot be extended like this.
fn with_target(bytes: &[u8], section: Option<Scope>, target: Target) -> Result<Vec<u8>, InitError> {
    let entry = format!(
        "[[scope.target]]\nurl = \"{}\"\nlabel = \"{}\"\n",
        target.origin, target.label
    );
    let mut added = String::new();
    if !bytes.is_empty() {
        added.push_str(if bytes.ends_with(b"\n") { "\n" } else { "\n\n" });
    }
    if section.is_none() {
        added.push_str("[scope]\n\n");
    }
    added.push_str(&entry);
    if bytes.windows(2).any(|pair| pair == b"\r\n") {
        added = added.replace('\n', "\r\n");
    }

    let text = [bytes, added.as_bytes()].concat();
    let mut expected = section.map_or_else(Vec::new, |scope| scope.targets);
    expected.push(target);
    match scope::parse(&text) {
        Ok(scope) if scope.targets == expected => Ok(text),
        _ => Err(InitError::CannotAdd(entry)),
    }
}
