//! The state folder of the Web Scanner: one secret for every origin that this
//! user ran `zwei-web init` for.
//!
//! `zwei.toml` comes from the repo, so anyone who gets a change merged can add a
//! target to it. The entry here is what the user did on this computer. Without
//! it nothing is sent to a target, not even to a local one.

use std::fmt;
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zwei_core::safe_read::{ReadOpts, SafeReadError, safe_read};
use zwei_core::verify::{SECRET_BYTES, to_hex, verify_line};

use crate::cli::{EXIT_USAGE, EXIT_WRITE};
use crate::scope::{Origin, Scope};
use crate::{Env, files, shown};

const FOLDER_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;
const MAX_BYTES: u64 = 4096;

/// The secret of one origin. `Debug` does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret([u8; SECRET_BYTES]);

impl Secret {
    pub fn as_bytes(&self) -> &[u8; SECRET_BYTES] {
        &self.0
    }

    /// The line that proves control over `origin`.
    pub fn verify_line(&self, origin: &Origin) -> String {
        verify_line(&self.0, &origin.to_string())
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(…)")
    }
}

/// Why the state cannot be used.
#[derive(Debug)]
pub enum StateError {
    /// Neither `$XDG_STATE_HOME` nor `$HOME` is an absolute path.
    NoHome,
    /// The state folder would be inside the current git repo.
    InsideRepo(PathBuf),
    /// A folder is a symlink, not a folder, or owned by someone else.
    Folder(PathBuf),
    Read(PathBuf, SafeReadError),
    /// Group or others have access to the file.
    TooOpen(PathBuf),
    /// The file is not an entry for the origin it is named after.
    Damaged(PathBuf),
    /// These targets have no entry.
    NoEntry(Vec<Origin>),
    Write(PathBuf, io::Error),
}

impl StateError {
    pub fn exit_code(&self) -> u8 {
        match self {
            StateError::Write(..) => EXIT_WRITE,
            _ => EXIT_USAGE,
        }
    }
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateError::NoHome => {
                f.write_str("no state folder: set HOME or XDG_STATE_HOME to an absolute path")
            }
            StateError::InsideRepo(path) => write!(
                f,
                "the state folder {} is inside the current git repo, where its secrets could be \
                 committed; set XDG_STATE_HOME to another folder",
                shown(path)
            ),
            StateError::Folder(path) => write!(
                f,
                "{} must be a folder of the current user and not a symlink",
                shown(path)
            ),
            StateError::Read(path, e) => write!(f, "cannot read {}: {e}", shown(path)),
            StateError::TooOpen(path) => write!(
                f,
                "other users may have read the secret in {}, which must have mode 0600; delete \
                 the file and run `zwei-web init` again",
                shown(path)
            ),
            StateError::Damaged(path) => write!(
                f,
                "{} is damaged; delete it and run `zwei-web init` again",
                shown(path)
            ),
            StateError::NoEntry(origins) => {
                f.write_str(
                    "zwei.toml lists targets that were not set up on this computer. If you may \
                     scan them, run:",
                )?;
                for origin in origins {
                    // Shells treat the brackets of an IPv6 address as a pattern.
                    let quote = if origin.to_string().contains('[') {
                        "'"
                    } else {
                        ""
                    };
                    write!(f, "\n  zwei-web init {quote}{origin}{quote}")?;
                }
                Ok(())
            }
            StateError::Write(path, e) => write!(f, "cannot write {}: {e}", shown(path)),
        }
    }
}

impl std::error::Error for StateError {}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    origin: String,
    secret: String,
}

/// The state folder. Locating it writes nothing.
#[derive(Debug, Clone)]
pub struct State {
    /// The existing folder that the state folders are made in, or will be.
    base: PathBuf,
    euid: Option<u32>,
}

impl State {
    /// `$XDG_STATE_HOME`, or `~/.local/state` when that is unset or relative. A
    /// place inside the current git repo is refused.
    pub fn locate(env: &Env) -> Result<State, StateError> {
        let absolute = |path: &Option<PathBuf>| path.clone().filter(|p| p.is_absolute());
        let base = absolute(&env.xdg_state_home)
            .or_else(|| absolute(&env.home).map(|home| home.join(".local/state")))
            .ok_or(StateError::NoHome)?;
        let base = real_path(&base).map_err(|e| StateError::Read(base, e.into()))?;
        let state = State {
            base,
            euid: env.euid,
        };
        let cwd = real_path(&env.cwd).map_err(|e| StateError::Read(env.cwd.clone(), e.into()))?;
        let repo = cwd
            .ancestors()
            .find(|folder| fs::symlink_metadata(folder.join(".git")).is_ok());
        let folder = state.folder();
        if repo.is_some_and(|repo| folder.starts_with(repo)) {
            return Err(StateError::InsideRepo(folder));
        }
        Ok(state)
    }

    /// `<state>/zweihander/web`.
    pub fn folder(&self) -> PathBuf {
        self.base.join("zweihander/web")
    }

    /// The secret of `origin`, or `None` when it has no entry.
    pub fn secret(&self, origin: &Origin) -> Result<Option<Secret>, StateError> {
        let path = self.entry_path(origin);
        let opts = ReadOpts {
            owner: files::owner(&self.base, self.euid),
            max_bytes: MAX_BYTES,
        };
        let bytes = match safe_read(&path, &opts) {
            Ok(bytes) => bytes,
            Err(SafeReadError::Io(ErrorKind::NotFound)) => return Ok(None),
            Err(e) => return Err(StateError::Read(path, e)),
        };
        match fs::symlink_metadata(&path) {
            Ok(m) if m.mode() & 0o077 == 0 => {}
            Ok(_) => return Err(StateError::TooOpen(path)),
            Err(e) => return Err(StateError::Read(path, e.into())),
        }
        let secret = serde_json::from_slice::<Entry>(&bytes)
            .ok()
            .filter(|entry| entry.origin == origin.to_string())
            .and_then(|entry| from_hex(&entry.secret));
        match secret {
            Some(secret) => Ok(Some(Secret(secret))),
            None => Err(StateError::Damaged(path)),
        }
    }

    /// The secret of `origin`; a new random one when it has no entry yet.
    pub fn secret_or_new(&self, origin: &Origin) -> Result<Secret, StateError> {
        self.make_folder("targets")?;
        if let Some(secret) = self.secret(origin)? {
            return Ok(secret);
        }
        let path = self.entry_path(origin);
        let write = || {
            let secret = files::random::<SECRET_BYTES>()?;
            let entry = Entry {
                origin: origin.to_string(),
                secret: to_hex(&secret),
            };
            let json = serde_json::to_vec(&entry)?;
            files::replace(&path, &json, Some(FILE_MODE))?;
            Ok(Secret(secret))
        };
        write().map_err(|e| StateError::Write(path.clone(), e))
    }

    /// The secret of every target in `scope`, in the same order. A target
    /// without an entry is an error, a local one too.
    pub fn secrets_for(&self, scope: &Scope) -> Result<Vec<Secret>, StateError> {
        let mut secrets = Vec::with_capacity(scope.targets.len());
        let mut missing = Vec::new();
        for target in &scope.targets {
            match self.secret(&target.origin)? {
                Some(secret) => secrets.push(secret),
                None => missing.push(target.origin.clone()),
            }
        }
        if missing.is_empty() {
            Ok(secrets)
        } else {
            Err(StateError::NoEntry(missing))
        }
    }

    /// One file for each origin, so that two `init` at the same time do not
    /// lose an entry. A host holds no `/`.
    fn entry_path(&self, origin: &Origin) -> PathBuf {
        let scheme = if origin.is_https() { "https" } else { "http" };
        let name = format!("{scheme}-{}-{}.json", origin.port(), origin.host());
        self.folder().join("targets").join(name)
    }

    /// `name` in the state folder. Makes the folders that are missing and
    /// closes those that are too open.
    pub(crate) fn make_folder(&self, name: &str) -> Result<PathBuf, StateError> {
        let mut builder = DirBuilder::new();
        builder.mode(FOLDER_MODE);
        builder
            .recursive(true)
            .create(&self.base)
            .map_err(|e| StateError::Write(self.base.clone(), e))?;
        builder.recursive(false);
        let owner = files::owner(&self.base, self.euid);

        let mut folder = self.base.clone();
        for name in ["zweihander", "web", name] {
            folder.push(name);
            let made = match builder.create(&folder) {
                Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
                other => other,
            };
            let metadata = made
                .and_then(|()| fs::symlink_metadata(&folder))
                .map_err(|e| StateError::Write(folder.clone(), e))?;
            if !metadata.is_dir() || metadata.uid() != owner {
                return Err(StateError::Folder(folder));
            }
            // A folder that its owner made read-only stays read-only.
            let mode = metadata.mode() & 0o7777;
            if mode & !FOLDER_MODE != 0 {
                fs::set_permissions(&folder, Permissions::from_mode(mode & FOLDER_MODE))
                    .map_err(|e| StateError::Write(folder.clone(), e))?;
            }
        }
        Ok(folder)
    }
}

/// `path` with symlinks and `..` resolved, also when its last parts do not
/// exist yet.
fn real_path(path: &Path) -> io::Result<PathBuf> {
    match path.canonicalize() {
        Err(e) if e.kind() == ErrorKind::NotFound => match (path.parent(), path.file_name()) {
            (Some(parent), Some(name)) => Ok(real_path(parent)?.join(name)),
            // It ends in `..` below a folder that does not exist.
            _ => Err(e),
        },
        other => other,
    }
}

fn from_hex(text: &str) -> Option<[u8; SECRET_BYTES]> {
    if text.len() != SECRET_BYTES * 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0; SECRET_BYTES];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}
