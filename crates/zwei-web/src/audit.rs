//! The audit log: what was sent, as JSON Lines in the state folder of the user,
//! never in the repo. One new file per run. It holds no query, header or body.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use zwei_core::format_utc;
use zwei_core::verify::to_hex;

use crate::files;
use crate::state::{State, StateError};

/// The log of one run.
pub struct AuditLog(Mutex<File>);

/// How a request ended.
pub struct Outcome {
    /// `None` when no answer began.
    pub status: Option<u16>,
    /// Why there is no complete answer.
    pub error: Option<String>,
}

#[derive(Serialize)]
struct Line<'a> {
    time: String,
    /// `request` before it is sent, `answer` after it ended.
    event: &'a str,
    /// The same in both lines of a request.
    id: u32,
    method: &'a str,
    url: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<&'a str>,
}

impl AuditLog {
    /// Make a new file in `audit/` in the state folder.
    pub fn create(state: &State) -> Result<AuditLog, StateError> {
        let folder = state.make_folder("audit")?;
        let make = || {
            let time = format_utc(now()).replace(':', "");
            let name = format!("{time}-{}.jsonl", to_hex(&files::random::<4>()?));
            let path = folder.join(name);
            OpenOptions::new()
                .append(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
        };
        match make() {
            Ok(file) => Ok(AuditLog::to_file(file)),
            Err(e) => Err(StateError::Write(folder, e)),
        }
    }

    /// A log in an open file.
    pub fn to_file(file: File) -> AuditLog {
        AuditLog(Mutex::new(file))
    }

    /// The line before a request. When it fails the request must not be sent.
    /// `url` has no query.
    pub(crate) fn request(&self, id: u32, method: &str, url: &str) -> io::Result<()> {
        self.write("request", id, method, url, None, None)
    }

    /// The line after a request.
    pub(crate) fn answer(
        &self,
        id: u32,
        method: &str,
        url: &str,
        outcome: &Outcome,
    ) -> io::Result<()> {
        let error = outcome.error.as_deref();
        self.write("answer", id, method, url, outcome.status, error)
    }

    fn write(
        &self,
        event: &str,
        id: u32,
        method: &str,
        url: &str,
        status: Option<u16>,
        error: Option<&str>,
    ) -> io::Result<()> {
        let mut line = serde_json::to_vec(&Line {
            time: format_utc(now()),
            event,
            id,
            method,
            url,
            status,
            error,
        })?;
        line.push(b'\n');
        let mut file = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        file.write_all(&line)
    }
}

/// Unix seconds.
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}
