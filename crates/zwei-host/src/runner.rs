//! External commands: a fixed allowlist of absolute paths, `env_clear`, no
//! shell, and a timeout. Tests inject canned outputs with [`CannedRunner`].

use std::io::{self, Read};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// The only programs a [`CommandRunner`] may start, by exact path.
pub const ALLOWED_COMMANDS: [&str; 5] = [
    "/usr/sbin/nft",
    "/usr/sbin/iptables",
    "/usr/sbin/ufw",
    "/usr/sbin/sshd",
    "/usr/bin/ssh",
];

/// Largest stdout or stderr kept from one command (4 MiB).
const MAX_OUTPUT_BYTES: u64 = 4 * 1024 * 1024;

/// True when `program` is exactly one of [`ALLOWED_COMMANDS`].
pub fn is_allowed(program: &str) -> bool {
    ALLOWED_COMMANDS.contains(&program)
}

/// Output of a finished command.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CmdOutput {
    /// Exit code; `None` when killed by a signal.
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Why a command produced no output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmdError {
    /// The path is not in [`ALLOWED_COMMANDS`]; nothing was started.
    NotAllowed,
    /// The program is not installed.
    NotFound,
    /// The program ran longer than the timeout and was killed.
    Timeout,
    /// Any other I/O error.
    Io(io::ErrorKind),
}

impl std::fmt::Display for CmdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CmdError::NotAllowed => f.write_str("command is not in the allowlist"),
            CmdError::NotFound => f.write_str("command not found"),
            CmdError::Timeout => f.write_str("command timed out"),
            CmdError::Io(k) => write!(f, "I/O error: {k}"),
        }
    }
}

impl std::error::Error for CmdError {}

/// Runs one of the [`ALLOWED_COMMANDS`].
pub trait CommandRunner {
    /// Run `program` with `args`. Refuses any program outside the allowlist
    /// with [`CmdError::NotAllowed`].
    fn run(&self, program: &str, args: &[&str]) -> Result<CmdOutput, CmdError>;
}

/// The real runner: fixed path, `env_clear`, no shell, stdin closed, timeout.
#[derive(Debug, Clone, Copy)]
pub struct SystemRunner {
    timeout: Duration,
}

impl Default for SystemRunner {
    fn default() -> Self {
        SystemRunner::new()
    }
}

impl SystemRunner {
    /// A runner with a 10 second timeout.
    pub fn new() -> SystemRunner {
        SystemRunner {
            timeout: Duration::from_secs(10),
        }
    }

    /// Change the timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> SystemRunner {
        self.timeout = timeout;
        self
    }
}

fn drain(mut r: impl Read + Send + 'static) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut r).take(MAX_OUTPUT_BYTES).read_to_end(&mut buf);
        // Keep reading so the child never blocks on a full pipe.
        let _ = io::copy(&mut r, &mut io::sink());
        buf
    })
}

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CmdOutput, CmdError> {
        if !is_allowed(program) {
            return Err(CmdError::NotAllowed);
        }
        let mut child = Command::new(program)
            .args(args)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => CmdError::NotFound,
                k => CmdError::Io(k),
            })?;
        let out = child.stdout.take().map(drain);
        let err = child.stderr.take().map(drain);
        let deadline = Instant::now() + self.timeout;
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(CmdError::Timeout);
                }
                Ok(None) => thread::sleep(Duration::from_millis(10)),
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(CmdError::Io(e.kind()));
                }
            }
        };
        let join = |h: Option<thread::JoinHandle<Vec<u8>>>| {
            h.and_then(|h| h.join().ok()).unwrap_or_default()
        };
        Ok(CmdOutput {
            status: status.code(),
            stdout: join(out),
            stderr: join(err),
        })
    }
}

/// A runner for tests: returns canned outputs and starts nothing. It applies
/// the same allowlist; an unknown command gives [`CmdError::NotFound`].
#[derive(Debug, Clone, Default)]
pub struct CannedRunner {
    canned: Vec<(String, Vec<String>, CmdOutput)>,
}

impl CannedRunner {
    /// A runner with no canned outputs.
    pub fn new() -> CannedRunner {
        CannedRunner::default()
    }

    /// Answer `program args` with exit code 0 and `stdout`.
    pub fn with(self, program: &str, args: &[&str], stdout: &[u8]) -> CannedRunner {
        self.with_output(
            program,
            args,
            CmdOutput {
                status: Some(0),
                stdout: stdout.to_vec(),
                stderr: Vec::new(),
            },
        )
    }

    /// Answer `program args` with a full [`CmdOutput`].
    pub fn with_output(mut self, program: &str, args: &[&str], output: CmdOutput) -> CannedRunner {
        self.canned.push((
            program.to_string(),
            args.iter().map(|a| a.to_string()).collect(),
            output,
        ));
        self
    }
}

impl CommandRunner for CannedRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<CmdOutput, CmdError> {
        if !is_allowed(program) {
            return Err(CmdError::NotAllowed);
        }
        self.canned
            .iter()
            .find(|(p, a, _)| p == program && a.iter().map(String::as_str).eq(args.iter().copied()))
            .map(|(_, _, o)| o.clone())
            .ok_or(CmdError::NotFound)
    }
}
