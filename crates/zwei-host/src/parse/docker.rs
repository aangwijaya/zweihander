//! Parser for the `dockerd` command line and `daemon.json` TLS settings
//! (M7.5).
//!
//! The parser answers whether the Docker API is proven open, proven to verify
//! TLS clients, or unknown. Error text never quotes the command line or config
//! file: both can hold secrets.

use std::fmt;

use serde_json::Value;

/// Default Docker daemon configuration file.
pub const DEFAULT_CONFIG_FILE: &str = "/etc/docker/daemon.json";

/// Result of reading the Docker daemon TLS settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockerTls {
    /// The API does not verify TLS clients.
    Open,
    /// `tlsverify` is true, or `tls` is true without `tlsverify` set.
    Verified,
    /// The settings could not be proven (bad input, plugin, or refused file).
    Unknown,
}

/// The daemon config file as available to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonConfig<'a> {
    /// No config file was present.
    Missing,
    /// Text of the config file.
    Text(&'a str),
    /// The config file existed but could not be read safely.
    Refused,
}

/// TLS and authorization settings parsed from `daemon.json`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DaemonSettings {
    pub tls: Option<bool>,
    pub tlsverify: Option<bool>,
    pub authorization_plugin: bool,
}

/// Relevant options parsed from `/proc/<pid>/cmdline`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DockerdArgs {
    pub config_file: Option<String>,
    pub tls: Option<bool>,
    pub tlsverify: Option<bool>,
    pub authorization_plugin: bool,
}

/// Why a command line or config file could not be parsed. Messages are static
/// and never include input text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DockerParseError {
    EmptyCmdline,
    MissingValue,
    InvalidBool,
    InvalidJson,
    NotObject,
    InvalidField,
}

impl fmt::Display for DockerParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DockerParseError::EmptyCmdline => "empty command line",
            DockerParseError::MissingValue => "flag value is missing",
            DockerParseError::InvalidBool => "invalid boolean value",
            DockerParseError::InvalidJson => "invalid daemon.json",
            DockerParseError::NotObject => "daemon.json is not a JSON object",
            DockerParseError::InvalidField => "daemon.json has an invalid field value",
        })
    }
}

impl std::error::Error for DockerParseError {}

fn parse_go_bool(value: &str) -> Result<bool, DockerParseError> {
    match value {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Ok(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Ok(false),
        _ => Err(DockerParseError::InvalidBool),
    }
}

/// Parse `/proc/<pid>/cmdline` (NUL-separated arguments).
pub fn parse_cmdline(cmdline: &[u8]) -> Result<DockerdArgs, DockerParseError> {
    if cmdline.is_empty() {
        return Err(DockerParseError::EmptyCmdline);
    }
    let mut parts: Vec<String> = cmdline
        .split(|b| *b == 0)
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect();
    while parts.last().is_some_and(String::is_empty) {
        parts.pop();
    }
    if parts.is_empty() {
        return Err(DockerParseError::EmptyCmdline);
    }
    let mut args = DockerdArgs::default();
    let mut i = if parts[0].starts_with('-') { 0 } else { 1 };
    while i < parts.len() {
        let arg = parts[i].as_str();
        if arg == "--" {
            break;
        }
        let Some(rest) = arg.strip_prefix("--") else {
            i += 1;
            continue;
        };
        let (name, value) = match rest.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (rest, None),
        };
        match name {
            "tls" => {
                args.tls = Some(match value {
                    Some(v) => parse_go_bool(v)?,
                    None => true,
                });
                i += 1;
            }
            "tlsverify" => {
                args.tlsverify = Some(match value {
                    Some(v) => parse_go_bool(v)?,
                    None => true,
                });
                i += 1;
            }
            "config-file" => {
                let path = match value {
                    Some(v) => v.to_string(),
                    None => {
                        let Some(v) = parts.get(i + 1) else {
                            return Err(DockerParseError::MissingValue);
                        };
                        i += 1;
                        v.clone()
                    }
                };
                args.config_file = Some(path);
                i += 1;
            }
            "authorization-plugin" => {
                args.authorization_plugin = true;
                if value.is_none() && parts.get(i + 1).is_some_and(|v| !v.starts_with('-')) {
                    i += 1;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    Ok(args)
}

/// The config file path named by `--config-file`, when present.
pub fn config_file_from_cmdline(cmdline: &[u8]) -> Result<Option<String>, DockerParseError> {
    Ok(parse_cmdline(cmdline)?.config_file)
}

/// Parse `daemon.json`.
pub fn parse_daemon_json(text: &str) -> Result<DaemonSettings, DockerParseError> {
    let value: Value = serde_json::from_str(text).map_err(|_| DockerParseError::InvalidJson)?;
    let obj = value.as_object().ok_or(DockerParseError::NotObject)?;
    let tls = bool_field(obj, "tls")?;
    let tlsverify = bool_field(obj, "tlsverify")?;
    let authorization_plugin = match obj.get("authorization-plugins") {
        None => false,
        Some(Value::Array(items)) if items.is_empty() => false,
        Some(Value::Array(items)) if items.iter().all(Value::is_string) => true,
        Some(_) => return Err(DockerParseError::InvalidField),
    };
    Ok(DaemonSettings {
        tls,
        tlsverify,
        authorization_plugin,
    })
}

fn bool_field(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<bool>, DockerParseError> {
    match obj.get(key) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(DockerParseError::InvalidField),
    }
}

/// Decide the TLS state from parsed arguments and a config file.
pub fn assess_args(args: &DockerdArgs, config: DaemonConfig<'_>) -> DockerTls {
    if args.authorization_plugin {
        return DockerTls::Unknown;
    }
    let settings = match config {
        DaemonConfig::Missing => DaemonSettings::default(),
        DaemonConfig::Refused => return DockerTls::Unknown,
        DaemonConfig::Text(text) => match parse_daemon_json(text) {
            Ok(settings) => settings,
            Err(_) => return DockerTls::Unknown,
        },
    };
    if settings.authorization_plugin {
        return DockerTls::Unknown;
    }
    if let Some(verify) = args.tlsverify.or(settings.tlsverify) {
        return if verify {
            DockerTls::Verified
        } else {
            DockerTls::Open
        };
    }
    match args.tls.or(settings.tls) {
        Some(true) => DockerTls::Verified,
        _ => DockerTls::Open,
    }
}

/// Decide the TLS state from a raw `/proc/<pid>/cmdline` and daemon config.
pub fn assess_dockerd(cmdline: &[u8], config: DaemonConfig<'_>) -> DockerTls {
    match parse_cmdline(cmdline) {
        Ok(args) => assess_args(&args, config),
        Err(_) => DockerTls::Unknown,
    }
}
