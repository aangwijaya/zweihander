//! M7.5 acceptance: public `dockerd` command line and `daemon.json` parser.

mod common;

use std::fs;

use common::fixture;
use zwei_host::parse::docker::{
    DEFAULT_CONFIG_FILE, DaemonConfig, DockerParseError, DockerTls, assess_args, assess_dockerd,
    config_file_from_cmdline, parse_cmdline, parse_daemon_json,
};

fn cmdline(args: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for arg in args {
        out.extend_from_slice(arg.as_bytes());
        out.push(0);
    }
    out
}

fn docker_fixture(name: &str) -> String {
    fs::read_to_string(fixture(&format!("network/docker/{name}")))
        .unwrap_or_else(|e| panic!("read fixture {name}: {e}"))
}

fn state(args: &[&str], config: DaemonConfig<'_>) -> DockerTls {
    assess_dockerd(&cmdline(args), config)
}

#[test]
fn cmdline_parses_tls_flags_booleans_and_config_file_forms() {
    assert_eq!(DEFAULT_CONFIG_FILE, "/etc/docker/daemon.json");

    let args = parse_cmdline(&cmdline(&["/usr/bin/dockerd"])).expect("plain cmdline");
    assert_eq!(args.tls, None);
    assert_eq!(args.tlsverify, None);
    assert_eq!(args.config_file, None);
    assert!(!args.authorization_plugin);

    let args = parse_cmdline(&cmdline(&["/usr/bin/dockerd", "--tls"])).expect("--tls");
    assert_eq!(args.tls, Some(true));
    assert_eq!(args.tlsverify, None);

    let args = parse_cmdline(&cmdline(&["/usr/bin/dockerd", "--tls=false"])).expect("--tls=false");
    assert_eq!(args.tls, Some(false));

    let args = parse_cmdline(&cmdline(&["/usr/bin/dockerd", "--tlsverify"])).expect("--tlsverify");
    assert_eq!(args.tlsverify, Some(true));

    let args =
        parse_cmdline(&cmdline(&["/usr/bin/dockerd", "--tlsverify=false"])).expect("false verify");
    assert_eq!(args.tlsverify, Some(false));

    for value in ["1", "t", "T", "TRUE", "true", "True"] {
        let arg = format!("--tlsverify={value}");
        let args = parse_cmdline(&cmdline(&["/usr/bin/dockerd", &arg])).expect("Go true");
        assert_eq!(args.tlsverify, Some(true), "{value}");
    }
    for value in ["0", "f", "F", "FALSE", "false", "False"] {
        let arg = format!("--tlsverify={value}");
        let args = parse_cmdline(&cmdline(&["/usr/bin/dockerd", &arg])).expect("Go false");
        assert_eq!(args.tlsverify, Some(false), "{value}");
    }

    let args = parse_cmdline(&cmdline(&[
        "/usr/bin/dockerd",
        "--config-file",
        "/etc/docker/other.json",
    ]))
    .expect("separate config-file");
    assert_eq!(args.config_file.as_deref(), Some("/etc/docker/other.json"));
    assert_eq!(
        config_file_from_cmdline(&cmdline(&[
            "/usr/bin/dockerd",
            "--config-file=/etc/docker/other.json",
        ]))
        .expect("inline config-file"),
        Some("/etc/docker/other.json".to_string())
    );

    let args = parse_cmdline(&cmdline(&[
        "/usr/bin/dockerd",
        "--authorization-plugin=FAKE_authz",
    ]))
    .expect("plugin flag");
    assert!(args.authorization_plugin);
    let args = parse_cmdline(&cmdline(&[
        "/usr/bin/dockerd",
        "--authorization-plugin",
        "FAKE_authz",
    ]))
    .expect("plugin separate");
    assert!(args.authorization_plugin);

    let secret = "FAKE_secret_value";
    let err = parse_cmdline(&cmdline(&["/usr/bin/dockerd", &format!("--tls={secret}")]))
        .expect_err("invalid bool");
    assert_eq!(err, DockerParseError::InvalidBool);
    assert!(!err.to_string().contains(secret));
    assert_eq!(
        parse_cmdline(&cmdline(&["/usr/bin/dockerd", "--config-file"])),
        Err(DockerParseError::MissingValue)
    );
    assert_eq!(parse_cmdline(b""), Err(DockerParseError::EmptyCmdline));
    assert_eq!(parse_cmdline(b"\0\0"), Err(DockerParseError::EmptyCmdline));

    let args = parse_cmdline(&cmdline(&["/usr/bin/dockerd", "--label=FAKE_secret_value"]))
        .expect("unknown flag ignored");
    assert_eq!(args, Default::default());
}

#[test]
fn daemon_json_reads_boolean_fields_and_plugins() {
    assert_eq!(
        parse_daemon_json(&docker_fixture("tls_true.json")),
        Ok(zwei_host::parse::docker::DaemonSettings {
            tls: Some(true),
            tlsverify: None,
            authorization_plugin: false,
        })
    );
    let verify = parse_daemon_json(&docker_fixture("tlsverify_false.json")).expect("json");
    assert_eq!(verify.tlsverify, Some(false));
    let both = parse_daemon_json(&docker_fixture("tls_true_verify_false.json")).expect("both");
    assert_eq!(both.tls, Some(true));
    assert_eq!(both.tlsverify, Some(false));
    assert!(
        parse_daemon_json(&docker_fixture("plugin.json"))
            .expect("plugin json")
            .authorization_plugin
    );
    assert!(
        !parse_daemon_json(r#"{"authorization-plugins": []}"#)
            .expect("empty plugin")
            .authorization_plugin
    );
    assert_eq!(
        parse_daemon_json(&docker_fixture("broken.json")),
        Err(DockerParseError::InvalidJson)
    );
    assert_eq!(parse_daemon_json("[]"), Err(DockerParseError::NotObject));
    assert_eq!(
        parse_daemon_json(&docker_fixture("string_bool.json")),
        Err(DockerParseError::InvalidField)
    );
    assert_eq!(
        parse_daemon_json(r#"{"tlsverify": null}"#),
        Err(DockerParseError::InvalidField)
    );
    assert_eq!(
        parse_daemon_json(r#"{"authorization-plugins": "FAKE_plugin"}"#),
        Err(DockerParseError::InvalidField)
    );
    assert_eq!(
        parse_daemon_json(r#"{"debug": true, "tls": true}"#)
            .expect("other keys ignored")
            .tls,
        Some(true)
    );
}

#[test]
fn assess_dockerd_decides_open_verified_or_unknown() {
    let tlstrue = docker_fixture("tls_true.json");
    let tlsfalse = docker_fixture("tls_false.json");
    let verifytrue = docker_fixture("tlsverify_true.json");
    let verifyfalse = docker_fixture("tlsverify_false.json");
    let broken = docker_fixture("broken.json");
    let string_bool = docker_fixture("string_bool.json");
    let plugin = docker_fixture("plugin.json");

    let base = ["/usr/bin/dockerd"];
    assert_eq!(state(&base, DaemonConfig::Missing), DockerTls::Open);
    assert_eq!(
        state(&["/usr/bin/dockerd", "--tls"], DaemonConfig::Missing),
        DockerTls::Verified
    );
    assert_eq!(
        state(&["/usr/bin/dockerd", "--tls=false"], DaemonConfig::Missing),
        DockerTls::Open
    );
    assert_eq!(
        state(&["/usr/bin/dockerd", "--tlsverify"], DaemonConfig::Missing),
        DockerTls::Verified
    );
    assert_eq!(
        state(
            &["/usr/bin/dockerd", "--tlsverify=false"],
            DaemonConfig::Missing
        ),
        DockerTls::Open
    );

    assert_eq!(
        state(&base, DaemonConfig::Text(&tlstrue)),
        DockerTls::Verified
    );
    assert_eq!(state(&base, DaemonConfig::Text(&tlsfalse)), DockerTls::Open);
    assert_eq!(
        state(&base, DaemonConfig::Text(&verifytrue)),
        DockerTls::Verified
    );
    assert_eq!(
        state(&base, DaemonConfig::Text(&verifyfalse)),
        DockerTls::Open
    );
    let both = docker_fixture("tls_true_verify_false.json");
    assert_eq!(
        state(&base, DaemonConfig::Text(&both)),
        DockerTls::Open,
        "tlsverify false decides even when tls is true"
    );

    assert_eq!(
        state(
            &["/usr/bin/dockerd", "--tlsverify=false"],
            DaemonConfig::Text(&verifytrue)
        ),
        DockerTls::Open,
        "a flag overrides the file"
    );
    assert_eq!(
        state(
            &["/usr/bin/dockerd", "--tls=false"],
            DaemonConfig::Text(&tlstrue)
        ),
        DockerTls::Open,
        "a flag overrides the file"
    );
    assert_eq!(
        state(
            &["/usr/bin/dockerd", "--tls"],
            DaemonConfig::Text(&tlsfalse)
        ),
        DockerTls::Verified,
        "a flag overrides the file"
    );
    assert_eq!(
        state(
            &["/usr/bin/dockerd", "--tls=false"],
            DaemonConfig::Text(&verifytrue)
        ),
        DockerTls::Verified,
        "tlsverify decides when it is set"
    );
    assert_eq!(
        state(
            &["/usr/bin/dockerd", "--tls=true"],
            DaemonConfig::Text(&verifyfalse)
        ),
        DockerTls::Open,
        "tlsverify decides when it is set"
    );

    assert_eq!(state(&base, DaemonConfig::Refused), DockerTls::Unknown);
    assert_eq!(
        state(&["/usr/bin/dockerd", "--tlsverify"], DaemonConfig::Refused),
        DockerTls::Unknown
    );
    assert_eq!(
        state(&base, DaemonConfig::Text(&broken)),
        DockerTls::Unknown
    );
    assert_eq!(
        state(&base, DaemonConfig::Text(&string_bool)),
        DockerTls::Unknown
    );
    assert_eq!(
        state(&base, DaemonConfig::Text(&plugin)),
        DockerTls::Unknown
    );
    assert_eq!(
        state(
            &["/usr/bin/dockerd", "--tlsverify"],
            DaemonConfig::Text(&plugin)
        ),
        DockerTls::Unknown,
        "an authorization plugin makes the API state unknown"
    );
    assert_eq!(
        state(
            &["/usr/bin/dockerd", "--authorization-plugin=FAKE_authz"],
            DaemonConfig::Missing
        ),
        DockerTls::Unknown
    );
    assert_eq!(
        assess_dockerd(b"", DaemonConfig::Missing),
        DockerTls::Unknown
    );
    assert_eq!(
        assess_dockerd(
            b"/usr/bin/dockerd\0--tls=FAKE_secret_value\0",
            DaemonConfig::Missing
        ),
        DockerTls::Unknown
    );
    assert_eq!(
        assess_dockerd(
            &cmdline(&["/usr/bin/dockerd", "--label=FAKE_secret_value"]),
            DaemonConfig::Missing
        ),
        DockerTls::Open
    );

    let args = parse_cmdline(&cmdline(&["/usr/bin/dockerd"])).expect("args");
    assert_eq!(
        assess_args(&args, DaemonConfig::Text(&verifytrue)),
        DockerTls::Verified
    );
}
