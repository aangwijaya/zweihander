//! Facts about the TLS crates chosen in ADR 0015, against a `rustls` server on
//! `127.0.0.1`: `ureq` works with the `aws-lc-rs` provider, and the two sides
//! agree on `X25519MLKEM768`. The certificate is made at test time; no key or
//! certificate is committed.

use std::io::{self, BufRead, BufReader, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::{NamedGroup, ServerConfig, ServerConnection, StreamOwned};
use ureq::tls::{Certificate, RootCerts, TlsConfig};

const PAGE: &str = "zwei-web test page";
const TIMEOUT: Duration = Duration::from_secs(10);

fn new_certificate() -> rcgen::CertifiedKey<rcgen::KeyPair> {
    rcgen::generate_simple_self_signed(["127.0.0.1".to_string()]).expect("certificate")
}

struct Server {
    url: String,
    cert: Certificate<'static>,
    /// The key exchange group of the one connection served, or why it failed.
    group: JoinHandle<io::Result<Option<NamedGroup>>>,
}

/// Serve [`PAGE`] once on a free port of `127.0.0.1`.
fn serve_once(provider: CryptoProvider) -> Server {
    let made = new_certificate();
    let key = PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_no_client_auth()
        .with_single_cert(vec![made.cert.der().clone()], key.into())
        .expect("server certificate");
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind 127.0.0.1");
    let port = listener.local_addr().expect("local address").port();

    let group = thread::spawn(move || {
        let (socket, _) = listener.accept()?;
        socket.set_read_timeout(Some(TIMEOUT))?;
        let connection = ServerConnection::new(Arc::new(config)).map_err(io::Error::other)?;
        let mut reader = BufReader::new(StreamOwned::new(connection, socket));
        let mut line = String::new();
        // The request head ends with an empty line.
        while reader.read_line(&mut line)? > 0 && line != "\r\n" {
            line.clear();
        }
        let stream = reader.get_mut();
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{PAGE}",
            PAGE.len()
        )?;
        stream.conn.send_close_notify();
        stream.flush()?;
        let group = stream.conn.negotiated_key_exchange_group();
        Ok(group.map(|g| g.name()))
    });
    Server {
        url: format!("https://127.0.0.1:{port}/"),
        cert: Certificate::from_der(made.cert.der()).to_owned(),
        group,
    }
}

/// A `ureq` client with the `aws-lc-rs` provider that trusts only `root`.
fn client(root: &Certificate<'static>) -> ureq::Agent {
    let tls = TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(aws_lc_rs::default_provider()))
        .root_certs(RootCerts::new_with_certs(std::slice::from_ref(root)))
        .build();
    ureq::Agent::config_builder()
        // By default ureq takes a proxy from the environment.
        .proxy(None)
        .timeout_global(Some(TIMEOUT))
        .tls_config(tls)
        .build()
        .new_agent()
}

/// Read the page and return the group that the server saw.
fn read_page(server: Server) -> Option<NamedGroup> {
    let page = client(&server.cert)
        .get(&server.url)
        .call()
        .expect("GET")
        .body_mut()
        .read_to_string()
        .expect("body");
    assert_eq!(page, PAGE);
    server.group.join().expect("server thread").expect("server")
}

#[test]
fn ureq_with_aws_lc_rs_negotiates_x25519mlkem768() {
    let server = serve_once(aws_lc_rs::default_provider());
    assert_eq!(read_page(server), Some(NamedGroup::X25519MLKEM768));
}

/// `zwei-web` uses the order of the provider. An upgrade of `rustls` that moves
/// the hybrid group must be noticed: the client sends a key share for the first
/// group only, so a server may then settle for a classical one.
#[test]
fn the_hybrid_group_is_offered_first() {
    let first = aws_lc_rs::default_provider().kx_groups[0].name();
    assert_eq!(first, NamedGroup::X25519MLKEM768);
}

/// The contrast to the test above: the group is the negotiated one, and a
/// server without post-quantum key exchange can still be read.
#[test]
fn a_server_with_only_x25519_is_read_over_x25519() {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519];
    assert_eq!(read_page(serve_once(provider)), Some(NamedGroup::X25519));
}

#[test]
fn an_untrusted_certificate_is_refused() {
    let server = serve_once(aws_lc_rs::default_provider());
    let other = Certificate::from_der(new_certificate().cert.der()).to_owned();
    let error = client(&other)
        .get(&server.url)
        .call()
        .expect_err("a certificate that no root vouches for");
    // ureq hands on what rustls reports during the handshake as an I/O error.
    let ureq::Error::Io(io_error) = &error else {
        panic!("expected an I/O error, got {error:?}");
    };
    let cause = io_error.get_ref().and_then(|e| e.downcast_ref());
    assert!(
        matches!(cause, Some(rustls::Error::InvalidCertificate(_))),
        "expected a certificate error, got {error:?}"
    );
    assert!(server.group.join().expect("server thread").is_err());
}
