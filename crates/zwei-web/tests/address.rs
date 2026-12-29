//! Which addresses may be scanned. No test resolves a name: the addresses are
//! given.

use std::net::IpAddr;

use zwei_web::address::{Refusal, Verdict, judge};

fn verdict(host: &str, addresses: &[&str]) -> Verdict {
    let addresses: Vec<IpAddr> = addresses
        .iter()
        .map(|a| a.parse().unwrap_or_else(|_| panic!("address {a}")))
        .collect();
    judge(host, &addresses)
}

/// What an address means, before the name is taken into account.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Public,
    /// Loopback or private.
    Inside,
    Never(Refusal),
}

use Kind::{Inside, Never, Public};

/// The first and last address of every range, and the addresses next to it.
const RANGES: &[(&str, Kind)] = &[
    // Unspecified.
    ("0.0.0.0", Never(Refusal::Unspecified)),
    ("0.255.255.255", Never(Refusal::Unspecified)),
    ("1.0.0.0", Public),
    ("::", Never(Refusal::Unspecified)),
    // 10.0.0.0/8
    ("9.255.255.255", Public),
    ("10.0.0.0", Inside),
    ("10.255.255.255", Inside),
    ("11.0.0.0", Public),
    // 100.64.0.0/10
    ("100.63.255.255", Public),
    ("100.64.0.0", Never(Refusal::SharedAddressSpace)),
    ("100.127.255.255", Never(Refusal::SharedAddressSpace)),
    ("100.128.0.0", Public),
    // 127.0.0.0/8
    ("126.255.255.255", Public),
    ("127.0.0.0", Inside),
    ("127.0.0.1", Inside),
    ("127.255.255.255", Inside),
    ("128.0.0.0", Public),
    // 169.254.0.0/16
    ("169.253.255.255", Public),
    ("169.254.0.0", Never(Refusal::LinkLocal)),
    ("169.254.169.254", Never(Refusal::LinkLocal)),
    ("169.254.255.255", Never(Refusal::LinkLocal)),
    ("169.255.0.0", Public),
    // 172.16.0.0/12
    ("172.15.255.255", Public),
    ("172.16.0.0", Inside),
    ("172.31.255.255", Inside),
    ("172.32.0.0", Public),
    // 192.168.0.0/16
    ("192.167.255.255", Public),
    ("192.168.0.0", Inside),
    ("192.168.255.255", Inside),
    ("192.169.0.0", Public),
    // 224.0.0.0/4
    ("223.255.255.255", Public),
    ("224.0.0.0", Never(Refusal::Multicast)),
    ("239.255.255.255", Never(Refusal::Multicast)),
    // 240.0.0.0/4
    ("240.0.0.0", Never(Refusal::Reserved)),
    ("255.255.255.255", Never(Refusal::Reserved)),
    // ::1
    ("::1", Inside),
    // fc00::/7
    ("fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Public),
    ("fc00::", Inside),
    ("fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Inside),
    ("fe00::", Public),
    // fe80::/10
    ("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", Public),
    ("fe80::", Never(Refusal::LinkLocal)),
    (
        "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        Never(Refusal::LinkLocal),
    ),
    // fec0::/10
    ("fec0::", Never(Refusal::Reserved)),
    // ff00::/8
    (
        "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        Never(Refusal::Reserved),
    ),
    ("ff00::", Never(Refusal::Multicast)),
    ("ff02::1", Never(Refusal::Multicast)),
    ("2606:4700::1111", Public),
    // IPv4-mapped.
    ("::ffff:8.8.8.8", Public),
    ("::ffff:127.0.0.1", Inside),
    ("::ffff:10.0.0.1", Inside),
    ("::ffff:169.254.169.254", Never(Refusal::LinkLocal)),
    ("::ffff:0.0.0.0", Never(Refusal::Unspecified)),
    ("::ffff:100.64.0.1", Never(Refusal::SharedAddressSpace)),
    ("::ffff:224.0.0.1", Never(Refusal::Multicast)),
    // IPv4-compatible.
    ("::8.8.8.8", Public),
    ("::127.0.0.1", Inside),
    ("::192.168.1.1", Inside),
    ("::169.254.169.254", Never(Refusal::LinkLocal)),
    // NAT64: the same addresses behind a gateway.
    ("64:ff9b::8.8.8.8", Public),
    ("64:ff9b::127.0.0.1", Never(Refusal::Translated)),
    ("64:ff9b::192.168.1.1", Never(Refusal::Translated)),
    ("64:ff9b::169.254.169.254", Never(Refusal::Translated)),
    // Not the NAT64 prefix.
    ("64:ff9b:0:0:0:1:7f00:1", Public),
    // 6to4.
    ("2002:808:808::1", Public),
    ("2002:7f00:1::1", Never(Refusal::Translated)),
    ("2002:a9fe:a9fe::1", Never(Refusal::Translated)),
    ("2003:7f00:1::1", Public),
];

#[test]
fn a_public_name() {
    for &(address, kind) in RANGES {
        let expected = match kind {
            Public => Verdict::Public,
            Inside => Verdict::Refused(Refusal::InsideAddress),
            Never(reason) => Verdict::Refused(reason),
        };
        assert_eq!(verdict("example.com", &[address]), expected, "{address}");
    }
}

#[test]
fn a_local_name() {
    for host in ["localhost", "app.localhost", "app.test", "a.b.test"] {
        for &(address, kind) in RANGES {
            let expected = match kind {
                Public => Verdict::Public,
                Inside => Verdict::Local,
                Never(reason) => Verdict::Refused(reason),
            };
            assert_eq!(verdict(host, &[address]), expected, "{host} {address}");
        }
    }
}

#[test]
fn an_address_written_in_the_url() {
    for &(address, kind) in RANGES {
        let expected = match kind {
            Public => Verdict::Public,
            Inside => Verdict::Local,
            Never(reason) => Verdict::Refused(reason),
        };
        assert_eq!(verdict(address, &[address]), expected, "{address}");
        // It needs no resolver.
        assert_eq!(verdict(address, &[]), expected, "{address}");
    }
    assert_eq!(verdict("[::1]", &["::1"]), Verdict::Local);
    // A resolver that answers something else is not trusted.
    assert_eq!(
        verdict("8.8.8.8", &["127.0.0.1"]),
        Verdict::Refused(Refusal::Mixed)
    );
}

#[test]
fn names_that_only_look_local() {
    for host in [
        "127.0.0.1.example.com",
        "localhost.example.com",
        "2130706433",
        "127.1",
        "0x7f000001",
        "notlocalhost",
        "mytest",
        "test",
        "test.example.com",
        "10.0.0.1.nip.io",
    ] {
        assert_eq!(
            verdict(host, &["127.0.0.1"]),
            Verdict::Refused(Refusal::InsideAddress),
            "{host}"
        );
    }
}

#[test]
fn the_host_is_compared_in_lower_case_without_a_trailing_dot() {
    for host in [
        "LOCALHOST",
        "localhost.",
        "App.Test",
        "app.test.",
        "127.0.0.1.",
    ] {
        assert_eq!(verdict(host, &["127.0.0.1"]), Verdict::Local, "{host}");
    }
}

#[test]
fn mixed_answers() {
    let inside = Verdict::Refused(Refusal::InsideAddress);
    assert_eq!(verdict("example.com", &["8.8.8.8", "10.0.0.1"]), inside);
    assert_eq!(verdict("example.com", &["10.0.0.1", "8.8.8.8"]), inside);
    assert_eq!(verdict("example.com", &["8.8.8.8", "::1"]), inside);
    assert_eq!(
        verdict("example.com", &["8.8.8.8", "2606:4700::1111"]),
        Verdict::Public
    );

    let mixed = Verdict::Refused(Refusal::Mixed);
    assert_eq!(verdict("app.test", &["127.0.0.1", "8.8.8.8"]), mixed);
    assert_eq!(verdict("app.test", &["8.8.8.8", "127.0.0.1"]), mixed);
    assert_eq!(
        verdict("app.test", &["127.0.0.1", "::1", "192.168.0.9"]),
        Verdict::Local
    );

    // One address that is never scanned is enough, wherever it stands.
    let link_local = Verdict::Refused(Refusal::LinkLocal);
    for host in ["example.com", "app.test"] {
        for other in ["8.8.8.8", "127.0.0.1"] {
            assert_eq!(verdict(host, &[other, "169.254.169.254"]), link_local);
            assert_eq!(verdict(host, &["fe80::1", other]), link_local);
        }
    }
}

#[test]
fn a_name_without_an_address_is_refused() {
    for host in ["example.com", "localhost"] {
        assert_eq!(
            verdict(host, &[]),
            Verdict::Refused(Refusal::NoAddress),
            "{host}"
        );
    }
}
