//! Acceptance tests for M6W.4: the local JWT inspector (`zwei_wasm::jwt`).

use std::path::{Path, PathBuf};

use serde_json::Value;
use zwei_wasm::api::ApiError;
use zwei_wasm::jwt::inspect;

const NOW: u64 = 1_765_000_000;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/jwt")
}

fn read(name: &str) -> String {
    std::fs::read_to_string(fixtures().join(name)).expect("read fixture")
}

fn inspect_fixture(name: &str) -> Value {
    let token = read(name);
    let out = inspect(&token, NOW).expect("inspect fixture");
    serde_json::from_str(&out).expect("inspect returns JSON")
}

fn warnings(value: &Value) -> Vec<&str> {
    value["warnings"]
        .as_array()
        .expect("warnings array")
        .iter()
        .map(|w| w.as_str().expect("warning is a string"))
        .collect()
}

#[test]
fn each_warning_fires_on_its_fixture_and_not_on_safe() {
    let safe = inspect_fixture("safe.txt");
    assert_eq!(warnings(&safe), Vec::<&str>::new(), "safe token");

    let urlsafe = inspect_fixture("urlsafe.txt");
    assert_eq!(warnings(&urlsafe), Vec::<&str>::new(), "url-safe token");
    assert_eq!(urlsafe["payload"]["note"], "???~~~");

    for (file, warning) in [
        ("alg_none.txt", "alg_none"),
        ("service_role.txt", "service_role"),
        ("no_exp.txt", "no_exp"),
        ("expired.txt", "expired"),
    ] {
        let got = inspect_fixture(file);
        assert_eq!(warnings(&got), vec![warning], "{file}");
    }
}

#[test]
fn multiple_warnings_accumulate() {
    let got = inspect_fixture("combined.txt");
    let got_warnings = warnings(&got);
    for warning in ["alg_none", "service_role", "no_exp"] {
        assert!(
            got_warnings.contains(&warning),
            "{warning}: {got_warnings:?}"
        );
    }
    assert!(!got_warnings.contains(&"expired"), "{got_warnings:?}");
    assert_eq!(got_warnings.len(), 3, "{got_warnings:?}");
}

#[test]
fn header_and_payload_are_decoded_json() {
    let got = inspect_fixture("safe.txt");
    assert_eq!(got["header"]["alg"], "HS256");
    assert_eq!(got["header"]["typ"], "JWT");
    assert_eq!(got["payload"]["role"], "authenticated");
    assert_eq!(got["payload"]["exp"], 2_000_000_000u64);
}

#[test]
fn expired_depends_on_now() {
    let expired = read("expired.txt");
    let before: Value =
        serde_json::from_str(&inspect(&expired, 999_999_999).expect("before exp")).unwrap();
    assert!(
        !warnings(&before).contains(&"expired"),
        "{:?}",
        warnings(&before)
    );
    let at: Value =
        serde_json::from_str(&inspect(&expired, 1_000_000_000).expect("at exp")).unwrap();
    assert!(warnings(&at).contains(&"expired"), "{:?}", warnings(&at));

    let safe = read("safe.txt");
    let future: Value =
        serde_json::from_str(&inspect(&safe, 1_999_999_999).expect("before exp")).unwrap();
    assert!(
        !warnings(&future).contains(&"expired"),
        "{:?}",
        warnings(&future)
    );
    let after: Value =
        serde_json::from_str(&inspect(&safe, 2_000_000_000).expect("at exp")).unwrap();
    assert!(
        warnings(&after).contains(&"expired"),
        "{:?}",
        warnings(&after)
    );
}

#[test]
fn signature_is_shown_only_as_its_length() {
    for file in [
        "safe.txt",
        "urlsafe.txt",
        "alg_none.txt",
        "service_role.txt",
        "no_exp.txt",
        "expired.txt",
        "combined.txt",
    ] {
        let token = read(file);
        let signature = token.trim().rsplit('.').next().expect("signature part");
        assert!(
            signature.contains("FAKE"),
            "{file}: fixture signature has FAKE"
        );
        let out = inspect(&token, NOW).expect("inspect");
        assert!(!out.contains(signature), "{file}: signature leaked: {out}");
        assert!(!out.contains("FAKE"), "{file}: signature leaked: {out}");
        let value: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["signature_len"], 14, "{file}");
    }
}

#[test]
fn supabase_issuer_is_shown_as_is() {
    let got = inspect_fixture("safe.txt");
    let url = "https://example.supabase.co/auth/v1";
    assert_eq!(got["iss"], url);
    assert_eq!(got["payload"]["iss"], url);
    let token = read("safe.txt");
    let out = inspect(&token, NOW).expect("inspect");
    assert!(out.contains(url), "issuer URL appears in output: {out}");
}

#[test]
fn bearer_prefix_is_stripped_case_insensitively() {
    let token = read("safe.txt");
    let bare = token.trim();
    let expected = inspect(bare, NOW).expect("bare token");
    for input in [
        format!("Bearer {bare}"),
        format!("bearer\t{bare}"),
        format!("BEARER  {bare}"),
        format!("  Bearer\t{bare}  "),
    ] {
        let got = inspect(&input, NOW).unwrap_or_else(|e| panic!("{input:?}: {e}"));
        assert_eq!(got, expected, "{input:?}");
    }
    for bad in ["Bearer", "Bearer ", "  Bearer  ", "Bearerx.y.z"] {
        let err = inspect(bad, NOW).expect_err(bad);
        assert!(matches!(err, ApiError::BadInput(_)), "{bad:?}: {err:?}");
    }
    // "Bearer" glued to a real token is not a prefix: it must not be stripped.
    let glued = format!("Bearer{bare}");
    let err = inspect(&glued, NOW).expect_err("Bearer glued to the token");
    assert!(matches!(err, ApiError::BadInput(_)), "{err:?}");
}

#[test]
fn masked_token_asks_for_a_fresh_copy() {
    let token = read("safe.txt");
    let token = token.trim();
    let parts: Vec<&str> = token.split('.').collect();
    let masked = format!("{}••••••{}", parts[0], parts[2]);
    for input in [masked.clone(), format!("Bearer {masked}")] {
        let err = inspect(&input, NOW).expect_err(&input);
        match err {
            ApiError::BadInput(message) => assert_eq!(
                message, "token looks masked (•); copy it again from the source",
                "{input:?}"
            ),
            other => panic!("{input:?}: expected BadInput, got {other:?}"),
        }
    }
}

#[test]
fn malformed_tokens_are_errors_not_panics() {
    for file in [
        "two_parts.txt",
        "bad_base64.txt",
        "non_json.txt",
        "not_object.txt",
    ] {
        let token = read(file);
        let err = inspect(&token, NOW).expect_err(file);
        assert!(matches!(err, ApiError::BadInput(_)), "{file}: {err:?}");
        assert_eq!(err.code(), "bad_input", "{file}");
        let message = err.to_string();
        assert!(
            !message.contains("FAKE"),
            "{file}: error leaks signature: {message}"
        );
    }

    for bad in [
        "",
        "a.b",
        "a.b.c.d",
        "eyJhbGciOiJIUzI1NiJ9.!!!.FAKE",
        "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjF9.FAKE!",
        // Valid header and payload: only the part count or the alphabet
        // check can reject these.
        "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEsIm4iOiJGQUtFIn0",
        "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEsIm4iOiJGQUtFIn0.FAKE*sig",
        "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEsIm4iOiJGQUtFIn0.FAKE+sig",
    ] {
        let err = inspect(bad, NOW).expect_err(bad);
        assert!(matches!(err, ApiError::BadInput(_)), "{bad:?}: {err:?}");
    }
}
