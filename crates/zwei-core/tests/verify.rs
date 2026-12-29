//! The line for `/.well-known/zwei-verify.txt`.

use zwei_core::verify::{SECRET_BYTES, VERIFY_PATH, verify_line};

/// Not a real secret: 32 times the letter `A`.
const SECRET: [u8; SECRET_BYTES] = [b'A'; SECRET_BYTES];

/// The hash was computed with `sha256sum` over a file with 32 times `A`
/// followed by `https://example.com`. Changing it breaks every published file.
#[test]
fn the_line_is_the_sha256_of_the_secret_and_the_origin() {
    assert_eq!(
        verify_line(&SECRET, "https://example.com"),
        "zwei-verify-v1=aae8eea340e596cec4d791085b3ec0de29d0abcc25c18a3bf20022457370b74e"
    );
    assert_eq!(VERIFY_PATH, "/.well-known/zwei-verify.txt");
}

#[test]
fn another_origin_or_another_secret_gives_another_line() {
    let line = verify_line(&SECRET, "https://example.com");
    assert_ne!(line, verify_line(&SECRET, "http://example.com"));
    assert_ne!(line, verify_line(&SECRET, "https://example.com:8443"));
    let mut other = SECRET;
    other[SECRET_BYTES - 1] ^= 1;
    assert_ne!(line, verify_line(&other, "https://example.com"));
}
