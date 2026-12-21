//! Acceptance tests for Dockerfile `USER` parsing: only the last `USER` of the
//! last stage counts.

use zwei_code::dockerfile::{LastUser, is_root, last_user};

fn fixture(name: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/dockerfile")
        .join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

#[test]
fn single_stage_returns_last_user_and_line() {
    assert_eq!(
        last_user(&fixture("single_stage.Dockerfile")),
        Some(LastUser {
            value: "app".to_string(),
            line: 3,
        })
    );
}

#[test]
fn multi_stage_returns_last_user_of_the_last_stage() {
    assert_eq!(
        last_user(&fixture("multi_stage.Dockerfile")),
        Some(LastUser {
            value: "app:app".to_string(),
            line: 6,
        })
    );
    assert_eq!(
        last_user(&fixture("multi_stage_no_final_user.Dockerfile")),
        None
    );
}

#[test]
fn comments_are_skipped() {
    assert_eq!(
        last_user(&fixture("comments.Dockerfile")),
        Some(LastUser {
            value: "app".to_string(),
            line: 4,
        })
    );
}

#[test]
fn continuation_lines_are_joined() {
    assert_eq!(
        last_user(&fixture("continuation.Dockerfile")),
        Some(LastUser {
            value: "root".to_string(),
            line: 2,
        })
    );
}

#[test]
fn comment_lines_inside_a_continuation_are_skipped() {
    assert_eq!(
        last_user(&fixture("comment_continuation.Dockerfile")),
        Some(LastUser {
            value: "root".to_string(),
            line: 2,
        })
    );
}

#[test]
fn blank_lines_inside_a_continuation_are_skipped() {
    assert_eq!(
        last_user(&fixture("blank_continuation.Dockerfile")),
        Some(LastUser {
            value: "root".to_string(),
            line: 2,
        })
    );
}

#[test]
fn multiple_continuations_are_joined() {
    assert_eq!(
        last_user(&fixture("double_continuation.Dockerfile")),
        Some(LastUser {
            value: "root".to_string(),
            line: 2,
        })
    );
}

#[test]
fn instructions_are_case_insensitive() {
    assert_eq!(
        last_user(&fixture("lowercase.Dockerfile")),
        Some(LastUser {
            value: "root".to_string(),
            line: 2,
        })
    );
}

#[test]
fn root_group_is_kept_as_the_value() {
    let last = last_user(&fixture("root_group.Dockerfile"));
    assert_eq!(
        last,
        Some(LastUser {
            value: "root:root".to_string(),
            line: 2,
        })
    );
    assert!(is_root(&last.unwrap().value));
}

#[test]
fn no_user_returns_none() {
    assert_eq!(last_user(&fixture("no_user.Dockerfile")), None);
}

#[test]
fn later_user_replaces_earlier_one_in_same_stage() {
    assert_eq!(
        last_user(&fixture("later_root.Dockerfile")),
        Some(LastUser {
            value: "root".to_string(),
            line: 3,
        })
    );
}

#[test]
fn root_means_root_or_zero_alone_or_with_group() {
    for value in ["root", "0", "root:root", "0:0", "root:app", "0:1000"] {
        assert!(is_root(value), "{value} should name root");
    }
    for value in ["app", "26", "app:root", "1000:0", "rootx"] {
        assert!(!is_root(value), "{value} should not name root");
    }
}
