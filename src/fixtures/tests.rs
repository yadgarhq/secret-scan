//! Unit tests for `src/fixtures.rs`.

use super::{benign, flagged, FLAGGED_RULE_ID};

/// A `{NAME}` that is left after the expansion is a typo in a placeholder. A
/// shell `${NAME}` is text.
fn leftover(text: &str) -> Option<String> {
    regex::Regex::new(r"(?:^|[^$])(\{[A-Z0-9_]+\})")
        .unwrap()
        .captures(text)
        .map(|c| c[1].to_owned())
}

#[test]
fn no_placeholder_is_left_in_a_benign_string() {
    for text in benign() {
        assert_eq!(leftover(&text), None, "{text}");
    }
}

#[test]
fn a_typo_in_a_placeholder_is_found_and_a_shell_variable_is_not() {
    assert_eq!(leftover("password={UIID}").as_deref(), Some("{UIID}"));
    assert_eq!(leftover("{UUID}").as_deref(), Some("{UUID}"));
    assert_eq!(leftover("password: ${DB_PASSWORD}"), None);
}

#[test]
fn the_flagged_text_holds_the_whole_token_only_at_run_time() {
    assert!(flagged().contains(["gh", "p_x7Kp"].concat().as_str()));
}

#[test]
fn the_flagged_rule_id_is_the_rule_that_flags_it() {
    let scanner = crate::Scanner::new(crate::test_limits()).unwrap();
    let text = flagged();
    let crate::Verdict::Flagged(findings) = scanner
        .scan(&[crate::Field {
            name: "content",
            text: &text,
        }])
        .unwrap()
    else {
        panic!("flagged() is clean");
    };
    assert_eq!(findings[0].rule_id, FLAGGED_RULE_ID);
}
