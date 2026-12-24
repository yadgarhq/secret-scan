//! Unit tests for `src/overlay.rs`. They build through the crate-private
//! `Scanner::from_sources`, so they live inside the crate.

use super::escapes_only_literal_braces;
use crate::{test_limits, BuildError, Scanner, GITLEAKS_RULES, OVERLAY};

fn build(gitleaks: &str, overlay: &str) -> Result<Scanner, BuildError> {
    Scanner::from_sources(test_limits(), gitleaks, overlay)
}

fn with_patch(name: &str, original: &str, replacement: &str) -> String {
    format!(
        "{OVERLAY}\n[[patches]]\nname = \"{name}\"\noriginal = '''{original}'''\n\
         replacement = '''{replacement}'''\n"
    )
}

/// A rule file whose global allowlist holds `regex`, and one rule.
fn file_with_global(regex: &str) -> String {
    format!(
        "[allowlist]\nregexes = ['''{regex}''']\n\n\
         [[rules]]\nid = \"r\"\nregex = '''r'''\nkeywords = [\"r\"]\n"
    )
}

fn patch_only(original: &str, replacement: &str) -> String {
    format!(
        "[[patches]]\nname = \"p\"\noriginal = '''{original}'''\n\
         replacement = '''{replacement}'''\n"
    )
}

fn assert_patch_error(result: Result<Scanner, BuildError>, name: &str) {
    let error = result.expect_err("the patch refuses the build");
    assert!(
        matches!(&error, BuildError::Patch { patch, .. } if patch == name),
        "{error:?}"
    );
    assert!(error.to_string().contains(name));
}

#[test]
fn without_the_patches_the_vendored_file_does_not_build() {
    let start = OVERLAY.find("[[allows]]").expect("the overlay has allows");
    let error = build(GITLEAKS_RULES, &OVERLAY[start..])
        .expect_err("an unpatched allowlist regex refuses the build");
    assert!(
        matches!(error, BuildError::AllowlistRegex { .. }),
        "{error:?}"
    );
}

#[test]
fn a_patch_whose_original_is_absent_is_a_build_error_naming_it() {
    let overlay = with_patch("fifth-patch", r"^absent{$", r"^absent\{$");
    assert_patch_error(build(GITLEAKS_RULES, &overlay), "fifth-patch");
}

#[test]
fn a_patch_whose_original_already_compiles_is_a_build_error() {
    // The global allowlist's first regex. It compiles as it is.
    let overlay = with_patch(
        "stale-patch",
        "(?i)^true|false|null$",
        "(?i)^true|false|null$",
    );
    assert_patch_error(build(GITLEAKS_RULES, &overlay), "stale-patch");
}

#[test]
fn a_patch_may_not_unescape_an_escaped_brace() {
    // Hole (a): the text test accepted this. The replacement turns the
    // literal `\{` into an escaped backslash and a repetition.
    let (original, replacement) = (r"^a\{2}|{", r"^a\\{2}|\{");
    assert!(crate::rules::regex(replacement).is_ok());
    assert_patch_error(
        build(
            &file_with_global(original),
            &patch_only(original, replacement),
        ),
        "p",
    );
}

#[test]
fn a_patch_may_not_escape_a_counted_repetition() {
    // Hole (b): the text test accepted this. `{2}` is a repetition, and
    // escaping it makes it literal text.
    let (original, replacement) = (r"x{2}|{", r"x\{2\}|\{");
    assert!(crate::rules::regex(replacement).is_ok());
    assert_patch_error(
        build(
            &file_with_global(original),
            &patch_only(original, replacement),
        ),
        "p",
    );
}

#[test]
fn the_brace_guard_accepts_only_escapes_of_literal_braces() {
    // The four shipped patches pass, `[^}]` in a class included.
    for (o, r) in [
        (r"^\$(?:\d+|{\d+})$", r"^\$(?:\d+|\{\d+\})$"),
        (r"['\x22]?\$?{{[^}]+}}", r"['\x22]?\$?\{\{[^}]+\}\}"),
        (r"x{2}{", r"x{2}\{"),
        (r"\\{", r"\\\{"),
    ] {
        assert!(escapes_only_literal_braces(o, r), "{o} -> {r}");
    }
    for (o, r) in [
        (r"^a\{2}|{", r"^a\\{2}|\{"),
        (r"x{2}|{", r"x\{2\}|\{"),
        (r"x{2,}", r"x\{2,\}"),
        (r"x{2,3}", r"x{2,3\}"),
        ("{", r"\{x"),
        ("{a", r"\{b"),
        ("a{", r"a\\{"),
        ("{", r"\\{"),
    ] {
        assert!(!escapes_only_literal_braces(o, r), "{o} -> {r}");
    }
}

#[test]
fn an_allow_for_an_unknown_rule_is_a_build_error() {
    let overlay = OVERLAY.replace(
        "rule = \"generic-api-key\"\nregexTarget",
        "rule = \"no-such-rule\"\nregexTarget",
    );
    assert_ne!(overlay, OVERLAY);
    let error = build(GITLEAKS_RULES, &overlay).expect_err("an allow for no rule");
    assert!(
        matches!(&error, BuildError::UnknownRule { rule_id, .. } if rule_id == "no-such-rule"),
        "{error:?}"
    );
}

#[test]
fn an_overlay_rule_id_that_gitleaks_already_uses_is_a_build_error() {
    for id in ["github-pat", "pkcs12-file"] {
        let overlay = OVERLAY.replace(
            "id = \"yadgar-connection-string\"",
            &format!("id = \"{id}\""),
        );
        let error = build(GITLEAKS_RULES, &overlay).expect_err("a duplicate rule id");
        assert!(
            matches!(&error, BuildError::DuplicateRule { rule_id } if rule_id == id),
            "{error:?}"
        );
    }
}

#[test]
fn an_overlay_rule_with_a_path_is_a_build_error() {
    let overlay = OVERLAY.replace(
        "keywords = [\"://\"]",
        "keywords = [\"://\"]\npath = '''x'''",
    );
    assert_ne!(overlay, OVERLAY);
    let error = build(GITLEAKS_RULES, &overlay).expect_err("an overlay rule with a path");
    assert!(
        matches!(&error, BuildError::OverlayRuleWithPath { rule_id } if rule_id == "yadgar-connection-string"),
        "{error:?}"
    );
}

#[test]
fn an_unknown_field_anywhere_in_the_overlay_is_a_build_error() {
    let cases = [
        format!("newTop = 1\n{OVERLAY}"),
        OVERLAY.replacen("[[patches]]\n", "[[patches]]\nnewField = 1\n", 1),
        OVERLAY.replacen("[[allows]]\n", "[[allows]]\nnewField = 1\n", 1),
        OVERLAY.replacen("[[rules]]\n", "[[rules]]\nnewField = 1\n", 1),
    ];
    for changed in cases {
        assert_ne!(changed, OVERLAY);
        let error = build(GITLEAKS_RULES, &changed).expect_err("an unknown field");
        assert!(
            matches!(
                error,
                BuildError::Parse {
                    file: "rules/overlay.toml",
                    ..
                }
            ),
            "{error:?}"
        );
    }
}
