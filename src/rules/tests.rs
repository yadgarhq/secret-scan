//! Unit tests for `src/rules.rs`. They build through the crate-private
//! `Scanner::from_sources`, so they live inside the crate.

use super::{Condition, Target};
use crate::{test_limits, BuildError, Scanner, GITLEAKS_RULES, OVERLAY};

/// A small rule file: a global allowlist, then `rules`.
fn file(rules: &str) -> String {
    format!("[allowlist]\nregexes = ['''^x$''']\n\n{rules}")
}

fn build(gitleaks: &str) -> Result<Scanner, BuildError> {
    Scanner::from_sources(test_limits(), gitleaks, "")
}

#[test]
fn the_five_path_rules_are_the_skipped_ones() {
    let scanner = Scanner::new(test_limits()).expect("the vendored rule set builds");
    let mut skipped = scanner.skipped_for_path().to_vec();
    skipped.sort_unstable();
    assert_eq!(
        skipped,
        [
            "freemius-secret-key",
            "hashicorp-tf-password",
            "kubernetes-secret-yaml",
            "nuget-config-password",
            "pkcs12-file",
        ]
    );
}

#[test]
fn a_rule_regex_that_does_not_compile_is_a_build_error_naming_the_rule() {
    let original = r#"regex = '''\b(dapi[a-f0-9]{32}(?:-\d)?)(?:[\x60'"\s;]|\\[nr]|$)'''"#;
    assert_eq!(GITLEAKS_RULES.matches(original).count(), 1);
    let broken = GITLEAKS_RULES.replace(original, "regex = '''(?<=a)b'''");
    let error = Scanner::from_sources(test_limits(), &broken, OVERLAY)
        .expect_err("a rule that does not compile refuses the build");
    assert!(
        matches!(&error, BuildError::RuleRegex { rule_id, .. } if rule_id == "databricks-api-token"),
        "{error:?}"
    );
    assert!(error.to_string().contains("databricks-api-token"));
}

#[test]
fn a_path_rule_regex_that_does_not_compile_is_a_build_error() {
    let source = file("[[rules]]\nid = \"p\"\npath = '''x'''\nregex = '''(?<=a)b'''\n");
    let error = build(&source).expect_err("a skipped rule still compiles");
    assert!(
        matches!(&error, BuildError::RuleRegex { rule_id, .. } if rule_id == "p"),
        "{error:?}"
    );
}

#[test]
fn a_duplicate_rule_id_is_a_build_error() {
    let rule = "[[rules]]\nid = \"d\"\nregex = '''d'''\nkeywords = [\"d\"]\n";
    let error = build(&file(&format!("{rule}\n{rule}"))).expect_err("duplicate id");
    assert!(
        matches!(&error, BuildError::DuplicateRule { rule_id } if rule_id == "d"),
        "{error:?}"
    );
}

#[test]
fn secret_group_must_name_a_capture_group() {
    let rule = |group: usize| {
        file(&format!(
            "[[rules]]\nid = \"g\"\nregex = '''(a)(b)'''\nsecretGroup = {group}\n"
        ))
    };
    assert!(build(&rule(2)).is_ok(), "group 2 of 2 is valid");
    for group in [0, 3] {
        let error = build(&rule(group)).expect_err("no such group");
        assert!(
            matches!(&error, BuildError::SecretGroup { rule_id, group: g } if rule_id == "g" && *g == group),
            "{error:?}"
        );
    }
}

#[test]
fn keywords_and_stopwords_are_lowercased_at_load() {
    let source = file(
        "[[rules]]\nid = \"k\"\nregex = '''k'''\nkeywords = [\"AbC\"]\n\
         [[rules.allowlists]]\nstopwords = [\"StOp\"]\n",
    );
    let scanner = build(&source).expect("builds");
    let rule = &scanner.rules.rules[0];
    assert_eq!(rule.keywords, ["abc"]);
    assert_eq!(rule.allowlists[0].stopwords, ["stop"]);
}

#[test]
fn regex_target_and_condition_are_read() {
    let source = file(
        "[[rules]]\nid = \"t\"\nregex = '''t'''\n\
         [[rules.allowlists]]\nregexTarget = \"line\"\ncondition = \"AND\"\nregexes = ['''x''']\n",
    );
    let scanner = build(&source).expect("builds");
    let allowlist = &scanner.rules.rules[0].allowlists[0];
    assert_eq!(allowlist.target, Target::Line);
    assert_eq!(allowlist.condition, Condition::And);
}

#[test]
fn an_unknown_regex_target_or_condition_is_a_build_error() {
    for field in ["regexTarget = \"path\"", "condition = \"XOR\""] {
        let source = file(&format!(
            "[[rules]]\nid = \"t\"\nregex = '''t'''\n[[rules.allowlists]]\n{field}\nregexes = ['''x''']\n"
        ));
        let error = build(&source).expect_err("unknown value");
        assert!(
            matches!(&error, BuildError::Allowlist { place, .. } if place == "rule t allowlists[0]"),
            "{error:?}"
        );
    }
}

#[test]
fn an_allowlist_with_no_check_is_a_build_error() {
    let global = "rules = []\n[allowlist]\ndescription = \"empty\"\n";
    let error = build(global).expect_err("empty global allowlist");
    assert!(
        matches!(&error, BuildError::Allowlist { place, .. } if place == "global allowlist"),
        "{error:?}"
    );
    let rule =
        file("[[rules]]\nid = \"e\"\nregex = '''e'''\n[[rules.allowlists]]\ncondition = \"OR\"\n");
    let error = build(&rule).expect_err("empty rule allowlist");
    assert!(
        matches!(&error, BuildError::Allowlist { place, .. } if place == "rule e allowlists[0]"),
        "{error:?}"
    );
}

#[test]
fn an_unknown_field_anywhere_in_the_rule_file_is_a_build_error() {
    let cases = [
        GITLEAKS_RULES.replacen("title = ", "newTop = 1\ntitle = ", 1),
        GITLEAKS_RULES.replacen("[[rules]]\n", "[[rules]]\nnewField = 1\n", 1),
        GITLEAKS_RULES.replacen(
            "[[rules.allowlists]]\n",
            "[[rules.allowlists]]\nnewField = 1\n",
            1,
        ),
        GITLEAKS_RULES.replacen(
            "description = \"global allow lists\"\n",
            "description = \"global allow lists\"\nnewField = 1\n",
            1,
        ),
    ];
    for changed in cases {
        assert_ne!(changed, GITLEAKS_RULES);
        let error = Scanner::from_sources(test_limits(), &changed, OVERLAY)
            .expect_err("a field the loader does not know refuses the build");
        assert!(
            matches!(
                error,
                BuildError::Parse {
                    file: "rules/gitleaks.toml",
                    ..
                }
            ),
            "{error:?}"
        );
    }
}

/// Go RE2 reads `{ 2}` as the literal text; Rust `regex` reads a repetition.
/// Both compile, so no patch fires and the two engines silently disagree. The
/// loader refuses the pattern instead.
const SPACED_REPETITIONS: [&str; 8] = [
    "a{ 2}", "a{2 }", "a{ 2 }", "a{ 2,3}", "a{2 ,3}", "a{2, 3}", "a{2,3 }",
    // An escaped backslash, then a repetition.
    r"\\{ 2}x",
];

#[test]
fn a_rule_regex_with_whitespace_in_a_counted_repetition_is_refused() {
    for pattern in SPACED_REPETITIONS {
        let source = file(&format!(
            "[[rules]]\nid = \"w\"\nregex = '''{pattern}'''\nkeywords = [\"a\"]\n"
        ));
        let error = build(&source).expect_err(pattern);
        assert!(
            matches!(&error, BuildError::RuleRegex { rule_id, message }
                if rule_id == "w" && message.contains("whitespace")),
            "{pattern}: {error:?}"
        );
    }
}

#[test]
fn a_path_rule_regex_with_a_spaced_repetition_is_refused() {
    let source = file("[[rules]]\nid = \"p\"\npath = '''x'''\nregex = '''a{ 2}'''\n");
    let error = build(&source).expect_err("a skipped rule still loads");
    assert!(
        matches!(&error, BuildError::RuleRegex { rule_id, .. } if rule_id == "p"),
        "{error:?}"
    );
}

#[test]
fn an_allowlist_regex_with_a_spaced_repetition_is_refused() {
    for pattern in SPACED_REPETITIONS {
        let global = format!("rules = []\n[allowlist]\nregexes = ['''{pattern}''']\n");
        let error = build(&global).expect_err(pattern);
        assert!(
            matches!(&error, BuildError::AllowlistRegex { place, message }
                if place == "global allowlist regexes[0]" && message.contains("whitespace")),
            "{pattern}: {error:?}"
        );
        let rule = file(&format!(
            "[[rules]]\nid = \"r\"\nregex = '''r'''\n[[rules.allowlists]]\nregexes = ['''{pattern}''']\n"
        ));
        assert!(
            matches!(build(&rule), Err(BuildError::AllowlistRegex { .. })),
            "{pattern}"
        );
    }
}

#[test]
fn well_formed_and_literal_braces_are_not_refused() {
    for pattern in [
        "a{2}", "a{2,3}", "a{2,}", r"a\{ 2}", r"a\{ 2\}", "[{ 2}]", "[^ {2 }]", "x{2} {3}",
    ] {
        let source = file(&format!(
            "[[rules]]\nid = \"ok\"\nregex = '''{pattern}'''\nkeywords = [\"a\"]\n"
        ));
        if let Err(error) = build(&source) {
            panic!("{pattern}: {error:?}");
        }
    }
}

#[test]
fn the_vendored_rule_set_holds_no_spaced_repetition() {
    assert!(Scanner::new(test_limits()).is_ok());
}
