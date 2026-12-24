//! Unit tests for `src/scan.rs`. They build through the crate-private
//! `Scanner::from_sources` with small rule files, one per behaviour of
//! gitleaks `detect/detect.go` that the port keeps.

use std::ops::Range;
use std::time::Duration;

use super::{deadline_ms, shannon_entropy};
use crate::{test_limits, Field, Limits, ScanError, Scanner, Verdict, GITLEAKS_RULES, OVERLAY};

/// A rule file whose global allowlist allows only `global-allowed`.
fn file(rules: &str) -> String {
    format!("[allowlist]\nregexes = ['''^global-allowed$''']\n\n{rules}")
}

fn build(rules: &str) -> Scanner {
    Scanner::from_sources(test_limits(), &file(rules), "").expect("the test rules build")
}

/// The findings of one field, as `(rule id, range)`.
fn hits(scanner: &Scanner, text: &str) -> Vec<(&'static str, Range<usize>)> {
    match scanner
        .scan(&[Field { name: "f", text }])
        .expect("the scan completes")
    {
        Verdict::Clean => Vec::new(),
        Verdict::Flagged(findings) => findings.into_iter().map(|f| (f.rule_id, f.range)).collect(),
    }
}

#[test]
fn a_rule_without_keywords_always_runs() {
    let s = build("[[rules]]\nid = \"bare\"\nregex = '''zz[0-9]{3}'''\n");
    assert_eq!(hits(&s, "a zz123 b"), [("bare", 2..7)]);
}

#[test]
fn a_rule_runs_only_when_a_keyword_is_present_in_any_case() {
    let s = build("[[rules]]\nid = \"kw\"\nregex = '''x[0-9]+'''\nkeywords = [\"QQ\"]\n");
    assert_eq!(hits(&s, "x123"), []);
    assert_eq!(hits(&s, "qq x123"), [("kw", 3..7)]);
    assert_eq!(hits(&s, "Qq x123"), [("kw", 3..7)]);
}

#[test]
fn overlapping_keywords_are_all_found() {
    let s = build(
        "[[rules]]\nid = \"one\"\nregex = '''abc'''\nkeywords = [\"abc\"]\n\n\
         [[rules]]\nid = \"two\"\nregex = '''bcd[0-9]'''\nkeywords = [\"bcd\"]\n",
    );
    assert_eq!(hits(&s, "abcd1"), [("one", 0..3), ("two", 1..5)]);
}

#[test]
fn the_secret_is_the_secret_group_else_the_first_non_empty_group_else_the_match() {
    let s = build("[[rules]]\nid = \"g\"\nregex = '''(a+)-(b+)'''\nsecretGroup = 2\n");
    assert_eq!(hits(&s, "xaa-bbb"), [("g", 4..7)]);
    let s = build("[[rules]]\nid = \"g\"\nregex = '''q(x*)(y+)'''\n");
    assert_eq!(hits(&s, "-qyyy"), [("g", 2..5)]);
    let s = build("[[rules]]\nid = \"g\"\nregex = '''q(x*)(y+)'''\n");
    assert_eq!(hits(&s, "-qxyy"), [("g", 2..3)]);
    let s = build("[[rules]]\nid = \"g\"\nregex = '''q[0-9]+'''\n");
    assert_eq!(hits(&s, "-q12"), [("g", 1..4)]);
}

#[test]
fn newlines_at_both_ends_of_a_match_are_trimmed() {
    let s = build("[[rules]]\nid = \"t\"\nregex = '''\\nabc[0-9]+\\n'''\n");
    assert_eq!(hits(&s, "x\nabc123\nz"), [("t", 2..8)]);
}

#[test]
fn a_secret_group_that_does_not_take_part_is_an_empty_secret_that_no_allowlist_allows() {
    let s = build(
        "[[rules]]\nid = \"e\"\nregex = '''e(x)?!'''\nsecretGroup = 1\n\
         [[rules.allowlists]]\nregexes = ['''^$''']\n",
    );
    assert_eq!(hits(&s, "ab e!"), [("e", 3..3)]);
}

#[test]
fn a_secret_at_the_entropy_floor_is_dropped_and_one_above_it_is_kept() {
    let s = build("[[rules]]\nid = \"h\"\nregex = '''s:([a-i]{40})'''\nentropy = 3\n");
    // 8 distinct letters, 5 of each: exactly 3.0 bits.
    let at = "abcdefgh".repeat(5);
    assert_eq!(shannon_entropy(at.as_bytes()), 3.0);
    assert_eq!(hits(&s, &format!("s:{at}")), []);
    let above = format!("i{}", &at[1..]);
    assert!(shannon_entropy(above.as_bytes()) > 3.0);
    assert_eq!(hits(&s, &format!("s:{above}")), [("h", 2..42)]);
}

#[test]
fn an_entropy_of_zero_is_no_floor() {
    let s = build("[[rules]]\nid = \"z\"\nregex = '''aaaa'''\nentropy = 0.0\n");
    assert_eq!(hits(&s, "aaaa"), [("z", 0..4)]);
}

#[test]
fn entropy_counts_characters_over_bytes_as_gitleaks_does() {
    assert_eq!(shannon_entropy(b""), 0.0);
    // Two runes of 2 bytes each: one symbol at frequency 2/4.
    assert_eq!(shannon_entropy("\u{e9}\u{e9}".as_bytes()), 0.5);
    // Each invalid byte is one U+FFFD rune.
    assert_eq!(shannon_entropy(&[0xff, 0xfe]), 0.0);
    assert_eq!(shannon_entropy(b"ab"), 1.0);
}

#[test]
fn the_global_allowlist_allows_a_secret() {
    let s = build("[[rules]]\nid = \"r\"\nregex = '''global-[a-z]+'''\n");
    assert_eq!(hits(&s, "global-allowed"), []);
    assert_eq!(hits(&s, "global-refused"), [("r", 0..14)]);
}

#[test]
fn each_regex_target_reads_its_own_text() {
    let rule = |target: &str, pattern: &str| {
        build(&format!(
            "[[rules]]\nid = \"m\"\nregex = '''m=([0-9]+)'''\n\
             [[rules.allowlists]]\nregexTarget = \"{target}\"\nregexes = ['''{pattern}''']\n"
        ))
    };
    assert_eq!(hits(&rule("match", "^m="), "m=71"), []);
    assert_eq!(hits(&rule("secret", "^m="), "m=71"), [("m", 2..4)]);
    assert_eq!(hits(&rule("secret", "^71$"), "m=71"), []);
    assert_eq!(hits(&rule("line", "^#"), "# m=71"), []);
    assert_eq!(hits(&rule("line", "^#"), "x m=71"), [("m", 4..6)]);
    assert_eq!(hits(&rule("match", "^#"), "# m=71"), [("m", 4..6)]);
}

#[test]
fn the_line_is_cut_as_gitleaks_location_cuts_it() {
    let s = |pattern: &str| {
        build(&format!(
            "[[rules]]\nid = \"l\"\nregex = '''l([0-9]+)'''\n\
             [[rules.allowlists]]\nregexTarget = \"line\"\nregexes = ['''{pattern}''']\n"
        ))
    };
    // The first line starts at 0 and ends before its newline.
    assert_eq!(hits(&s("^b l12$"), "b l12\nc"), []);
    // A later line starts AT the newline before it.
    assert_eq!(hits(&s("^\\nb l12$"), "a\nb l12\nc"), []);
    // A match after the last newline: the line runs from byte 0.
    assert_eq!(hits(&s("^x\\nfoo l12$"), "x\nfoo l12"), []);
    assert_eq!(hits(&s("^foo"), "x\nfoo l12"), [("l", 7..9)]);
    // A match that ends right before a newline ends its line there.
    assert_eq!(hits(&s("tail"), "a\nl12\nzz tail\nq"), [("l", 3..5)]);
}

#[test]
fn a_match_over_several_lines_gets_the_lines_up_to_its_end() {
    let s = |pattern: &str| {
        build(&format!(
            "[[rules]]\nid = \"m\"\nregex = '''k1\\nk2'''\n\
             [[rules.allowlists]]\nregexTarget = \"line\"\nregexes = ['''{pattern}''']\n"
        ))
    };
    // The end line has a newline after it: the line runs to that newline.
    assert_eq!(hits(&s("tail"), "a\nk1\nk2 tail\nz"), []);
    // The end line is the last line: the line stops at the match end.
    assert_eq!(hits(&s("tail"), "a\nk1\nk2 tail"), [("m", 2..7)]);
    assert_eq!(hits(&s("^\\nk1\\nk2$"), "a\nk1\nk2 tail"), []);
}

#[test]
fn after_the_last_newline_the_line_ends_at_a_carriage_return_or_the_text_end() {
    let s = |pattern: &str| {
        build(&format!(
            "[[rules]]\nid = \"l\"\nregex = '''l([0-9]+)'''\n\
             [[rules.allowlists]]\nregexTarget = \"line\"\nregexes = ['''{pattern}''']\n"
        ))
    };
    assert_eq!(hits(&s("tail$"), "x\nfoo l12 tail"), []);
    assert_eq!(hits(&s("l12 t$"), "x\nfoo l12 t\rz"), []);
    assert_eq!(hits(&s("z"), "x\nfoo l12 t\rz"), [("l", 7..9)]);
}

#[test]
fn an_empty_match_at_a_newline_gets_the_next_line() {
    let s = build(
        "[[rules]]\nid = \"e\"\nregex = '''(?m)$'''\n\
         [[rules.allowlists]]\nregexTarget = \"line\"\nregexes = ['''cd''']\n",
    );
    assert_eq!(hits(&s, "ab\ncd\nef"), []);
}

#[test]
fn stopwords_are_read_from_the_secret_whatever_the_target() {
    let s = build(
        "[[rules]]\nid = \"p\"\nregex = '''p[a-z]*:(x[a-zA-Z]+)'''\n\
         [[rules.allowlists]]\nregexTarget = \"match\"\nregexes = ['''^never$''']\nstopwords = [\"ZZ\"]\n",
    );
    assert_eq!(hits(&s, "p:xazzb"), []);
    assert_eq!(hits(&s, "p:xaZzb"), []);
    assert_eq!(hits(&s, "pzz:xab"), [("p", 4..7)]);
}

#[test]
fn and_needs_every_check_and_or_needs_one() {
    let rule = |condition: &str| {
        build(&format!(
            "[[rules]]\nid = \"a\"\nregex = '''v:([a-z]+)'''\n\
             [[rules.allowlists]]\ncondition = \"{condition}\"\nregexes = ['''^xa''']\nstopwords = [\"qq\"]\n"
        ))
    };
    let and = rule("AND");
    assert_eq!(hits(&and, "v:xab"), [("a", 2..5)]);
    assert_eq!(hits(&and, "v:xbqq"), [("a", 2..6)]);
    assert_eq!(hits(&and, "v:xaqq"), []);
    let or = rule("OR");
    assert_eq!(hits(&or, "v:xab"), []);
    assert_eq!(hits(&or, "v:xbqq"), []);
    assert_eq!(hits(&or, "v:yb"), [("a", 2..4)]);
}

#[test]
fn an_and_allowlist_with_paths_never_allows_and_an_or_one_still_can() {
    let rule = |condition: &str| {
        build(&format!(
            "[[rules]]\nid = \"a\"\nregex = '''v:([a-z]+)'''\n\
             [[rules.allowlists]]\ncondition = \"{condition}\"\npaths = ['''.*''']\nregexes = ['''.*''']\n"
        ))
    };
    assert_eq!(hits(&rule("AND"), "v:xa"), [("a", 2..4)]);
    assert_eq!(hits(&rule("OR"), "v:xa"), []);
}

#[test]
fn a_generic_finding_inside_a_specific_one_on_the_same_line_is_dropped() {
    let s = build(
        "[[rules]]\nid = \"generic-x\"\nregex = '''v=([a-z0-9]+)'''\n\n\
         [[rules]]\nid = \"special\"\nregex = '''(?m)^(?:v=)?(abc[0-9]+)$'''\n",
    );
    assert_eq!(hits(&s, "v=abc123"), [("special", 2..8)]);
    // Another line: the specific finding there does not drop the generic one.
    let s2 = build(
        "[[rules]]\nid = \"generic-x\"\nregex = '''v=([a-z0-9]+)'''\n\n\
         [[rules]]\nid = \"special\"\nregex = '''(?m)^(abc[0-9]+)$'''\n",
    );
    assert_eq!(
        hits(&s2, "v=abc999\nabc999"),
        [("generic-x", 2..8), ("special", 9..15)]
    );
    // A specific finding on the same line whose secret does not contain the
    // generic secret keeps it.
    let s3 = build(
        "[[rules]]\nid = \"generic-x\"\nregex = '''v=([a-z0-9]+)'''\n\n\
         [[rules]]\nid = \"special\"\nregex = '''(abc[0-9]+)'''\n",
    );
    assert_eq!(
        hits(&s3, "v=xyz987 abc123"),
        [("generic-x", 2..8), ("special", 9..15)]
    );
    // A secret that the specific one does not contain is kept.
    assert_eq!(hits(&s, "v=abc12x"), [("generic-x", 2..8)]);
}

#[test]
fn findings_at_one_start_are_ordered_by_rule_file_order() {
    let s = build(
        "[[rules]]\nid = \"zz-first\"\nregex = '''k[0-9]+'''\n\n\
         [[rules]]\nid = \"aa-second\"\nregex = '''k[0-9]'''\n",
    );
    assert_eq!(hits(&s, "k12"), [("zz-first", 0..3), ("aa-second", 0..2)]);
}

#[test]
fn the_cap_keeps_the_first_sixteen_by_position_not_by_rule() {
    let s = build(
        "[[rules]]\nid = \"late\"\nregex = '''z[0-9]'''\n\n\
         [[rules]]\nid = \"early\"\nregex = '''y[0-9]'''\n",
    );
    let text = format!("{} z1", "y1 ".repeat(16));
    let found = hits(&s, &text);
    assert_eq!(found.len(), 16);
    assert!(found.iter().all(|(id, _)| *id == "early"), "{found:?}");
}

#[test]
fn the_deadline_is_checked_before_the_first_rule() {
    let s = Scanner::from_sources(
        Limits {
            max_input_bytes: 1_048_576,
            deadline: Duration::from_nanos(1),
        },
        &file("[[rules]]\nid = \"only\"\nregex = '''q'''\n"),
        "",
    )
    .unwrap();
    assert_eq!(
        s.scan(&[Field {
            name: "f",
            text: "q"
        }]),
        Err(ScanError::DeadlineExceeded { deadline_ms: 0 })
    );
}

#[test]
fn the_deadline_is_reported_in_whole_milliseconds() {
    assert_eq!(deadline_ms(Duration::from_nanos(1)), 0);
    assert_eq!(deadline_ms(Duration::from_nanos(1_999_999)), 1);
    assert_eq!(deadline_ms(Duration::from_millis(1_000)), 1_000);
}

#[test]
fn rust_ascii_whitespace_also_matches_vertical_tab_where_go_re2_does_not() {
    // Go RE2 `\s` is `[\t\n\f\r ]`. The `regex` crate's ASCII `\s` adds
    // `\x0b`. The port keeps the crate's class; this pins the difference.
    let ws = crate::rules::regex(r"^\s$").unwrap();
    assert!(ws.is_match(b"\x0b"));
}

#[test]
fn without_the_overlay_allow_a_uuid_after_key_is_a_generic_finding() {
    let start = OVERLAY
        .find("[[allows]]")
        .expect("the overlay has an allow");
    let end = OVERLAY.find("# RULES.").expect("the overlay has rules");
    let without = format!("{}{}", &OVERLAY[..start], &OVERLAY[end..]);
    assert_ne!(without, OVERLAY);
    assert!(!without.contains("[[allows]]"));
    let bare = Scanner::from_sources(test_limits(), GITLEAKS_RULES, &without).unwrap();
    let text = format!(
        "idempotency_{}{}",
        "key = ", "01a2a853-3e5b-77d0-9894-2e3b68346e11"
    );
    let found = hits(&bare, &text);
    assert_eq!(
        found.iter().map(|h| h.0).collect::<Vec<_>>(),
        ["generic-api-key"]
    );
    let full = Scanner::new(test_limits()).unwrap();
    assert_eq!(hits(&full, &text), []);
}

/// The dedupe drops a generic finding only for a specific finding in the SAME
/// field. Both fields here start on line 0, so only the field test in
/// `select` tells them apart: field `a` holds a GitHub token, and field `b`
/// holds the token's tail after `token`, a generic finding whose secret that
/// token contains.
#[test]
fn a_specific_finding_in_another_field_does_not_drop_a_generic_one() {
    let tail = "x7Kp2QmZ9vLr4TnW8bYc3HdF6jGs1NaE5uRk";
    let github = ["gh", "p_", tail].concat();
    let generic = ["token", ": ", tail].concat();
    let scanner = Scanner::new(test_limits()).unwrap();
    let found = |fields: &[Field<'_>]| match scanner.scan(fields).unwrap() {
        Verdict::Clean => Vec::new(),
        Verdict::Flagged(f) => f
            .into_iter()
            .map(|f| (f.field, f.rule_id))
            .collect::<Vec<_>>(),
    };
    let a = Field {
        name: "a",
        text: &github,
    };
    let b = Field {
        name: "b",
        text: &generic,
    };
    assert_eq!(
        found(&[a, b]),
        [
            ("a".to_owned(), "github-pat"),
            ("b".to_owned(), "generic-api-key")
        ]
    );
    // The same two texts in one field: the generic finding is dropped.
    let joined = format!("{github} {generic}");
    let one = found(&[Field {
        name: "a",
        text: &joined,
    }]);
    assert_eq!(one, [("a".to_owned(), "github-pat")]);
}
