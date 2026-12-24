//! SS2: the scan, through the public API.

mod common;

use common::{g, p14, pem, scanner, R36, SHA40, SHA40_LOW, UUID};
use yadgar_secret_scan::{Field, Finding, Verdict};

fn field<'a>(name: &'a str, text: &'a str) -> Field<'a> {
    Field { name, text }
}

fn flagged(verdict: Verdict) -> Vec<Finding> {
    match verdict {
        Verdict::Flagged(findings) => findings,
        Verdict::Clean => panic!("expected Flagged, got Clean"),
    }
}

fn rules_of(findings: &[Finding]) -> Vec<&'static str> {
    findings.iter().map(|f| f.rule_id).collect()
}

#[test]
fn a_github_pat_in_content_is_one_finding_with_field_rule_and_range() {
    let text = format!("deploy note: the bot used {} yesterday", g());
    let findings = flagged(scanner().scan(&[field("content", &text)]).unwrap());
    assert_eq!(
        findings,
        [Finding {
            field: "content".to_owned(),
            rule_id: "github-pat",
            range: 26..66,
        }]
    );
    assert_eq!(&text[findings[0].range.clone()], g());
}

#[test]
fn a_finding_prints_no_secret() {
    let text = format!("deploy note: the bot used {} yesterday", g());
    let findings = flagged(scanner().scan(&[field("content", &text)]).unwrap());
    let shown = [format!("{:?}", findings[0]), format!("{}", findings[0])];
    for s in &shown {
        assert!(!s.contains(R36), "{s}");
        assert!(
            s.contains("content") && s.contains("github-pat") && s.contains("26..66"),
            "{s}"
        );
    }
}

#[test]
fn the_finding_names_the_tag_that_holds_the_secret() {
    let text = g();
    let fields = [
        field("content", "ok"),
        field("tags[0]", "ops"),
        field("tags[1]", &text),
    ];
    let findings = flagged(scanner().scan(&fields).unwrap());
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].field, "tags[1]");
    assert_eq!(findings[0].range, 0..40);
}

#[test]
fn a_secret_at_or_below_the_entropy_floor_is_clean() {
    let low = format!("the bot used {}{}", "ghp_", "a".repeat(36));
    assert_eq!(
        scanner().scan(&[field("content", &low)]).unwrap(),
        Verdict::Clean
    );
}

#[test]
fn the_aws_example_id_is_allowed_by_its_rule_and_a_twin_is_not() {
    let example = ["AKIA", "IOSFODNN7", "EXAMPLE"].concat();
    assert_eq!(
        scanner().scan(&[field("content", &example)]).unwrap(),
        Verdict::Clean
    );
    let twin = ["AKIA", "IOSFODNN7", "EXAMPLF"].concat();
    let findings = flagged(scanner().scan(&[field("content", &twin)]).unwrap());
    assert_eq!(rules_of(&findings), ["aws-access-token"]);
}

#[test]
fn a_uuid_after_an_idempotency_name_is_clean() {
    let text = format!("idempotency_{}{UUID}", "key = ");
    assert_eq!(
        scanner().scan(&[field("content", &text)]).unwrap(),
        Verdict::Clean
    );
}

#[test]
fn a_sha40_after_token_is_refused_and_after_commit_is_clean() {
    let text = format!("{}{SHA40}", ["to", "ken: "].concat());
    let findings = flagged(scanner().scan(&[field("content", &text)]).unwrap());
    assert_eq!(rules_of(&findings), ["generic-api-key"]);
    let commit = format!("commit {SHA40}");
    assert_eq!(
        scanner().scan(&[field("content", &commit)]).unwrap(),
        Verdict::Clean
    );
}

#[test]
fn a_low_entropy_sha40_after_token_is_below_the_floor() {
    let text = format!("{}{SHA40_LOW}", ["to", "ken: "].concat());
    assert_eq!(
        scanner().scan(&[field("content", &text)]).unwrap(),
        Verdict::Clean
    );
}

#[test]
fn a_connection_string_with_an_inline_password_is_the_overlay_rule() {
    let text = format!(
        "{}{}@db.internal:5432/x",
        ["postgres", "://app:"].concat(),
        p14()
    );
    let findings = flagged(scanner().scan(&[field("content", &text)]).unwrap());
    assert_eq!(rules_of(&findings), ["yadgar-connection-string"]);
    let at = text.find('@').unwrap();
    assert_eq!(findings[0].range, 0..at + 1);
}

#[test]
fn a_pem_private_key_block_is_flagged() {
    let findings = flagged(scanner().scan(&[field("content", &pem())]).unwrap());
    assert_eq!(rules_of(&findings), ["private-key"]);
}

#[test]
fn twenty_secrets_give_sixteen_findings_in_order() {
    let text = vec![g(); 20].join(" ");
    let findings = flagged(scanner().scan(&[field("content", &text)]).unwrap());
    assert_eq!(findings.len(), 16);
    let starts: Vec<usize> = findings.iter().map(|f| f.range.start).collect();
    let expected: Vec<usize> = (0..16).map(|i| i * 41).collect();
    assert_eq!(starts, expected);
}

#[test]
fn findings_are_ordered_by_field_then_start() {
    let late = format!("x {}", g());
    let early = g();
    let fields = [field("a", &late), field("b", &early)];
    let findings = flagged(scanner().scan(&fields).unwrap());
    let order: Vec<(&str, usize)> = findings
        .iter()
        .map(|f| (f.field.as_str(), f.range.start))
        .collect();
    assert_eq!(order, [("a", 2), ("b", 0)]);
}

#[test]
fn no_fields_or_only_empty_fields_are_clean() {
    let s = scanner();
    assert_eq!(s.scan(&[]).unwrap(), Verdict::Clean);
    assert_eq!(
        s.scan(&[field("content", ""), field("tags[0]", "")])
            .unwrap(),
        Verdict::Clean
    );
}

#[test]
fn plain_prose_is_clean() {
    let text = "the deploy went out at noon; nothing to report";
    assert_eq!(
        scanner().scan(&[field("content", text)]).unwrap(),
        Verdict::Clean
    );
}

#[test]
fn a_field_prints_its_name_and_length_but_not_its_text() {
    let text = g();
    let shown = format!("{:?}", field("content", &text));
    assert!(!shown.contains(R36), "{shown}");
    assert!(shown.contains("content") && shown.contains("40"), "{shown}");
}

#[test]
fn the_scanner_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<yadgar_secret_scan::Scanner>();
}
