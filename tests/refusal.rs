//! SS2: the refusal tokens and the exact messages.

mod common;

use common::{g, scanner, R36};
use yadgar_secret_scan::{
    Field, Finding, Refusal, ScanError, Verdict, SECRET_DETECTED, SECRET_SCAN_INCOMPLETE,
};

fn findings_for(text: &str) -> Vec<Finding> {
    match scanner()
        .scan(&[Field {
            name: "content",
            text,
        }])
        .unwrap()
    {
        Verdict::Flagged(findings) => findings,
        Verdict::Clean => panic!("expected Flagged"),
    }
}

#[test]
fn the_tokens_are_the_ruled_strings() {
    assert_eq!(SECRET_DETECTED, "SECRET_DETECTED");
    assert_eq!(SECRET_SCAN_INCOMPLETE, "SECRET_SCAN_INCOMPLETE");
}

#[test]
fn a_finding_refuses_with_the_exact_message() {
    let findings = findings_for(&format!("deploy note: the bot used {} yesterday", g()));
    let refusal = Refusal::from_findings(&findings);
    assert_eq!(refusal.token, SECRET_DETECTED);
    assert_eq!(
        refusal.message,
        "SECRET_DETECTED: field content matches secret rule github-pat at bytes 26..66 (1 findings)"
    );
    assert!(!refusal.message.contains(R36));
}

#[test]
fn sixteen_findings_end_the_message_with_the_count() {
    let findings = findings_for(&vec![g(); 20].join(" "));
    let refusal = Refusal::from_findings(&findings);
    assert!(
        refusal.message.ends_with("(16 findings)"),
        "{}",
        refusal.message
    );
    assert!(refusal.message.starts_with(
        "SECRET_DETECTED: field content matches secret rule github-pat at bytes 0..40 "
    ));
}

#[test]
fn an_empty_finding_list_still_refuses_as_detected() {
    let refusal = Refusal::from_findings(&[]);
    assert_eq!(refusal.token, SECRET_DETECTED);
    assert_eq!(
        refusal.message,
        "SECRET_DETECTED: no finding given (0 findings)"
    );
}

#[test]
fn input_too_large_refuses_as_incomplete() {
    let refusal = Refusal::from_error(&ScanError::InputTooLarge {
        bytes: 1_048_577,
        limit: 1_048_576,
    });
    assert_eq!(refusal.token, SECRET_SCAN_INCOMPLETE);
    assert_eq!(
        refusal.message,
        "SECRET_SCAN_INCOMPLETE: input is 1048577 bytes, limit 1048576"
    );
}

#[test]
fn a_passed_deadline_refuses_as_incomplete() {
    let refusal = Refusal::from_error(&ScanError::DeadlineExceeded { deadline_ms: 0 });
    assert_eq!(refusal.token, SECRET_SCAN_INCOMPLETE);
    assert_eq!(
        refusal.message,
        "SECRET_SCAN_INCOMPLETE: scan passed its deadline of 0 ms"
    );
}
