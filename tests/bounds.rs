//! SS2: the size bound and the time bound. Both fail closed.

mod common;

use std::time::Duration;

use common::scanner;
use yadgar_secret_scan::{Field, Limits, Refusal, ScanError, Scanner, Verdict};

const GITLEAKS: &str = include_str!("../rules/gitleaks.toml");

#[test]
fn one_byte_over_the_size_bound_is_input_too_large() {
    let big = "a".repeat(1_048_576);
    let fields = [
        Field {
            name: "content",
            text: &big,
        },
        Field {
            name: "tags[0]",
            text: "b",
        },
    ];
    let error = scanner().scan(&fields).expect_err("over the bound");
    assert_eq!(
        error,
        ScanError::InputTooLarge {
            bytes: 1_048_577,
            limit: 1_048_576
        }
    );
    assert_eq!(
        Refusal::from_error(&error).message,
        "SECRET_SCAN_INCOMPLETE: input is 1048577 bytes, limit 1048576"
    );
}

#[test]
fn exactly_the_size_bound_is_scanned() {
    let big = "a".repeat(1_048_575);
    let fields = [
        Field {
            name: "content",
            text: &big,
        },
        Field {
            name: "tags[0]",
            text: "b",
        },
    ];
    assert_eq!(scanner().scan(&fields).unwrap(), Verdict::Clean);
}

/// Every keyword of every rule in the vendored file, lowercased.
fn every_keyword() -> Vec<String> {
    let file: toml::Table = GITLEAKS.parse().expect("the vendored file parses");
    let rules = file["rules"].as_array().expect("rules is an array");
    rules
        .iter()
        .filter_map(|r| r.get("keywords").and_then(toml::Value::as_array))
        .flatten()
        .filter_map(toml::Value::as_str)
        .map(str::to_lowercase)
        .collect()
}

#[test]
fn a_one_nanosecond_deadline_on_a_mebibyte_of_keywords_is_exceeded() {
    let keywords = every_keyword();
    assert!(keywords.len() > 200, "{}", keywords.len());
    let line = keywords.join(" ");
    let mut text = String::with_capacity(1_048_576);
    while text.len() + line.len() < 1_048_576 {
        text.push_str(&line);
        text.push('\n');
    }
    assert!(text.len() > 1_000_000);
    let s = Scanner::new(Limits {
        max_input_bytes: 1_048_576,
        deadline: Duration::from_nanos(1),
    })
    .unwrap();
    let error = s
        .scan(&[Field {
            name: "content",
            text: &text,
        }])
        .expect_err("past the deadline");
    assert_eq!(error, ScanError::DeadlineExceeded { deadline_ms: 0 });
    assert_eq!(
        Refusal::from_error(&error).message,
        "SECRET_SCAN_INCOMPLETE: scan passed its deadline of 0 ms"
    );
}
