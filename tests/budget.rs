//! SS3: the latency budget (plan, "Bounds and where the scan runs"). The
//! bounds are the plan's. The test profile builds with `opt-level = 2`, so
//! the numbers are the ones a consumer's release build sees, within a small
//! factor. Run `cargo test --test budget -- --nocapture` to print them.

mod common;

use std::time::{Duration, Instant};

use common::{limits, R36};
use yadgar_secret_scan::{Field, Limits, ScanError, Scanner, Verdict};

/// A deadline that no budget scan reaches, so that a slow scan fails on its
/// time bound here and not on `DeadlineExceeded`.
const LONG: Duration = Duration::from_secs(60);

fn scanner() -> Scanner {
    Scanner::new(Limits {
        max_input_bytes: 1_048_576,
        deadline: LONG,
    })
    .expect("the vendored rule set builds")
}

fn scan_time(scanner: &Scanner, text: &str) -> (Duration, Verdict) {
    let fields = [Field {
        name: "content",
        text,
    }];
    let started = Instant::now();
    let verdict = scanner.scan(&fields).expect("the scan completes");
    (started.elapsed(), verdict)
}

/// 16 KiB of prose that holds the words secrets sit beside, and no secret.
fn prose_16k() -> String {
    let sentences = [
        "The memory module stores each write after the key check and the token count.",
        "A writer sends the content, the tags and the links in one request.",
        "The queue keeps a secret away from the database until the scan is clean.",
        "See yadgar:task:01a2a853-53a8-73d9-bc0e-72f709d95bb2 for the password policy.",
        "Set the api version in the config file, then restart the service.",
        "The commit 83d9cd684c87d95d656c1458ef04895a7f1cbd8e fixed the credential cache.",
    ];
    let mut text = String::with_capacity(16_384);
    let mut i = 0;
    while text.len() < 16_384 {
        text.push_str(sentences[i % sentences.len()]);
        text.push(if i % 4 == 3 { '\n' } else { ' ' });
        i += 1;
    }
    text.truncate(16_384);
    text
}

/// Every keyword of the vendored file, repeated to 1 MiB: every rule runs on
/// the whole field.
fn keywords_1mib() -> String {
    let file: toml::Table = include_str!("../rules/gitleaks.toml").parse().unwrap();
    let words: Vec<String> = file["rules"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r.get("keywords").and_then(toml::Value::as_array))
        .flatten()
        .filter_map(toml::Value::as_str)
        .map(str::to_lowercase)
        .collect();
    let line = words.join(" ");
    let mut text = String::with_capacity(1_048_576);
    while text.len() + line.len() < 1_048_576 {
        text.push_str(&line);
        text.push('\n');
    }
    text
}

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort();
    times[times.len() / 2]
}

#[test]
fn the_median_of_21_scans_of_16_kib_of_prose_is_within_5_ms() {
    let scanner = scanner();
    let text = prose_16k();
    assert_eq!(text.len(), 16_384);
    let times: Vec<Duration> = (0..21)
        .map(|_| {
            let (time, verdict) = scan_time(&scanner, &text);
            assert_eq!(verdict, Verdict::Clean);
            time
        })
        .collect();
    let median = median(times);
    eprintln!("budget: median of 21 scans of 16 KiB prose = {median:?}");
    assert!(median <= Duration::from_millis(5), "{median:?}");
}

#[test]
fn one_scan_of_a_mebibyte_that_holds_every_keyword_ends_within_2_seconds() {
    let scanner = scanner();
    let text = keywords_1mib();
    assert!(text.len() > 1_000_000);
    let (time, _) = scan_time(&scanner, &text);
    eprintln!("budget: one scan of 1 MiB of keywords = {time:?}");
    assert!(time <= Duration::from_secs(2), "{time:?}");
}

#[test]
fn scanner_new_returns_within_1_second() {
    let started = Instant::now();
    let scanner = Scanner::new(limits()).expect("the vendored rule set builds");
    let time = started.elapsed();
    eprintln!("budget: Scanner::new = {time:?}");
    assert!(time <= Duration::from_secs(1), "{time:?}");
    drop(scanner);
}

/// Crafted input: a mebibyte of findings on one line. The cost is not in
/// `select`: it grows with the square of the findings, in the rule pass,
/// where each finding runs the allowlist regexes over the whole line, as
/// gitleaks does. The deadline is checked between rule passes only, so one
/// pass overshoots it (measured 2.8 s for a 1,000 ms deadline). The scan must
/// fail closed, never return `Clean`, and end within a bound that a slow
/// runner also meets. Yaadgaar task 1144 owns the fix.
#[test]
fn a_mebibyte_of_findings_on_one_line_fails_closed_and_ends() {
    let scanner = Scanner::new(limits()).expect("the vendored rule set builds");
    let unit = format!("token={} ", ["gh", "p_", R36].concat());
    let text = unit.repeat(1_048_576 / unit.len());
    let started = Instant::now();
    let verdict = scanner.scan(&[Field {
        name: "content",
        text: &text,
    }]);
    let time = started.elapsed();
    eprintln!("budget: crafted 1 MiB of findings on one line = {time:?}, {verdict:?}");
    assert!(
        matches!(
            verdict,
            Ok(Verdict::Flagged(_)) | Err(ScanError::DeadlineExceeded { .. })
        ),
        "{verdict:?}"
    );
    assert!(time <= Duration::from_secs(30), "{time:?}");
}
