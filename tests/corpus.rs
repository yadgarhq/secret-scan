//! SS3: the false-positive corpus, the known refusals and misses, and one
//! positive fixture for each rule name of the engine's gate.
//!
//! Each file of `tests/corpus/<dir>/` is scanned as one `content` field.

mod common;

use common::{corpus, g, p14, pem, rule_ids, scanner, R36, SHA40, SHA40_LOW, UUID};
use yadgar_secret_scan::{Field, Verdict};

fn scan(text: &str) -> Verdict {
    scanner()
        .scan(&[Field {
            name: "content",
            text,
        }])
        .expect("the scan completes")
}

#[test]
fn every_benign_file_is_clean() {
    let files = corpus("benign");
    assert!(files.len() >= 9, "{}", files.len());
    for (name, text) in files {
        assert_eq!(scan(&text), Verdict::Clean, "benign/{name}");
    }
}

#[test]
fn the_readme_of_this_crate_is_clean() {
    let readme = include_str!("../README.md");
    assert_eq!(scan(readme), Verdict::Clean);
}

#[test]
fn the_benign_corpus_holds_the_plans_lines() {
    let all: String = corpus("benign").into_iter().map(|(_, text)| text).collect();
    let key_uuid = format!("key: {UUID}");
    for line in [
        key_uuid.as_str(),
        "commit 83d9cd684c87d95d656c1458ef04895a7f1cbd8e",
        "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "idempotency_key = k1",
        "yadgar:task:01a2a853-53a8-73d9-bc0e-72f709d95bb2",
        "Authorization: Bearer $TOKEN",
        "password: ${DB_PASSWORD}",
        "AKIAIOSFODNN7EXAMPLE",
    ] {
        assert!(all.contains(line), "{line}");
    }
}

#[test]
#[should_panic(expected = "placeholder {UIID} is not known")]
fn a_typo_in_a_placeholder_fails() {
    common::expand("password={UIID}");
}

#[test]
fn a_shell_variable_is_not_a_placeholder() {
    assert_eq!(
        common::expand("password: ${DB_PASSWORD}"),
        "password: ${DB_PASSWORD}"
    );
}

/// A known refusal is a text that looks benign and that the scan refuses. The
/// file name is `<rule id>.<name>.txt`.
#[test]
fn every_known_refusal_is_flagged_with_the_rule_its_name_gives() {
    let files = corpus("known_refusals");
    assert!(files.len() >= 3, "{}", files.len());
    for (name, text) in files {
        let rule = name.split('.').next().unwrap();
        assert_eq!(rule_ids(&scan(&text)), [rule], "known_refusals/{name}");
    }
}

/// DECIDED 2026-12-24: the scan keeps gitleaks parity, so a refusal after
/// `token: ` depends on the entropy of the commit id. 3.69 bits is refused;
/// 3.40 bits is under the `generic-api-key` floor of 3.5 and is clean.
#[test]
fn a_sha40_after_token_is_refused_by_entropy_alone() {
    let high = format!("token: {}", SHA40);
    let low = format!("token: {SHA40_LOW}");
    assert_eq!(rule_ids(&scan(&high)), ["generic-api-key"]);
    assert_eq!(scan(&low), Verdict::Clean);
}

/// A known miss is a secret the scan does not see. Each stays here so that a
/// change of the rules shows up in a test and not in production.
#[test]
fn every_known_miss_is_clean() {
    let files = corpus("known_misses");
    assert!(files.len() >= 8, "{}", files.len());
    for (name, text) in files {
        assert_eq!(scan(&text), Verdict::Clean, "known_misses/{name}");
    }
}

/// One positive fixture for each rule name of the engine's gate
/// (`yadgar/_shared/security/secrets.py`, `_RULES`), except "GCP service
/// account credential". The plan does not port it (Decision 15): it flags the
/// bare text `"type": "service_account"`, which holds no secret, and the key
/// inside such a file is a PEM block that `private-key` flags. Every value is
/// joined at run time.
fn gate_positives() -> Vec<(&'static str, &'static str, String)> {
    let body = |n: usize| R36.repeat(n.div_ceil(36))[..n].to_owned();
    vec![
        (
            "AWS access key",
            "aws-access-token",
            format!("id {}", ["AK", "IA", "QXKPMZ3LRTN2WB45"].concat()),
        ),
        ("Private key", "private-key", pem()),
        (
            "JWT token",
            "jwt",
            [
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                ".",
                "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ",
                ".",
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            ]
            .concat(),
        ),
        ("GitHub token", "github-pat", g()),
        (
            "GitLab token",
            "gitlab-pat",
            ["glpat", "-", "Zq7vT2mW9xK4pL8nB3cY"].concat(),
        ),
        (
            "Google API key",
            "gcp-api-key",
            ["AI", "za", "SyD7Kp2QmZ9vLr4TnW8bYc3HdF6jGs1NaE5"].concat(),
        ),
        (
            "Database connection string",
            "yadgar-connection-string",
            format!("postgres://app:{}@db.internal/app", p14()),
        ),
        (
            "Stripe secret key",
            "stripe-access-token",
            ["sk", "_live_", "x7Kp2QmZ9vLr4TnW8bYc3HdF6jGs"].concat(),
        ),
        (
            "Slack token",
            "slack-bot-token",
            [
                "xo",
                "xb-",
                "1234567890123",
                "-",
                "1234567890123",
                "-",
                &body(24),
            ]
            .concat(),
        ),
        (
            "Anthropic API key",
            "anthropic-api-key",
            ["sk-", "ant-", "api03-", &body(93), "AA"].concat(),
        ),
        (
            "OpenAI API key",
            "openai-api-key",
            ["sk", "-", &body(20), "T3Blbk", "FJ", &body(20)].concat(),
        ),
        (
            "AWS secret key",
            "generic-api-key",
            format!("aws_secret_access_key = {}", body(40)),
        ),
        (
            "Credential pattern",
            "generic-api-key",
            format!("password = {}", body(24)),
        ),
    ]
}

#[test]
fn each_gate_rule_name_has_a_flagged_positive_fixture() {
    let positives = gate_positives();
    assert_eq!(positives.len(), 13);
    for (name, rule, text) in positives {
        let verdict = scan(&text);
        assert!(
            rule_ids(&verdict).contains(&rule),
            "{name}: expected {rule}, got {:?}",
            rule_ids(&verdict)
        );
    }
}
