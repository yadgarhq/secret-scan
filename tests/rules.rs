//! SS1: the vendored gitleaks rule set, its licence, and the loader, through
//! the public API. The tests that inject a broken rule file or overlay are
//! unit tests in `src/rules.rs` and `src/overlay.rs`.

use std::time::Duration;

use sha2::{Digest, Sha256};
use yadgar_secret_scan::{BuildError, Limits, Scanner, GITLEAKS_LICENSE};

const GITLEAKS: &str = include_str!("../rules/gitleaks.toml");
const SOURCE: &str = include_str!("../rules/SOURCE.toml");
const LICENSE: &str = include_str!("../rules/LICENSE-gitleaks");

const SHA256: &str = "e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf";

const PATH_RULES: [&str; 5] = [
    "freemius-secret-key",
    "hashicorp-tf-password",
    "kubernetes-secret-yaml",
    "nuget-config-password",
    "pkcs12-file",
];

fn limits() -> Limits {
    Limits {
        max_input_bytes: 1_048_576,
        deadline: Duration::from_millis(1_000),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn source() -> toml::Table {
    SOURCE.parse().expect("rules/SOURCE.toml parses")
}

fn source_str(key: &str) -> String {
    source()
        .get(key)
        .and_then(toml::Value::as_str)
        .unwrap_or_else(|| panic!("rules/SOURCE.toml has no string `{key}`"))
        .to_owned()
}

#[test]
fn vendored_file_has_the_pinned_sha256() {
    let actual = sha256_hex(GITLEAKS.as_bytes());
    assert_eq!(actual, SHA256);
    assert_eq!(actual, source_str("sha256"));
}

#[test]
fn source_toml_names_version_tag_object_digest_and_path() {
    assert_eq!(source_str("version"), "8.30.1");
    assert_eq!(
        source_str("tag_object"),
        "83d9cd684c87d95d656c1458ef04895a7f1cbd8e"
    );
    assert_eq!(source_str("sha256"), SHA256);
    assert_eq!(source_str("path"), "config/gitleaks.toml");
}

#[test]
fn licence_is_the_vendored_mit_notice() {
    assert_eq!(GITLEAKS_LICENSE, LICENSE);
    assert_eq!(sha256_hex(LICENSE.as_bytes()), source_str("license_sha256"));
    assert!(LICENSE.starts_with("MIT License\n"));
    assert!(LICENSE.contains("Copyright (c) 2019 Zachary Rice"));
}

#[test]
fn scanner_reports_the_rule_set() {
    let scanner = Scanner::new(limits()).expect("the vendored rule set builds");
    let info = scanner.rule_set();
    assert_eq!(info.gitleaks_version, "8.30.1");
    assert_eq!(info.gitleaks_version, source_str("version"));
    assert_eq!(info.gitleaks_sha256, SHA256);
    assert_eq!(info.active_rules, 218);
}

#[test]
fn vendored_file_has_222_rules_and_5_path_rules_are_skipped() {
    let file: toml::Table = GITLEAKS.parse().expect("gitleaks.toml parses");
    let rules = file["rules"].as_array().expect("[[rules]]");
    assert_eq!(rules.len(), 222);

    let mut with_path: Vec<&str> = rules
        .iter()
        .filter(|r| r.get("path").is_some())
        .map(|r| r["id"].as_str().expect("id"))
        .collect();
    with_path.sort_unstable();
    assert_eq!(with_path, PATH_RULES);

    let scanner = Scanner::new(limits()).expect("the vendored rule set builds");
    assert_eq!(scanner.rule_set().active_rules, 222 - 5 + 1);
}

#[test]
fn a_zero_input_bound_is_a_build_error() {
    let error = Scanner::new(Limits {
        max_input_bytes: 0,
        ..limits()
    })
    .expect_err("zero max_input_bytes refuses the build");
    assert!(matches!(
        error,
        BuildError::ZeroLimit {
            field: "max_input_bytes"
        }
    ));
}

#[test]
fn a_zero_deadline_is_a_build_error() {
    let error = Scanner::new(Limits {
        deadline: Duration::ZERO,
        ..limits()
    })
    .expect_err("a zero deadline refuses the build");
    assert!(matches!(error, BuildError::ZeroLimit { field: "deadline" }));
}

#[test]
fn scanner_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Scanner>();
}
