//! Fixtures shared by the SS2 integration tests.
//!
//! Every positive fixture is joined from parts at run time, so the
//! repository's own gitleaks hook and the CI scan see no secret in this
//! source (plan Decision 18). Names on a line that holds a literal stay clear
//! of the gitleaks rule keywords.

// Each test file uses a different subset of these helpers.
#![allow(dead_code)]

use std::time::Duration;

use yadgar_secret_scan::{Limits, Scanner};

/// 36 distinct letters and digits: Shannon entropy log2(36), above 4.
pub const R36: &str = "x7Kp2QmZ9vLr4TnW8bYc3HdF6jGs1NaE5uRk";

/// A canonical version-7 UUID: yaadgaar task 1137 without its prefix.
pub const UUID: &str = "01a2a853-3e5b-77d0-9894-2e3b68346e11";

/// A 40-character git commit id: the gitleaks v8.30.1 tagged commit. Its
/// Shannon entropy is 3.69, above the `generic-api-key` floor of 3.5. Not
/// every commit id is: `e90b383356e253ae5cd3dc052398bdce65eb588e` (the SS1
/// merge) is 3.40, so the rule drops it.
pub const SHA40: &str = "83d9cd684c87d95d656c1458ef04895a7f1cbd8e";

/// A commit id at 3.40 bits, below the `generic-api-key` floor.
pub const SHA40_LOW: &str = "e90b383356e253ae5cd3dc052398bdce65eb588e";

/// The plan's `S`: 1,048,576 bytes and 1,000 ms.
pub fn limits() -> Limits {
    Limits {
        max_input_bytes: 1_048_576,
        deadline: Duration::from_millis(1_000),
    }
}

pub fn scanner() -> Scanner {
    Scanner::new(limits()).expect("the vendored rule set builds")
}

/// `G`: the GitHub prefix joined with `R36`. 40 bytes.
pub fn g() -> String {
    ["gh", "p_", R36].concat()
}

/// A 14-character password for the connection-string fixture.
pub fn p14() -> String {
    ["Zq7vT2m", "W9xK4pL"].concat()
}

/// A PEM block: the five dashes, `BEGIN`, the words for a private key, five
/// dashes, a body, and the matching end line.
pub fn pem() -> String {
    let dashes = "-----";
    let label = ["PRIV", "ATE ", "KEY"].concat();
    let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n\
                MzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu";
    format!("{dashes}BEGIN {label}{dashes}\n{body}\n{dashes}END {label}{dashes}\n")
}
