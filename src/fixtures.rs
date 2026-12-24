//! Test values for the consumers (feature `fixtures`): memory M23, wiki W5,
//! queue QU7 and QU11 test their refusal against these, and carry no rule set
//! and no secret of their own.
//!
//! No flagged value is stored whole. [`flagged`] joins its parts at run time,
//! so the consumer's own gitleaks scan sees nothing in its source (plan
//! Decision 18). The benign values are the corpus of `tests/corpus/benign/`.

/// A placeholder in a corpus file stands for a value that the gitleaks hook of
/// this repository would flag if the file held it. The values `{SHA40}` and
/// `{SHA40_LOW}` appear only in the known refusals and misses, which are
/// tests and not fixtures. The same value of `{UUID}` sits in
/// `tests/common/mod.rs`; `tests/fixtures.rs` holds the two equal.
const UUID: &str = "01a2a853-3e5b-77d0-9894-2e3b68346e11";

/// The files of `tests/corpus/benign/`, in name order.
const BENIGN: &[&str] = &[
    include_str!("../tests/corpus/benign/aws-example-key.txt"),
    include_str!("../tests/corpus/benign/bearer-placeholder.txt"),
    include_str!("../tests/corpus/benign/commit-sha.txt"),
    include_str!("../tests/corpus/benign/idempotency-key.txt"),
    include_str!("../tests/corpus/benign/key-uuid.txt"),
    include_str!("../tests/corpus/benign/password-placeholder.txt"),
    include_str!("../tests/corpus/benign/sha256-digest.txt"),
    include_str!("../tests/corpus/benign/task-urn.txt"),
    include_str!("../tests/corpus/benign/token-low-entropy-sha40.txt"),
];

/// The id of the rule that flags [`flagged`].
pub const FLAGGED_RULE_ID: &str = "github-pat";

/// A text that [`Scanner::scan`](crate::Scanner::scan) flags: a GitHub
/// personal access token in a sentence, rule `github-pat`. A consumer uses it
/// as the secret `S` of its refusal test.
#[must_use]
pub fn flagged() -> String {
    let token = ["gh", "p_", "x7Kp2QmZ9vLr4TnW8bYc3HdF6jGs1NaE5uRk"].concat();
    format!("deploy note: the bot used {token} yesterday")
}

/// Texts that look like secrets and are not: each one returns
/// `Verdict::Clean`. A consumer uses them to prove its refusal does not
/// refuse a legitimate write.
#[must_use]
pub fn benign() -> Vec<String> {
    BENIGN
        .iter()
        .map(|text| text.replace("{UUID}", UUID))
        .collect()
}

#[cfg(test)]
mod tests;
