//! What a scan takes and what it returns. No type here holds a secret or the
//! text that matched: a type that cannot hold the secret cannot log it (plan
//! Decision 3).

use std::fmt;
use std::ops::Range;

/// The most findings one scan returns (plan Decision 12).
pub(crate) const MAX_FINDINGS: usize = 16;

/// One named text to scan.
///
/// `name` is a constant chosen by the caller (`"content"`, `"tags[2]"`). It is
/// never user text, because the refusal message repeats it. `Debug` prints the
/// name and the text length, never the text.
#[derive(Clone, Copy)]
pub struct Field<'a> {
    pub name: &'a str,
    pub text: &'a str,
}

impl fmt::Debug for Field<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Field")
            .field("name", &self.name)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

/// The result of a scan that completed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// No rule found a secret.
    Clean,
    /// 1 to 16 findings, ordered by field position, then start, then rule
    /// (the rule's place in the rule file, the overlay rules last).
    Flagged(Vec<Finding>),
}

/// One secret found. It holds no secret, no matched text and no line.
/// `Debug` and `Display` print these three fields only.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Finding {
    /// The [`Field::name`] of the field that holds the secret.
    pub field: String,
    /// The id of the rule that found it.
    pub rule_id: &'static str,
    /// The byte range of the secret in the field text.
    pub range: Range<usize>,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "field {} rule {} bytes {}..{}",
            self.field, self.rule_id, self.range.start, self.range.end
        )
    }
}

/// Why a scan did not complete. Both refuse the write (plan Decision 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ScanError {
    /// The field texts add up to more than `Limits.max_input_bytes`. No
    /// regex ran.
    #[error("input is {bytes} bytes, limit {limit}")]
    InputTooLarge { bytes: usize, limit: usize },
    /// The scan passed `Limits.deadline`, in whole milliseconds.
    #[error("scan passed its deadline of {deadline_ms} ms")]
    DeadlineExceeded { deadline_ms: u64 },
}
