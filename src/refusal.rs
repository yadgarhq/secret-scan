//! The two refusals, with the exact text every consumer returns (plan, "The
//! refusal"). The consumer returns `Refusal.message` unchanged as the status
//! message and never adds the field text.

use crate::{Finding, ScanError};

/// A rule found a secret. gRPC `INVALID_ARGUMENT`.
pub const SECRET_DETECTED: &str = "SECRET_DETECTED";
/// The scan did not complete, so the text was not scanned. gRPC
/// `RESOURCE_EXHAUSTED`. It is not a statement about the content.
pub const SECRET_SCAN_INCOMPLETE: &str = "SECRET_SCAN_INCOMPLETE";

/// A reason token and the message that starts with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub token: &'static str,
    pub message: String,
}

impl Refusal {
    /// `SECRET_DETECTED: field <field> matches secret rule <rule_id> at bytes
    /// <start>..<end> (<n> findings)`, naming the first finding.
    ///
    /// An empty slice is a caller defect. It still refuses, with token
    /// [`SECRET_DETECTED`] and the message `SECRET_DETECTED: no finding given
    /// (0 findings)`, so a defect never turns into a pass.
    #[must_use]
    pub fn from_findings(findings: &[Finding]) -> Self {
        let n = findings.len();
        let message = match findings.first() {
            Some(f) => format!(
                "{SECRET_DETECTED}: field {} matches secret rule {} at bytes {}..{} ({n} findings)",
                f.field, f.rule_id, f.range.start, f.range.end
            ),
            None => format!("{SECRET_DETECTED}: no finding given ({n} findings)"),
        };
        Self {
            token: SECRET_DETECTED,
            message,
        }
    }

    /// `SECRET_SCAN_INCOMPLETE: input is <bytes> bytes, limit <limit>`, or
    /// `SECRET_SCAN_INCOMPLETE: scan passed its deadline of <deadline_ms> ms`.
    #[must_use]
    pub fn from_error(error: &ScanError) -> Self {
        Self {
            token: SECRET_SCAN_INCOMPLETE,
            message: format!("{SECRET_SCAN_INCOMPLETE}: {error}"),
        }
    }
}
