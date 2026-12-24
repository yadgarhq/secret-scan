//! yadgar-secret-scan: the shared synchronous secret scanner.
//!
//! One scanner for every yadgar module that must refuse text carrying a
//! secret before it stores or forwards that text (ADR-1672, ADR-1702).
//!
//! The rule set is the gitleaks 8.30.1 default file, vendored byte for byte
//! in `rules/gitleaks.toml` with its MIT notice ([`GITLEAKS_LICENSE`]). Every
//! difference from it lives in `rules/overlay.toml`. [`Scanner::new`] parses
//! both files and compiles every rule once, at boot. A rule that does not
//! compile refuses the build; no rule is skipped for it. The crate reads no
//! file, no environment variable and no network at run time.

use std::time::Duration;

mod finding;
#[cfg(feature = "fixtures")]
pub mod fixtures;
mod overlay;
mod refusal;
mod rules;
mod scan;

pub use finding::{Field, Finding, ScanError, Verdict};
pub use refusal::{Refusal, SECRET_DETECTED, SECRET_SCAN_INCOMPLETE};

use rules::{GITLEAKS_SHA256, GITLEAKS_VERSION};

/// The MIT notice of the vendored gitleaks rule file. It travels with the
/// rules into every consumer binary.
pub const GITLEAKS_LICENSE: &str = include_str!("../rules/LICENSE-gitleaks");

pub(crate) const GITLEAKS_RULES: &str = include_str!("../rules/gitleaks.toml");
pub(crate) const OVERLAY: &str = include_str!("../rules/overlay.toml");

/// The bounds of one scan. There is no `Default`: the consumer states both
/// (ADR-0569). Zero in either field is a [`BuildError`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The sum of the field text lengths, in bytes.
    pub max_input_bytes: usize,
    /// The time one scan may take, checked between rule passes.
    pub deadline: Duration,
}

/// What the built rule set holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSetInfo {
    /// The vendored gitleaks version, `"8.30.1"`.
    pub gitleaks_version: &'static str,
    /// The SHA-256 of `rules/gitleaks.toml`, lowercase hex.
    pub gitleaks_sha256: &'static str,
    /// The rules a scan runs: the gitleaks rules without a `path`, then the
    /// overlay rules.
    pub active_rules: usize,
}

/// Why [`Scanner::new`] refused to build. Each variant names the rule, the
/// allowlist place or the overlay entry at fault.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BuildError {
    /// A bound in [`Limits`] is zero.
    #[error("Limits.{field} is zero")]
    ZeroLimit { field: &'static str },
    /// A rule file is not valid TOML, or holds a field the loader does not
    /// know.
    #[error("{file} does not parse: {message}")]
    Parse { file: &'static str, message: String },
    /// A rule has neither a `regex` nor a `path`.
    #[error("rule {rule_id} has no regex")]
    RuleWithoutRegex { rule_id: String },
    /// A rule's regex does not compile.
    #[error("rule {rule_id}: regex does not compile: {message}")]
    RuleRegex { rule_id: String, message: String },
    /// A rule's `secretGroup` is not a capture group of its regex.
    #[error("rule {rule_id}: secretGroup {group} is not a capture group of its regex")]
    SecretGroup { rule_id: String, group: usize },
    /// An allowlist regex does not compile.
    #[error("{place}: allowlist regex does not compile: {message}")]
    AllowlistRegex { place: String, message: String },
    /// An allowlist field holds a value the loader does not know.
    #[error("{place}: {message}")]
    Allowlist { place: String, message: String },
    /// An overlay patch no longer applies.
    #[error("overlay patch {patch}: {reason}")]
    Patch { patch: String, reason: String },
    /// An overlay rule carries a `path`. A field has no path, so the rule
    /// would never match.
    #[error("overlay rule {rule_id} carries a path, and a field has none")]
    OverlayRuleWithPath { rule_id: String },
    /// The keyword prefilter does not build.
    #[error("the keyword prefilter does not build: {message}")]
    Keywords { message: String },
    /// An overlay entry names a rule that is not active.
    #[error("overlay entry {entry} names rule {rule_id}, which is not an active rule")]
    UnknownRule { entry: String, rule_id: String },
    /// Two rules share an id.
    #[error("rule id {rule_id} appears more than once")]
    DuplicateRule { rule_id: String },
}

/// The compiled rule set, the keyword prefilter and the bounds. Built once at
/// boot; immutable, `Send` and `Sync`.
#[derive(Debug)]
pub struct Scanner {
    limits: Limits,
    rules: rules::RuleSet,
    prefilter: scan::Prefilter,
    info: RuleSetInfo,
}

impl Scanner {
    /// Parses the vendored rule file and the overlay, and compiles every rule.
    ///
    /// Build the scanner once at boot and share it. Each build leaks about 223
    /// rule ids through `Box::leak`, so a scanner built per request grows the
    /// process without bound.
    ///
    /// # Errors
    ///
    /// [`BuildError`] when a bound is zero, a rule or an allowlist regex does
    /// not compile, or an overlay entry no longer applies. A build error
    /// refuses the boot.
    pub fn new(limits: Limits) -> Result<Self, BuildError> {
        Self::from_sources(limits, GITLEAKS_RULES, OVERLAY)
    }

    /// [`Scanner::new`] over other rule texts, for the unit tests that
    /// inject a broken rule file or overlay. Crate-private: a consumer never
    /// loads its own rules.
    pub(crate) fn from_sources(
        limits: Limits,
        gitleaks: &str,
        overlay: &str,
    ) -> Result<Self, BuildError> {
        if limits.max_input_bytes == 0 {
            return Err(BuildError::ZeroLimit {
                field: "max_input_bytes",
            });
        }
        if limits.deadline.is_zero() {
            return Err(BuildError::ZeroLimit { field: "deadline" });
        }
        let mut file = rules::parse(gitleaks)?;
        let overlay = overlay::parse(overlay)?;
        overlay::apply_patches(&mut file, &overlay.patches)?;
        let mut rules = rules::compile(file)?;
        overlay::extend(&mut rules, overlay)?;
        let prefilter = scan::Prefilter::new(&rules)?;
        let info = RuleSetInfo {
            gitleaks_version: GITLEAKS_VERSION,
            gitleaks_sha256: GITLEAKS_SHA256,
            active_rules: rules.rules.len(),
        };
        Ok(Self {
            limits,
            rules,
            prefilter,
            info,
        })
    }

    /// What the built rule set holds.
    #[must_use]
    pub fn rule_set(&self) -> &RuleSetInfo {
        &self.info
    }

    /// The ids of the gitleaks rules skipped because they carry a `path`: a
    /// field has no file path.
    #[cfg(test)]
    pub(crate) fn skipped_for_path(&self) -> &[String] {
        &self.rules.skipped_for_path
    }
}

/// The bounds every unit test builds with: the plan's SS1 values.
#[cfg(test)]
pub(crate) fn test_limits() -> Limits {
    Limits {
        max_input_bytes: 1_048_576,
        deadline: Duration::from_millis(1_000),
    }
}
