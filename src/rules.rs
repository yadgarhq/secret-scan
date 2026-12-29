//! The gitleaks rule file: its parse, and the compile of every rule.
//!
//! Every field the file holds is named below, and an unknown field refuses
//! the build, so a gitleaks bump that adds one fails a test instead of
//! dropping it.

use std::collections::HashSet;

use aho_corasick::AhoCorasick;
use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;

use crate::BuildError;

/// The vendored gitleaks version. `tests/rules.rs` holds it equal to
/// `rules/SOURCE.toml`.
pub(crate) const GITLEAKS_VERSION: &str = "8.30.1";
/// The SHA-256 of `rules/gitleaks.toml`. `tests/rules.rs` holds it equal to
/// the file and to `rules/SOURCE.toml`.
pub(crate) const GITLEAKS_SHA256: &str =
    "e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf";

const FILE: &str = "rules/gitleaks.toml";

/// The rule file as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct RawFile {
    #[expect(dead_code, reason = "parsed so an unknown field is refused")]
    pub title: Option<String>,
    #[expect(dead_code, reason = "parsed so an unknown field is refused")]
    pub min_version: Option<String>,
    pub allowlist: RawAllowlist,
    pub rules: Vec<RawRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct RawRule {
    pub id: String,
    #[expect(dead_code, reason = "parsed so an unknown field is refused")]
    pub description: Option<String>,
    pub regex: Option<String>,
    pub secret_group: Option<usize>,
    pub entropy: Option<f64>,
    #[serde(default)]
    pub keywords: Vec<String>,
    pub path: Option<String>,
    #[serde(default)]
    pub allowlists: Vec<RawAllowlist>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct RawAllowlist {
    #[expect(dead_code, reason = "parsed so an unknown field is refused")]
    pub description: Option<String>,
    pub condition: Option<String>,
    pub regex_target: Option<String>,
    #[serde(default)]
    pub regexes: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub stopwords: Vec<String>,
    #[serde(default)]
    pub commits: Vec<String>,
}

/// What an allowlist regex is matched against (gitleaks `regexTarget`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Target {
    Secret,
    Match,
    Line,
}

/// How an allowlist's criteria combine (gitleaks `condition`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Condition {
    Or,
    And,
}

#[derive(Debug)]
pub(crate) struct Allowlist {
    pub target: Target,
    pub condition: Condition,
    pub regexes: Vec<Regex>,
    /// Lowercase, as gitleaks folds them at load.
    pub stopwords: Vec<String>,
    /// The stopwords as one automaton, ASCII case insensitive: gitleaks
    /// lowercases the secret and matches its stopword trie. `None` when there
    /// are no stopwords.
    pub stopword_matcher: Option<AhoCorasick>,
    /// The allowlist names `paths` or `commits`. A field has neither, so
    /// those criteria never match: under `AND` the allowlist never allows.
    pub has_paths_or_commits: bool,
}

#[derive(Debug)]
pub(crate) struct Rule {
    /// Leaked once, when the scanner is built, so a `Finding` can carry it as
    /// `&'static str`. A consumer builds one scanner at boot.
    pub id: &'static str,
    pub regex: Regex,
    pub secret_group: Option<usize>,
    pub entropy: Option<f64>,
    /// Lowercase, as gitleaks folds them at load (`strings.ToLower`).
    pub keywords: Vec<String>,
    pub allowlists: Vec<Allowlist>,
}

#[derive(Debug)]
pub(crate) struct RuleSet {
    pub global: Allowlist,
    /// Active rules, in file order, the overlay rules last.
    pub rules: Vec<Rule>,
    pub skipped_for_path: Vec<String>,
}

/// Compiles one pattern the way every rule and allowlist regex compiles: a
/// byte regex with Unicode classes off. Go's `\w`, `\d`, `\s` and `\b` are
/// ASCII, so this is also the faithful port.
pub(crate) fn regex(pattern: &str) -> Result<Regex, regex::Error> {
    RegexBuilder::new(pattern).unicode(false).build()
}

/// `Some(text)` when the pattern holds a counted repetition with whitespace
/// inside its braces, such as `{ 2}`, `{2 }` or `{2, 3}`.
///
/// Go RE2 reads such a brace as literal text. Rust `regex` reads it as a
/// repetition. Both compile, so no patch fires and the two engines disagree
/// without a signal. The loader refuses the pattern. Braces that are escaped,
/// or inside a character class, are literal in both engines and pass.
fn spaced_repetition(pattern: &str) -> Option<&str> {
    let bytes = pattern.as_bytes();
    let mut class_depth = 0_usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 1,
            b'[' => class_depth += 1,
            b']' if class_depth > 0 => class_depth -= 1,
            b'{' if class_depth == 0 => {
                if let Some(len) = bytes[i + 1..].iter().position(|&b| b == b'}') {
                    let inner = &bytes[i + 1..i + 1 + len];
                    let counted = inner
                        .iter()
                        .all(|b| b.is_ascii_digit() || matches!(b, b',' | b' ' | b'\t'));
                    if counted
                        && inner.iter().any(u8::is_ascii_digit)
                        && inner.iter().any(|b| matches!(b, b' ' | b'\t'))
                    {
                        return Some(&pattern[i..i + len + 2]);
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// [`regex`], after the refusal of a repetition the two engines read apart.
pub(crate) fn checked_regex(pattern: &str) -> Result<Regex, String> {
    if let Some(found) = spaced_repetition(pattern) {
        return Err(format!(
            "whitespace inside the counted repetition {found:?}: Go reads it as literal text, \
             Rust as a repetition"
        ));
    }
    regex(pattern).map_err(|e| e.to_string())
}

pub(crate) fn parse(text: &str) -> Result<RawFile, BuildError> {
    toml::from_str(text).map_err(|e| BuildError::Parse {
        file: FILE,
        message: e.to_string(),
    })
}

/// Compiles the parsed file. Rules with a `path` are skipped; any other rule
/// that does not compile refuses the build.
pub(crate) fn compile(file: RawFile) -> Result<RuleSet, BuildError> {
    let global = allowlist(file.allowlist, "global allowlist")?;
    let mut rules = Vec::with_capacity(file.rules.len());
    let mut skipped_for_path = Vec::new();
    let mut ids = HashSet::new();
    for raw in file.rules {
        if !ids.insert(raw.id.clone()) {
            return Err(BuildError::DuplicateRule { rule_id: raw.id });
        }
        if raw.path.is_some() {
            // Skipped, because a field has no path. Its regex, when it has
            // one, must still compile: no rule hides a compile error.
            if raw.regex.is_some() {
                rule(raw.clone())?;
            }
            skipped_for_path.push(raw.id);
            continue;
        }
        rules.push(rule(raw)?);
    }
    Ok(RuleSet {
        global,
        rules,
        skipped_for_path,
    })
}

pub(crate) fn rule(raw: RawRule) -> Result<Rule, BuildError> {
    let Some(pattern) = raw.regex else {
        return Err(BuildError::RuleWithoutRegex { rule_id: raw.id });
    };
    let compiled = checked_regex(&pattern).map_err(|message| BuildError::RuleRegex {
        rule_id: raw.id.clone(),
        message,
    })?;
    if let Some(group) = raw.secret_group {
        if group == 0 || group >= compiled.captures_len() {
            return Err(BuildError::SecretGroup {
                rule_id: raw.id,
                group,
            });
        }
    }
    let allowlists = raw
        .allowlists
        .into_iter()
        .enumerate()
        .map(|(i, a)| allowlist(a, &format!("rule {} allowlists[{i}]", raw.id)))
        .collect::<Result<_, _>>()?;
    Ok(Rule {
        id: Box::leak(raw.id.into_boxed_str()),
        regex: compiled,
        secret_group: raw.secret_group,
        entropy: raw.entropy,
        keywords: raw.keywords.iter().map(|k| k.to_lowercase()).collect(),
        allowlists,
    })
}

pub(crate) fn allowlist(raw: RawAllowlist, place: &str) -> Result<Allowlist, BuildError> {
    let target = match raw.regex_target.as_deref() {
        None | Some("secret") => Target::Secret,
        Some("match") => Target::Match,
        Some("line") => Target::Line,
        Some(other) => {
            return Err(BuildError::Allowlist {
                place: place.to_owned(),
                message: format!("unknown regexTarget {other:?}"),
            })
        }
    };
    let condition = match raw.condition.as_deref() {
        None | Some("OR") => Condition::Or,
        Some("AND") => Condition::And,
        Some(other) => {
            return Err(BuildError::Allowlist {
                place: place.to_owned(),
                message: format!("unknown condition {other:?}"),
            })
        }
    };
    // gitleaks `Allowlist.Validate`: an allowlist with no check is an error.
    if raw.regexes.is_empty()
        && raw.paths.is_empty()
        && raw.stopwords.is_empty()
        && raw.commits.is_empty()
    {
        return Err(BuildError::Allowlist {
            place: place.to_owned(),
            message: "holds no regexes, paths, stopwords or commits".to_owned(),
        });
    }
    let regexes = raw
        .regexes
        .iter()
        .enumerate()
        .map(|(i, pattern)| {
            checked_regex(pattern).map_err(|message| BuildError::AllowlistRegex {
                place: format!("{place} regexes[{i}]"),
                message,
            })
        })
        .collect::<Result<_, _>>()?;
    let stopwords: Vec<String> = raw.stopwords.iter().map(|w| w.to_lowercase()).collect();
    let stopword_matcher = if stopwords.is_empty() {
        None
    } else {
        let matcher = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&stopwords)
            .map_err(|e| BuildError::Allowlist {
                place: place.to_owned(),
                message: format!("stopwords do not build: {e}"),
            })?;
        Some(matcher)
    };
    Ok(Allowlist {
        target,
        condition,
        regexes,
        stopwords,
        stopword_matcher,
        has_paths_or_commits: !raw.paths.is_empty() || !raw.commits.is_empty(),
    })
}

#[cfg(test)]
mod tests;
