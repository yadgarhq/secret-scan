//! `rules/overlay.toml`: every difference from the vendored gitleaks file.
//!
//! The vendored file is never edited. An overlay entry that no longer applies
//! refuses the build, so a gitleaks bump that fixes or moves a patched regex
//! fails a test instead of carrying a stale patch.

use serde::Deserialize;

use crate::rules::{self, RawAllowlist, RawFile, RawRule, RuleSet};
use crate::BuildError;

const FILE: &str = "rules/overlay.toml";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Overlay {
    #[serde(default)]
    pub patches: Vec<Patch>,
    #[serde(default)]
    allows: Vec<Allow>,
    #[serde(default)]
    rules: Vec<RawRule>,
}

/// One allowlist regex of the vendored file that the `regex` crate refuses,
/// and its replacement.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Patch {
    name: String,
    /// The rule whose allowlist holds the regex. Absent: the global allowlist.
    rule: Option<String>,
    /// The index of the allowlist in the rule's `[[rules.allowlists]]`.
    allowlist: Option<usize>,
    original: String,
    replacement: String,
}

/// An extra allowlist for one rule.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Allow {
    name: String,
    rule: String,
    regex_target: Option<String>,
    regexes: Vec<String>,
}

pub(crate) fn parse(text: &str) -> Result<Overlay, BuildError> {
    toml::from_str(text).map_err(|e| BuildError::Parse {
        file: FILE,
        message: e.to_string(),
    })
}

/// Applies each patch to the parsed vendored file. A patch applies only when
/// its original is found exactly once at its place, the original does not
/// compile, and the replacement differs from it only by escaped braces.
pub(crate) fn apply_patches(file: &mut RawFile, patches: &[Patch]) -> Result<(), BuildError> {
    for patch in patches {
        let refuse = |reason: String| BuildError::Patch {
            patch: patch.name.clone(),
            reason,
        };
        let regexes = place(file, patch).map_err(&refuse)?;
        let mut hits = regexes.iter_mut().filter(|r| **r == patch.original);
        let (Some(slot), None) = (hits.next(), hits.next()) else {
            return Err(refuse(
                "original is not found exactly once at its place".to_owned(),
            ));
        };
        if rules::regex(&patch.original).is_ok() {
            return Err(refuse(
                "original compiles, so the patch is stale".to_owned(),
            ));
        }
        if !escapes_only_literal_braces(&patch.original, &patch.replacement) {
            return Err(refuse(
                "replacement differs from original by more than escaped braces".to_owned(),
            ));
        }
        slot.clone_from(&patch.replacement);
    }
    Ok(())
}

/// True when `replacement` is `original` with a backslash inserted before some
/// literal braces, and nothing else changed. A brace may gain an escape only
/// when it is not already escaped (an even run of backslashes precedes it)
/// and is not part of a counted repetition (`{n}`, `{n,}`, `{n,m}`). So an
/// accepted patch cannot change what the regex means. A brace inside a
/// character class (`[^}]`) is copied unchanged.
fn escapes_only_literal_braces(original: &str, replacement: &str) -> bool {
    let (o, r) = (original.as_bytes(), replacement.as_bytes());
    let mut j = 0;
    for (i, &c) in o.iter().enumerate() {
        let insert = (c == b'{' || c == b'}')
            && r.get(j) == Some(&b'\\')
            && r.get(j + 1) == Some(&c)
            && !escaped(o, i)
            && !in_counted_repetition(o, i);
        if insert {
            j += 1;
        }
        if r.get(j) != Some(&c) {
            return false;
        }
        j += 1;
    }
    j == r.len()
}

/// An odd run of backslashes directly before `o[i]` escapes it.
fn escaped(o: &[u8], i: usize) -> bool {
    o[..i].iter().rev().take_while(|&&b| b == b'\\').count() % 2 == 1
}

/// The end index of a counted repetition that opens with the unescaped `{`
/// at `start`: `{n}`, `{n,}` or `{n,m}`, spaces allowed.
fn counted_repetition_end(o: &[u8], start: usize) -> Option<usize> {
    if o.get(start) != Some(&b'{') || escaped(o, start) {
        return None;
    }
    let mut k = start + 1;
    let mut digits = 0;
    let mut commas = 0;
    while let Some(&b) = o.get(k) {
        match b {
            b'}' => return (digits > 0 && commas <= 1).then_some(k),
            b'0'..=b'9' => digits += 1,
            b',' => commas += 1,
            b' ' => {}
            _ => return None,
        }
        k += 1;
    }
    None
}

/// The brace at `i` opens or closes a counted repetition.
fn in_counted_repetition(o: &[u8], i: usize) -> bool {
    match o[i] {
        b'{' => counted_repetition_end(o, i).is_some(),
        _ => (0..i).any(|k| counted_repetition_end(o, k) == Some(i)),
    }
}

fn place<'f>(file: &'f mut RawFile, patch: &Patch) -> Result<&'f mut Vec<String>, String> {
    let Some(id) = &patch.rule else {
        if patch.allowlist.is_some() {
            return Err("names an allowlist index without a rule".to_owned());
        }
        return Ok(&mut file.allowlist.regexes);
    };
    let Some(index) = patch.allowlist else {
        return Err(format!("names rule {id} without an allowlist index"));
    };
    let rule = file
        .rules
        .iter_mut()
        .find(|r| &r.id == id)
        .ok_or_else(|| format!("rule {id} is not in the vendored file"))?;
    rule.allowlists
        .get_mut(index)
        .map(|a| &mut a.regexes)
        .ok_or_else(|| format!("rule {id} has no allowlists[{index}]"))
}

/// Adds the overlay's allowlists to their rules, then appends the overlay
/// rules after the vendored ones.
pub(crate) fn extend(set: &mut RuleSet, overlay: Overlay) -> Result<(), BuildError> {
    for allow in overlay.allows {
        let place = format!("overlay allow {}", allow.name);
        let Some(rule) = set.rules.iter_mut().find(|r| r.id == allow.rule) else {
            return Err(BuildError::UnknownRule {
                entry: allow.name,
                rule_id: allow.rule,
            });
        };
        let raw = RawAllowlist {
            regex_target: allow.regex_target,
            regexes: allow.regexes,
            ..RawAllowlist::default()
        };
        rule.allowlists.push(rules::allowlist(raw, &place)?);
    }
    for raw in overlay.rules {
        if set.rules.iter().any(|r| r.id == raw.id) || set.skipped_for_path.contains(&raw.id) {
            return Err(BuildError::DuplicateRule { rule_id: raw.id });
        }
        if raw.path.is_some() {
            return Err(BuildError::OverlayRuleWithPath { rule_id: raw.id });
        }
        set.rules.push(rules::rule(raw)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
