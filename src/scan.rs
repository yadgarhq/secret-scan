//! The scan: a port of gitleaks v8.30.1 `detect/detect.go` (`DetectContext`,
//! `detectRule`, `checkFindingAllowed`), `detect/location.go` (`location`)
//! and `detect/utils.go` (`shannonEntropy`, `filter`), for named fields
//! instead of files. A field has no path and no commit, so gitleaks'
//! `checkCommitOrPathAllowed` never allows here, and an allowlist's `paths`
//! and `commits` never match.
//!
//! Each field is one gitleaks fragment. The decode pass, inline
//! `gitleaks:allow`, required rules and the path rules are not ported (plan,
//! "What is not ported from gitleaks").

use std::collections::BTreeMap;
use std::ops::Range;
use std::time::{Duration, Instant};

use aho_corasick::AhoCorasick;

use crate::finding::MAX_FINDINGS;
use crate::rules::{Allowlist, Condition, Rule, RuleSet, Target};
use crate::{BuildError, Field, Finding, ScanError, Scanner, Verdict};

/// The keyword prefilter: one automaton over every rule keyword, ASCII case
/// insensitive. gitleaks lowercases the text and keeps every match of its
/// trie, overlapping ones included, so the scan iterates overlapping matches.
#[derive(Debug)]
pub(crate) struct Prefilter {
    automaton: AhoCorasick,
    patterns: usize,
    /// For each active rule, the pattern ids of its keywords. Empty: the rule
    /// has no keywords, and gitleaks always runs it.
    rule_keywords: Vec<Vec<usize>>,
    /// For each active rule: its id holds `generic`, so `filter` may drop its
    /// findings.
    generic: Vec<bool>,
}

impl Prefilter {
    pub(crate) fn new(set: &RuleSet) -> Result<Self, BuildError> {
        let mut ids: BTreeMap<&str, usize> = BTreeMap::new();
        let mut words: Vec<&str> = Vec::new();
        let mut rule_keywords = Vec::with_capacity(set.rules.len());
        for rule in &set.rules {
            let mut own = Vec::with_capacity(rule.keywords.len());
            for keyword in &rule.keywords {
                let id = *ids.entry(keyword.as_str()).or_insert_with(|| {
                    words.push(keyword.as_str());
                    words.len() - 1
                });
                own.push(id);
            }
            rule_keywords.push(own);
        }
        let automaton = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&words)
            .map_err(|e| BuildError::Keywords {
                message: e.to_string(),
            })?;
        Ok(Self {
            automaton,
            patterns: words.len(),
            rule_keywords,
            generic: set
                .rules
                .iter()
                .map(|r| r.id.to_lowercase().contains("generic"))
                .collect(),
        })
    }

    /// Which keywords the text holds, by pattern id.
    fn present(&self, text: &[u8]) -> Vec<bool> {
        let mut seen = vec![false; self.patterns];
        for m in self.automaton.find_overlapping_iter(text) {
            seen[m.pattern().as_usize()] = true;
        }
        seen
    }

    /// The rule runs on a text: it has no keyword, or the text holds one.
    fn runs(&self, rule: usize, seen: &[bool]) -> bool {
        let own = &self.rule_keywords[rule];
        own.is_empty() || own.iter().any(|&k| seen[k])
    }
}

/// One non-empty field, ready for the rule passes.
struct Text<'a> {
    field: usize,
    bytes: &'a [u8],
    /// The byte index of each `\n`.
    newlines: Vec<usize>,
    /// The keywords it holds, by pattern id.
    seen: Vec<bool>,
}

/// A finding before the dedupe and the cap. It keeps the secret's range, so
/// the dedupe can compare secrets; it never leaves this module.
struct Hit {
    field: usize,
    rule: usize,
    secret: Range<usize>,
    start_line: usize,
}

impl Scanner {
    /// Scans the fields with every active rule.
    ///
    /// # Errors
    ///
    /// [`ScanError::InputTooLarge`] when the field texts add up to more than
    /// `max_input_bytes`; no regex runs. [`ScanError::DeadlineExceeded`] when
    /// the scan passes `deadline`; it is checked before each rule pass, before
    /// each match inside a pass, and while the findings are selected. Both refuse the write.
    pub fn scan(&self, fields: &[Field<'_>]) -> Result<Verdict, ScanError> {
        let bytes = fields
            .iter()
            .fold(0usize, |sum, f| sum.saturating_add(f.text.len()));
        if bytes > self.limits.max_input_bytes {
            return Err(ScanError::InputTooLarge {
                bytes,
                limit: self.limits.max_input_bytes,
            });
        }
        let clock = Clock {
            started: Instant::now(),
            deadline: self.limits.deadline,
        };
        let texts: Vec<Text<'_>> = fields
            .iter()
            .enumerate()
            .filter(|(_, f)| !f.text.is_empty())
            .map(|(i, f)| self.text(i, f.text.as_bytes()))
            .collect();
        let mut hits = Vec::new();
        for (r, rule) in self.rules.rules.iter().enumerate() {
            clock.check()?;
            for text in texts.iter().filter(|t| self.prefilter.runs(r, &t.seen)) {
                detect_rule(&self.rules.global, rule, r, text, &clock, &mut hits)?;
            }
        }
        let kept = self.select(hits, fields, &clock)?;
        if kept.is_empty() {
            return Ok(Verdict::Clean);
        }
        Ok(Verdict::Flagged(
            kept.into_iter()
                .map(|h| Finding {
                    field: fields[h.field].name.to_owned(),
                    rule_id: self.rules.rules[h.rule].id,
                    range: h.secret,
                })
                .collect(),
        ))
    }

    fn text<'a>(&self, field: usize, bytes: &'a [u8]) -> Text<'a> {
        Text {
            field,
            bytes,
            newlines: bytes
                .iter()
                .enumerate()
                .filter(|(_, &b)| b == b'\n')
                .map(|(i, _)| i)
                .collect(),
            seen: self.prefilter.present(bytes),
        }
    }

    /// Sorts the hits, drops each generic one that gitleaks `filter` drops,
    /// and keeps the first 16. The dedupe reads the whole set, so the cap
    /// cannot change which hits it drops.
    fn select(
        &self,
        mut hits: Vec<Hit>,
        fields: &[Field<'_>],
        clock: &Clock,
    ) -> Result<Vec<Hit>, ScanError> {
        hits.sort_by_key(|h| (h.field, h.secret.start, h.rule));
        let secret = |h: &Hit| &fields[h.field].text.as_bytes()[h.secret.clone()];
        let mut kept = Vec::new();
        for (i, hit) in hits.iter().enumerate() {
            if kept.len() == MAX_FINDINGS {
                break;
            }
            clock.check()?;
            let shadowed = self.prefilter.generic[hit.rule]
                && hits.iter().any(|other| {
                    other.field == hit.field
                        && other.start_line == hit.start_line
                        && !self.prefilter.generic[other.rule]
                        && contains(secret(other), secret(hit))
                });
            if !shadowed {
                kept.push(i);
            }
        }
        let mut hits: Vec<Option<Hit>> = hits.into_iter().map(Some).collect();
        Ok(kept.into_iter().filter_map(|i| hits[i].take()).collect())
    }
}

struct Clock {
    started: Instant,
    deadline: Duration,
}

impl Clock {
    fn check(&self) -> Result<(), ScanError> {
        if self.started.elapsed() > self.deadline {
            return Err(ScanError::DeadlineExceeded {
                deadline_ms: deadline_ms(self.deadline),
            });
        }
        Ok(())
    }
}

/// The deadline in whole milliseconds, truncated: 1 ns is 0 ms.
pub(crate) fn deadline_ms(deadline: Duration) -> u64 {
    u64::try_from(deadline.as_millis()).unwrap_or(u64::MAX)
}

/// gitleaks `detectRule` for one rule over one field. The clock is read
/// before each match: one match costs at most a few allowlist regex runs over
/// its line, so the scan overshoots the deadline by one match, not by a pass.
fn detect_rule(
    global: &Allowlist,
    rule: &Rule,
    r: usize,
    text: &Text<'_>,
    clock: &Clock,
    hits: &mut Vec<Hit>,
) -> Result<(), ScanError> {
    for m in rule.regex.find_iter(text.bytes) {
        clock.check()?;
        // `strings.Trim(match, "\n")`. gitleaks then sets the match end to
        // `start + len(trimmed)` and keeps the untrimmed start; the line is
        // cut from those two indices.
        let raw = &text.bytes[m.range()];
        let lead = raw.iter().take_while(|&&b| b == b'\n').count();
        let rest = &raw[lead..];
        let trail = rest.iter().rev().take_while(|&&b| b == b'\n').count();
        let matched = &rest[..rest.len() - trail];
        let go_end = m.start() + matched.len();
        let (start_line, line) = location(&text.newlines, text.bytes, m.start(), go_end);
        let within = secret_in(rule, matched);
        let secret = &matched[within.clone()];
        if let Some(floor) = rule.entropy {
            if floor != 0.0 && shannon_entropy(secret) <= floor {
                continue;
            }
        }
        let line = &text.bytes[line];
        if allowed(global, secret, matched, line)
            || rule
                .allowlists
                .iter()
                .any(|a| allowed(a, secret, matched, line))
        {
            continue;
        }
        let at = m.start() + lead;
        hits.push(Hit {
            field: text.field,
            rule: r,
            secret: at + within.start..at + within.end,
            start_line,
        });
    }
    Ok(())
}

/// The secret's range in the trimmed match. gitleaks runs the regex again
/// on the trimmed match text. When the regex has a capture group and that
/// run matches, the secret is `secretGroup` when set (empty when that group
/// took no part), else the first non-empty group; otherwise the whole match.
fn secret_in(rule: &Rule, matched: &[u8]) -> Range<usize> {
    let whole = 0..matched.len();
    if rule.regex.captures_len() < 2 {
        return whole;
    }
    let Some(groups) = rule.regex.captures(matched) else {
        return whole;
    };
    if let Some(group) = rule.secret_group {
        return groups.get(group).map_or(0..0, |g| g.range());
    }
    groups
        .iter()
        .skip(1)
        .flatten()
        .find(|g| !g.is_empty())
        .map_or(whole, |g| g.range())
}

/// gitleaks `location`, reduced to what the scan reads: the start line, and
/// the byte range of the line (`Finding.Line`), which an allowlist with
/// `regexTarget = "line"` reads. It keeps gitleaks' cuts: a line after the
/// first starts AT the `\n` before it, and a match after the last `\n` gets a
/// line that runs from byte 0. Binary search, with the result of gitleaks'
/// linear walk.
fn location(newlines: &[usize], raw: &[u8], start: usize, end: usize) -> (usize, Range<usize>) {
    let only = [raw.len()];
    let nl: &[usize] = if newlines.is_empty() { &only } else { newlines };
    let k = nl.len();
    let s = nl.partition_point(|&n| n <= start);
    if s < k {
        let line_start = if s == 0 { 0 } else { nl[s - 1] };
        // gitleaks moves the line end to the line that holds the match end,
        // unless its walk sets the start's line after that one, which only
        // an empty match at a newline does.
        let e = nl.partition_point(|&n| n < end);
        let line_end = if e < k && e >= s { nl[e] } else { nl[s] };
        return (s, line_start..line_end.max(end));
    }
    let eol = raw[end..]
        .iter()
        .position(|&b| b == b'\n' || b == b'\r')
        .map_or(raw.len(), |i| end + i);
    (k, 0..eol.max(end))
}

/// gitleaks `checkFindingAllowed` for one allowlist. Regexes read the text
/// that `regexTarget` names; stopwords always read the secret. An empty
/// target is never allowed. Under `AND`, `paths` and `commits` never match.
fn allowed(a: &Allowlist, secret: &[u8], matched: &[u8], line: &[u8]) -> bool {
    let target = match a.target {
        Target::Secret => secret,
        Target::Match => matched,
        Target::Line => line,
    };
    let regex = !target.is_empty() && a.regexes.iter().any(|r| r.is_match(target));
    let stopword = !secret.is_empty()
        && a.stopword_matcher
            .as_ref()
            .is_some_and(|m| m.is_match(secret));
    match a.condition {
        Condition::Or => regex || stopword,
        Condition::And => {
            !a.has_paths_or_commits
                && (a.regexes.is_empty() || regex)
                && (a.stopwords.is_empty() || stopword)
        }
    }
}

/// gitleaks `shannonEntropy`: symbols are characters (each invalid byte is
/// one U+FFFD), and the length is in bytes. The counts are summed in
/// character order, so the result does not depend on map order.
pub(crate) fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts: BTreeMap<char, u32> = BTreeMap::new();
    for chunk in data.utf8_chunks() {
        for c in chunk.valid().chars() {
            *counts.entry(c).or_default() += 1;
        }
        for _ in chunk.invalid() {
            *counts.entry(char::REPLACEMENT_CHARACTER).or_default() += 1;
        }
    }
    let inv_length = 1.0 / data.len() as f64;
    counts.values().fold(0.0, |entropy, &count| {
        let freq = f64::from(count) * inv_length;
        entropy - freq * freq.log2()
    })
}

/// `strings.Contains`: the empty needle is in every haystack.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests;
