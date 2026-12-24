# yadgar-secret-scan

The shared synchronous secret scanner.

Every yadgar module that must refuse text carrying a secret before it stores
or forwards that text uses this crate. It gives each module one rule set and
one scan, so that no module writes its own secret check (ADR-1672, ADR-1702).

The plan is
[`plans/the-secret-scan-crate.md`](https://github.com/yadgarhq/docs/blob/main/plans/the-secret-scan-crate.md)
in `yadgarhq/docs`. Decisions are recorded in `yadgarhq/docs`.

Consumers pin a release tag:

```toml
yadgar-secret-scan = { git = "https://github.com/yadgarhq/secret-scan.git", tag = "vX.Y.Z" }
```

## What a release holds today

The vendored rule set and its loader (stage SS1), and the scan (stage SS2):

- `Scanner::scan(&[Field])` returns `Verdict::Clean`, or `Verdict::Flagged`
  with 1 to 16 findings. A `Finding` holds the field name, the rule id and the
  byte range of the secret. It never holds the secret or the matched text.
- `Refusal::from_findings` and `Refusal::from_error` give the token
  (`SECRET_DETECTED` or `SECRET_SCAN_INCOMPLETE`) and the exact message.
- `Limits.max_input_bytes` is checked before any regex runs. `Limits.deadline`
  is checked before each rule pass. Both fail closed with
  `SECRET_SCAN_INCOMPLETE`.

## Where the scan differs from gitleaks

The scan ports gitleaks v8.30.1 `detect/detect.go`. These are the differences:

- Rules with a `path` are skipped, and an allowlist's `paths` and `commits`
  never match, because a field has no path and no commit.
- There is no decode pass. A secret in base64, hex or percent encoding is
  missed unless a rule sees it.
- Inline `gitleaks:allow` and `.gitleaksignore` are not honoured.
- Case folding is ASCII only, in the regexes, the keyword prefilter and the
  stopwords.
- The regexes run on bytes. `.`, a negated class and a counted repetition
  count bytes, where Go counts UTF-8 characters.
- `\s` also matches `\x0b` (vertical tab). Go RE2 `\s` is `[\t\n\f\r ]`.
- A scan that is too large or too slow refuses. gitleaks skips a fragment over
  its size limit and returns partial findings on a timeout.
- At most 16 findings are returned, the first 16 in field, start and rule
  order, after the gitleaks dedupe of `generic` findings.
- The range of a secret starts after the newlines that gitleaks trims from a
  match. gitleaks keeps the untrimmed start for its location. The line that
  an allowlist reads is cut as gitleaks cuts it.
- Entropy is summed in character order. Go sums in map order, so its last bit
  can vary between runs.

## Third-party

| Component                                                                       | Licence | Where                                                                                                                                          |
| ------------------------------------------------------------------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| gitleaks `config/gitleaks.toml`, tag v8.30.1, "Copyright (c) 2019 Zachary Rice" | MIT     | `rules/gitleaks.toml`, byte for byte. Notice in `rules/LICENSE-gitleaks` and in the crate as `GITLEAKS_LICENSE`. Origin in `rules/SOURCE.toml` |
