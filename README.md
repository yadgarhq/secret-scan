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

The vendored rule set and its loader (stage SS1), the scan (stage SS2), and
the corpus, the fixtures and the budget test (stage SS3):

- `Scanner::scan(&[Field])` returns `Verdict::Clean`, or `Verdict::Flagged`
  with 1 to 16 findings. A `Finding` holds the field name, the rule id and the
  byte range of the secret. It never holds the secret or the matched text.
- `Refusal::from_findings` and `Refusal::from_error` give the token
  (`SECRET_DETECTED` or `SECRET_SCAN_INCOMPLETE`) and the exact message.
- `Limits.max_input_bytes` is checked before any regex runs. `Limits.deadline`
  is checked before each rule pass. Both fail closed with
  `SECRET_SCAN_INCOMPLETE`.

- Build the `Scanner` once at boot and share it. Each build leaks about 223
  rule ids through `Box::leak`, so a scanner built for each request grows the
  process without bound.
- The feature `fixtures` adds `fixtures::flagged()` and `fixtures::benign()`
  for the tests of a consumer. A consumer names the feature in its
  `dev-dependencies` only. `flagged()` joins a token from parts at run time, so
  that the source of the consumer holds no secret. Without the feature the
  module is absent.

## The corpus

`tests/corpus/` holds the texts that the tests scan, one file for each text:

- `benign/` holds texts that look like secrets and are not: a commit id, a
  SHA-256 digest, a UUID after `key:`, `idempotency_key = k1`, a
  `yadgar:task:` URN, `${DB_PASSWORD}`, `$TOKEN` and the AWS documentation key.
  Every file must scan clean. A false positive is fixed by adding its text here
  first, then the narrowest allow in `rules/overlay.toml`.
- `known_refusals/` holds texts that look benign and are refused. The file name
  is `<rule id>.<name>.txt`.
- `known_misses/` holds secrets that the scan does not see. Each stays in the
  list so that a change of the rules shows up in a test.

A file may hold the placeholders `{UUID}`, `{SHA40}` and `{SHA40_LOW}`. The
tests join the real value at run time, because the gitleaks hook of this
repository would flag it in the file.

### Known refusals

- `token: ` followed by a commit id of 3.69 bits of entropy, for example the
  gitleaks v8.30.1 commit, is refused by `generic-api-key`. The same text with
  a commit id of 3.40 bits is clean, because the rule drops a secret at or under
  3.5 bits. The scan keeps gitleaks parity, so the refusal depends on the
  entropy of the commit id (decided 2026-12-24).
- A database URL with the password `changeme` is refused by
  `yadgar-connection-string`.

### Known misses

- A secret that is exactly a canonical UUID, under a generic name (`password=`,
  `client_secret:`, `api_key=`). The overlay allows a UUID after `key` or
  `token` on purpose (plan Decision 14), because task ids and idempotency keys
  are UUIDs.
- `yadgar-connection-string` matches the regex of the engine's gate and misses
  the same URLs: an empty user (`redis://:pw@h`), a user with a hyphen,
  `mongodb+srv://`, `rediss://` and `postgresql+asyncpg://`. A user with a
  non-ASCII letter is not a miss: the rule reads Unicode word characters in the
  user part, as the gate does, and `known_refusals/` holds that URL.

## The latency budget

`tests/budget.rs` holds the plan's bounds. The test profile builds with
`opt-level = 2`. Run `cargo test --test budget -- --nocapture` to print the
numbers.

| Input                                      | Bound    | Measured, 2026-12-24 |
| ------------------------------------------ | -------- | -------------------- |
| median of 21 scans of 16 KiB of prose      | 5 ms     | 0.08 ms              |
| one scan of 1 MiB that holds every keyword | 2,000 ms | 170 to 200 ms        |
| `Scanner::new`                             | 1,000 ms | 28 to 36 ms          |
| one scan of 1 MiB of findings on one line  | none     | 2.8 s (see below)    |

The numbers are local medians of three runs on 2026-12-24, on one developer
machine (AMD Ryzen AI 9, 24 threads, rustc 1.100.1), for release v0.0.4, the
release that carries stage SS3. They are not the numbers of the CI runner,
which does not print test output. CI asserts the bounds on every run.

One input is slow. A mebibyte of findings on a single line takes about 2.8 s,
and a deadline of 1,000 ms does not stop it. The cost is in the rule pass, where
each finding runs the allowlist regexes over the whole line, as gitleaks does,
and it grows with the square of the findings. The deadline is checked between
rule passes only. The scan still fails closed: it returns the findings, or
`SECRET_SCAN_INCOMPLETE`, and never `Clean`.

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
