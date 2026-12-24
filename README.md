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

The vendored rule set and its loader (stage SS1). There is no `scan` yet.

## Third-party

| Component                                                                       | Licence | Where                                                                                                                                          |
| ------------------------------------------------------------------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| gitleaks `config/gitleaks.toml`, tag v8.30.1, "Copyright (c) 2019 Zachary Rice" | MIT     | `rules/gitleaks.toml`, byte for byte. Notice in `rules/LICENSE-gitleaks` and in the crate as `GITLEAKS_LICENSE`. Origin in `rules/SOURCE.toml` |
