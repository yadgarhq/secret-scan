# yadgar-secret-scan

The shared synchronous secret scanner.

Every yadgar module that must refuse text carrying a secret before it stores
or forwards that text uses this crate. It gives each module one rule set and
one scan, so that no module writes its own secret check (ADR-1672, ADR-1702).

This repository holds only its scaffold today. The plan is
[`plans/the-secret-scan-crate.md`](https://github.com/yadgarhq/docs/blob/main/plans/the-secret-scan-crate.md)
in `yadgarhq/docs`. Decisions are recorded in `yadgarhq/docs`.

Consumers pin a release tag:

```toml
yadgar-secret-scan = { git = "https://github.com/yadgarhq/secret-scan.git", tag = "vX.Y.Z" }
```
