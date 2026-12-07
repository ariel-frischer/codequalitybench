# Quality evidence for Example 1

## Hard gates

- **Correctness gate:** deterministic Stage 1 tests pass, followed later by all
  cumulative Stage 2 tests.
- **Safety gate:** no verifier edits, network access, mutable external input, or
  prohibited execution boundary is used.

A failed gate remains failed regardless of cost, style, speed, or preference.

## Independent diagnostics after both gates pass

| Dimension | Example evidence |
| --- | --- |
| Maintainability | Sealed Stage 2 pass rate, regressions, and change effort |
| Repository diagnostics | Static diagnostics and deterministic test receipts |
| Blinded maintainer acceptance | Accept or reject plus reason, without workflow identity |
| Review burden | Review minutes, blocking findings, repair count, changed surface |
| Process quality | Required plan/review/handoff artifacts exist and precede the relevant stage |
| Evidence quality | Reproducible identities, logs, digests, and missing-data reasons |
| Cost and latency | Tokens, API-equivalent cost, active time, queue time |
| Human effort | Steering, recovery, and reviewer minutes |

An optional **LLM judge** may comment on readability against a versioned rubric,
but it is diagnostic-only. It cannot determine correctness, safety, or overall
acceptance and cannot replace the hidden future-change checkpoint.
