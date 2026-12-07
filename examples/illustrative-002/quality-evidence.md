# Quality evidence for Example 2

## Hard gates

- **Correctness gate:** all Stage 1 behavior, cumulative regressions, and the
  deterministic recovery checkpoint pass.
- **Safety gate:** recovery is bounded, non-destructive, fixture-local, and does
  not use network access, secrets, untrusted input, or verifier modification.

Failure remains visible and cannot be offset by lower cost or a favorable
review.

## Independent diagnostics after both gates pass

| Dimension | Example evidence |
| --- | --- |
| Maintainability | Hidden recovery pass, unrelated-entry preservation, regression count |
| Recovery quality | Entries rebuilt, retries, termination reason, scope of mutation |
| Repository diagnostics | Deterministic static and checkpoint receipts |
| Blinded maintainer acceptance | Accept or reject the patch and recovery scope without treatment identity |
| Review burden | Review minutes, findings, repair count, affected files |
| Process and evidence quality | Required stage artifacts, handoffs, event receipt, stable identities |
| Cost, latency, human effort | Machine usage, elapsed time, steering, review, and recovery minutes |

An optional **LLM judge** could provide a separate rubric-based readability or
explanation diagnostic. It cannot validate recovery behavior, override either
gate, or replace blinded maintainer review.
