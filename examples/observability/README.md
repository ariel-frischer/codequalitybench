# Offline observability fixtures

This tree contains invented, trusted, static evidence used only by deterministic
offline validators, reducers, aggregation tests, compatibility tests, and report
examples. Nothing here is a benchmark submission, candidate design, runnable
workload, provider payload, credential, or authorization to execute a study.

## Fixture roots

| Root | Purpose |
| --- | --- |
| `smoke/` | Minimal valid evidence for the versioned Smoke observability profile. |
| `core/` | Valid matched lifecycle evidence for the Core observability profile. |
| `full/` | Valid complete evidence for the Full observability profile, including optional diagnostics where declared. |
| `invalid/` | Deliberately malformed or policy-rejected evidence used by negative validation tests. |
| `pilot-adapter/` | Untouched invented legacy-style inputs and expected adapter views for offline compatibility tests. |

Smoke, Core, and Full describe evidence completeness only. They do not describe
benchmark quality, scoring eligibility, acceptance, or execution authorization.
Invalid fixtures remain inert data and must never be executed to demonstrate a
failure. Pilot-adapter fixtures must preserve source bytes and expose conversions
only through explicit versioned adapter records.

## Safety and discovery boundary

- Fixture content must be data or documentation with no secrets, executable
  benchmark submissions, network references requiring retrieval, or host paths.
- Raw evidence remains separate from derived receipts and rendered reports.
- Each fixture identity is immutable. Meaningful changes create a new fixture or
  fixture version rather than silently rewriting an accepted identity.
- These roots intentionally live under `examples/observability/`, not
  `candidates/`, and must not contain `candidate.json`. Candidate discovery is
  limited to the six scoped packages under `candidates/`; the two private-pilot
  task fixtures are separate and are not observability candidates.
- Tests and validators may read these trusted repository files but must not invoke
  models, agents, judges, containers, providers, networks, credentials, or
  untrusted code.

The marker files keep the five roots present in version control. Derived metric
receipts and their request fixtures belong under `core/receipts/` and remain
invented, inert, and separately traceable to raw evidence.
