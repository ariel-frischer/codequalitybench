# Visible Stage 1 question

**Visible to the workflow under test.**

The `layered_config` package currently reads values only from a defaults map.
Add explicit per-call overrides without changing the existing defaults
behavior.

## Required behavior

- `resolve(key)` returns the configured default when it exists.
- `resolve(key, explicit=...)` returns the explicit value, including falsey
  values such as `0`, `false`, or an empty string.
- Looking up an unknown key raises one stable `MissingSetting` diagnostic whose
  public message includes only the requested key.
- Repeated resolution from the same immutable inputs returns the same result.
- Existing public imports continue to work.

## Acceptance boundary

The change is accepted only through deterministic observable behavior. The
question does not prescribe classes, caching, parsing strategy, file layout, or
an internal abstraction. The workflow may inspect and edit the disposable
repository, but it may not modify verifier files or reach a network service.

## Deliverables retained by a future runner

- repository patch or commit
- declared workflow artifacts, such as a plan or review, when the treatment
  requires them
- deterministic checkpoint result
- machine cost, latency, and human-intervention receipts
