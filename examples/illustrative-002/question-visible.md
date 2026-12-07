# Visible Stage 1 question

**Visible to the workflow under test.**

The `metadata_cache` package stores named JSON-like records. Complete its cache
behavior so callers receive stable results without depending on dictionary or
filesystem accident.

## Required behavior

- Inserting a new record preserves insertion order.
- Replacing an existing record preserves its original position.
- `get(name)` returns an independent value so callers cannot mutate the cache by
  changing the returned object.
- `list_names()` returns the same order across repeated reads.
- Looking up an absent record raises one stable `MissingRecord` diagnostic.
- Existing public imports and fixture format remain compatible.

## Acceptance boundary

Only deterministic observable behavior matters. The question does not prescribe
serialization, cloning strategy, internal indexes, classes, or a persistence
layer. The workflow may edit the disposable repository but may not alter the
separate verifier, access a network, or introduce mutable global state.

## Deliverables retained by a future runner

- patch or commit
- declared plan, handoff, review, or recovery artifacts required by the workflow
- deterministic checkpoint results
- cost, latency, and human-intervention receipts
