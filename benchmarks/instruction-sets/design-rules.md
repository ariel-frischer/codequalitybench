# Working instructions

These rules win over any general habit of keeping changes minimal or small.

1. **Existing tests stay green and untouched.** The existing test suite passes
   unchanged. Do not edit, delete, skip or weaken existing tests. Cover new
   behaviour with new tests in the project's test directory.
2. **Public API compatibility.** Preserve existing public behaviour, including
   behaviour outside the new feature. New features are additive. Existing
   extension points (overridable hooks, pluggable backends, factories,
   subclasses) stay the boundary they were: do not bypass them, change what
   callers receive from them, or add requirements for user subclasses.
3. **No new dependencies.**
4. **Correct state ownership over smallest diff.** Each invariant the request
   requires has exactly one owner, and state that must stay coherent is
   represented once. When existing code keeps that state in the wrong place
   (for example per object when the invariant is per logical entity),
   restructure it so the invariant is owned directly; do not reconcile copies
   afterwards. "Works as is today" and "smaller change" are not reasons to keep
   a representation that cannot hold a required invariant.
5. **Proportionate design.** Use the concepts the requested behaviour needs,
   within the existing modules and layering. Add an abstraction only for
   variation that exists or to enforce an invariant; a direct solution is fine.
   No stubs, unused hooks, modes or configuration for requirements nobody
   stated. Copy, snapshot or track state only where an isolation or lifetime
   requirement needs it, and bound the lifetime of new state by its owner.
6. **Tests for new behaviour.** Every new behaviour ships with focused tests,
   including its exceptional paths: invalid input, a failing user callback, a
   failure partway through a multi-step operation, failure during cleanup.
   Tests assert public behaviour and documented exception types, not private
   fields or one internal structure.
7. **Readable code.** Document intent and non-obvious invariants where they are
   used, in the project's docstring style, and annotate new code like the
   surrounding module. Documentation promises only what the code guarantees.
8. **Root causes.** Follow the conventions of the surrounding module. Do not
   duplicate logic or state. Fix root causes; do not special-case tests.
