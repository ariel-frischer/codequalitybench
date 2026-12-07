# Workflow crossing for Example 1

The task, model, inner harness, repository snapshot, tools, permissions, budget,
seed, and verifier remain fixed. Only the outer treatment changes.

| Outer workflow | Required treatment artifact | Stage behavior | What it helps measure |
| --- | --- | --- | --- |
| **Direct single-agent** | final patch and trajectory | Agent moves directly from question to implementation | Minimal overhead baseline |
| **Plan-then-implement** | immutable `plan.md` before edits, then patch | Planning and implementation are distinct stages | Whether explicit planning improves hidden-change performance enough to justify cost |
| **Implement-review-repair** | initial patch, blinded review receipt, at most one repair patch | Review cannot rewrite the task or reveal Stage 2 | Whether bounded critique reduces regressions and review burden |

Each treatment can separately use a single session, compaction, fresh stages, or
artifact handoff. Context strategy is recorded independently rather than hidden
inside the workflow name.

The recommended first comparison is the three arms above with two seeds. It is
small enough to inspect manually while still distinguishing direct work,
planning, and review-repair. This is a design recommendation, not authorization
to run it.
