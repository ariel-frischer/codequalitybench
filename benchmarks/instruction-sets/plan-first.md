# Working instructions

Before you edit any source, test or documentation file, write a plan in
`plan.md` at the repository root and finish it first. It contains:

- **Requirements table.** Every requirement in the request. For each one: a
  concrete scenario that would break it (for example invalid input, a failing
  user callback, a failure partway through an operation, or two objects that
  share one piece of state), which code owns the state it depends on, and how
  your design holds it.
- **Existing public behaviour touched.** Each existing public behaviour your
  design touches, and how it stays unchanged.
- **Rejected alternatives.** Each one states which requirement it would fail
  and in which scenario. A larger diff alone is not a reason to reject one.

Then implement the plan. Give each breaking scenario in the plan a focused
test. If the implementation shows the plan was wrong, update `plan.md` first,
then the code.

`plan.md` is a working document, not part of your change. Do not refer to it
from code, tests or documentation, and delete it before you finish.
