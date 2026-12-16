# Instruction sets

An instruction set is one Markdown file in this directory. A lifecycle run that
names it with `ffb run --instruction-set NAME` places the file's bytes, then a
blank line, before the task prompt of every stage. Nothing else about the run
changes, so two runs that differ only in instruction set measure what the
instructions did.

Rules for a set:

- File name `NAME.md`, where `NAME` is a lowercase slug of letters, digits and
  hyphens. The name is the set's id.
- UTF-8 text, not empty, at most 16 KiB, a regular file (no symlinks).
- The set's identity is the SHA-256 digest of its bytes. Editing a file makes a
  new treatment; give a changed set a new name rather than editing one that
  retained runs already cite.
- Write only general working instructions. Never mention a task, its hidden
  later stages, its tests or its expected solution.

The run record keeps the set's id, digest and delivery (`task-prompt-prefix`).
`task_prompt_digest` still names the task prompt alone, and the judge is given
the task prompt without the instruction set.

`ffb pairs RUN_DIR...` lists retained lifecycle runs that share task, model,
provider, effort and limits and differ only in instruction set. A run without
`--instruction-set` is the baseline arm.

## Sets

| Name | Purpose |
| --- | --- |
| `minimal-diff` | Starter set: small, focused changes that follow existing code. |
| `design-for-change` | Starter set: structure the change so later requirements fit. |
| `plan-first` | Write a plan (requirements, breaking scenarios, rejected alternatives) before any code. |
| `design-rules` | Design rules from the reference-solution method study, without the judge's rubric. |
| `design-rules-2` | Eight short, diff-checkable rules drawn from the reviewer's recurring complaints in the DeepSeek batch. |
| `only-what-was-asked` | Scope rule alone: change nothing and add nothing the request does not need. |
| `principles` | Three general design principles, each stated with its own exception: single source of truth (DRY), information hiding, YAGNI. |
| `principles-why` | The same three principles as `principles`, named (DRY, information hiding, YAGNI) and each with the reason behind it. |
| `principles-book-rules` | The three principles with their reasons, each followed by five working rules taken from published authors (Hunt and Thomas, Fowler, Metz, Abramov, Parnas, Bloch, Ousterhout). |
| `principles-names-8` | Eight principle names only, in the same order as Book-8. |
| `principles-book-rules-8` | The same eight principles, each with its rationale and five concrete rules. |

The first two are short starters written to exercise the mechanism. None is
calibrated, and no run has compared them yet.
