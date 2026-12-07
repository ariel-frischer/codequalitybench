# Scoring and limitations

## AI-only project, no human review

**CodeQualityBench is entirely AI-generated and has not undergone human review.**
The intent is AI automation of benchmark development, operation, and evaluation.
Benchmark code, authored tasks, rubrics, gold reference solutions, and results
are not human-validated. Upstream open-source repositories retain their own
third-party authorship and licenses. A gold reference is an AI-generated
comparison aid, not proof of optimality or independent human agreement.

Automated checks and AI review can miss errors and share biases. Treat these
results as experimental evidence, not a validated claim of real-world engineering
ability or a substitute for reviewing code before use. Automation does not waive
bounded-run authorization, isolation, or spending limits.

## Headline: correctness first

The headline result for every cell (one task revision, stage, model, effort,
provider and harness) is **correctness**: did the stage's behavioral checks for
the new requirement pass, and did the declared or cumulative regression checks
for prior behavior still pass? Reports, the repository leaderboard/browser rows
and saved JSON projections show this first, with counts such as
`Failed · behavioral passed 3/4 · regression passed 12/12` and, for aggregated
cells, `1/2 attempts passed`. This follows the constitution's adaptable-code
evidence rule: stage gate survival, new-change success and prior-behavior
preservation are the primary evidence.

## Diagnostics and the secondary quality composite

The reporting direction approved on **2026-09-12** requires an LLM judge for a
completed quality composite. Deterministic-only runs remain useful, but are
incomplete for this composite. Always expose all three values:

| Value | Meaning |
| --- | --- |
| **Deterministic (D), 0–100** | Diagnostic: versioned code-quality analyzers. From bench scoring v0.3 it scores what the change did (new findings, new duplication, new over-limit functions); before v0.3 it was four equal categories over the measured files (complexity, duplication, lint, types). It can saturate and is not proof of maintainability. Preserve raw checks, analyzer definitions, coverage, and limits. |
| **LLM judge (J), native 1–5** | Diagnostic: one judge sample per stage rates the rubric dimensions (the same rubric on every stage) using an evaluator gold solution and retained candidate evidence. From v0.3 J is a weighted mean of the rated dimensions; before, an equal-weight mean. Preserve per-dimension ratings, abstentions, rationale, evidence citations, and any integrity concern. |
| **Quality composite (F), 0–100** | Secondary: combination of D and the normalized judge score, computed only for cells that passed correctness with sufficient valid evidence. |

```text
J100 = 25 × (J − 1)
F = max(0, J100 − 0.10 × (100 − D))      (bench scoring v0.4)
F = 0.80 × J100 + 0.20 × D      (v0.3)
F = 0.50 × J100 + 0.50 × D      (v0.1 and v0.2)
```

For example, under v0.4, D = 80 and J = 4/5 give J100 = 75 and F = 73/100.
The mapping spans the native range: 1/5 maps to 0/100, 3/5 to 50/100 and 5/5 to
100/100. Projections registered before this mapping (display score v1/v2) stored
20 × J and remain verifiable on that scale. Native judge detail must remain
available when charts use the common 0–100 scale.

**Principles.** Correctness is a gate, not a score. Design counts most: whether
the code fits the problem and keeps clean boundaries outweighs style and tool
counts. Scores measure the change, not the repository it was made in. A
measurement that could not be taken is left out and said so, never counted as
zero.

**Why a capped penalty?** On most passing stages the analyzers find nothing
and score 100. A weighted share then lifts every design score toward 100 (at
20%, a design score of 70 became 76) and narrows real design differences
without telling two solutions apart. The analyzers only detect faults, so from
v0.4 (2026-12-06) they only subtract: clean analyzers leave the design score
as it is, and findings cost at most 10 points. Three models reviewed the
evidence from 27 runs independently and chose this form; 10 is a reporting
choice, not a calibrated optimum. Results saved under v0.3 keep F = 0.80 ×
J100 + 0.20 × D until they are scored again. Cost, latency, and token usage
remain separate, not hidden terms in F.

**Measures tested and not admitted.** A 2026-12-06 trial computed twelve
candidate automatic measures on 27 stored runs (72 stages): rework in the next
stage, spread of the change, branching of new code, new public names, comments
that silence a checker, unused new code, private reach-ins, and the verbosity
and erosion measures of SlopCodeBench's checker among them. One changed the
score: an added silencing comment now counts as a finding. None of the others
was admitted, because none agreed with the design score beyond noise and
independently of how much code was written. They are not scored and not
shown.

**Judge weights (v0.3).** Out of 100: abstraction fit 25, boundaries 25,
simplicity 20, scope discipline 15, readability 10, flexibility 5. Test clarity
is rated and shown but not scored. An abstained dimension is left out and the
remaining weights are rescaled.

**Analyzer groups (v0.3).** Each group is 0–100 on a straight line between the
value that earns 100 and the value that earns 0. A group that could not be
measured is left out and the others share its weight.

| Group | Weight | Measure | 100 at | 0 at |
| --- | --- | --- | --- | --- |
| New findings | 53 | Distinct lint and type findings the stage introduced: those new against the untouched repository, less those an earlier stage of the same run had already introduced. The same rule and message in several files counts once. A finding that only moved is not new; every finding in a file the submission added is. Without a repository comparison, the increase since the previous stage. Each comment the stage added that silences a checker (`# type: ignore`, `# noqa`, `# pylint: disable`, `# pyright: ignore`, `# mypy: ignore`, `# nosec`) counts as one more finding. | 0 | 6 or more |
| New duplication | 26 | Duplicated lines the stage added, net of duplicated lines it removed, beyond those the reference solution added for the same stage, as a share of the lines of code the reference solution added (in Python, comments, docstrings and blank lines are left out of both). A submission with no duplicated code at all earns 100. | 0% | 20% or more |
| New over-limit functions | 21 | Functions the stage pushed over cyclomatic complexity 10 or over 60 lines in the files it changed, each function counted once, less those an earlier stage already pushed over, and less the number the reference solution itself pushed over in the same stage. A function that was over the same limit in the untouched repository does not count; one that was over the length limit and is pushed over the complexity limit does. | 0 | 5 or more |

The groups were revised twice on 2026-12-06. The first revision (display
rubric `static-quality-display-v3`) replaced measures of the whole touched
files with measures of the change: before it, duplication compared shares of
the candidate's own added lines, which charged short solutions for
duplicating fewer lines than the reference; over-limit functions counted
every function in the touched files, old ones included; each finding counted
once per file with zero at 3; and a size group (20) compared added lines with
the reference but never varied.

The second revision (`static-quality-display-v4`) followed a test of twelve
candidate measures against the reviewer's design scores on 27 stored runs.
It fixed the over-limit group, which compared the larger of two totals
(functions over the complexity limit, functions over the length limit) and
so could not see a new over-complex function in a project with many long
ones; it now compares function by function. It counts silencing comments as
findings. The weights moved from 40 / 40 / 20 to 53 / 26 / 21: the median of
three independent proposals, rescaled to 100, made after revised reference
solutions left the duplication group marking down 5 of 72 stages. No new
measure was admitted: branching beyond the reference and new state on
existing classes agreed with design scores only on the runs they were
searched on, so they wait for fresh runs. Stored runs are re-scored offline
from their retained submissions.

Known limits of the v0.3 analyzers:

- A stage that adds a source file carries every finding in that file, since
  the untouched repository has nothing to compare it with.
- The duplication allowance comes from one reference solution. In a
  repository that keeps parallel implementations (for example sync and async
  twins) a different valid design may repeat more or less than it does. With
  a small reference solution, a few duplicated lines are a large share.
- In Python, comments, docstrings and blank lines are left out of duplicated
  lines and of function length. Go and TypeScript still count them.
- Silencing comments are counted in Python sources only.
- The Python lint check takes its line length and ignored rules from the
  Ruff settings of the untouched repository (`.ruff.toml`, `ruff.toml` or
  `pyproject.toml`), never from the submission, so a run cannot silence it.
  The rule families stay pinned to pycodestyle errors and Pyflakes, and
  per-file ignores are not read. The type check keeps the benchmark's pinned
  settings: repository mypy plugins would run repository code, and strictness
  flags usually live in a task runner, not in a settings file.
- A function that was already over a limit and grew further past that same
  limit is not counted. A function renamed or moved to another file while over
  a limit counts as new.
- Size is no longer scored: nothing rewards or penalises a longer or shorter
  solution.

### Bench scoring versions

Every judged result belongs to one bench scoring version, shown beside its
judge score on reports and the results chart.

| Version | Judge dimensions | Applies to |
| --- | --- | --- |
| **v0.1** | readability, simplicity, boundaries, abstraction fit, test clarity, flexibility; equal weight; F = 50/50 | Saved reviews made with the six-dimension rubric, including saved result files that carry no version. |
| **v0.2** | the six above plus **scope discipline**; equal weight; F = 50/50 | Saved results of seven-dimension reviews scored before v0.3. |
| **v0.3** | the seven, weighted as above (test clarity unscored); change-based analyzers; F = 80% J100 + 20% D | Saved results scored between 2026-12-05 and 2026-12-06. |
| **v0.4** | as v0.3, except F = J100 minus a tenth of the analyzer shortfall | Every run scored from now on whose review rated scope discipline, and every run without a review. |

Scope discipline rates whether each change in a stage's diff is needed by the
requirements disclosed for that stage. Features, options, public names,
rewrites and files nobody asked for lower it. Tests and documentation for the
requested change, and edits to callers the change reaches, never do. A small
diff is not better in itself: the rating follows whether changes were
requested, not how many lines they take.

A result scored as v0.3 or v0.4 records its version. A saved result without
one is read from the dimensions its review rated (v0.1 or v0.2), so no saved
result needs rewriting. J and F mean something different in each version, so
versions are never averaged or ranked together: a row or repeated cell that
mixes versions withholds its judge score and quality composite, exactly as it
does for mixed judge models. Correctness is unaffected. A v0.1 run moves up
only by being reviewed again; a v0.2 or v0.3 run moves to v0.4 by being scored
again from its retained submission and review, with no new agent or reviewer
call.

### Requirement fit

Hidden tests answer "does it work on the cases we wrote". Requirement fit
answers "did it do what the task said". For tasks that carry a reviewed
requirement list, each stated requirement of a stage becomes one yes/no
question. A reviewer model answers it once from the task text, the changed
files and the stage diff, without seeing the hidden-test result or the
reference solution, and cites the code it relied on. The answer is **met**,
**not met** or **cannot tell**. (Earlier runs asked three times and took the
majority; the three answers never differed.)

A stage's fit is **met** only when every requirement is met, **not met** as
soon as one is not, and **cannot tell** otherwise. Reports show it beside the
hidden-test result with the per-requirement table. Where hidden tests also
decide a requirement, both readings are shown and a difference is flagged for
a person to look at, never resolved automatically.

Requirement fit never changes pass/fail, J, D or the quality composite, and a
task without a requirement list simply has none. Its reviewer calls count
against the same spending cap as the judge.

### Hidden-test fairness

This label grades our tasks and hidden tests, not the agent. Every hidden test
of a task with a requirement list carries one of three labels, fixed per task
before any result is seen:

- **Stated**: a sentence of the task text says what the test checks. The
  report cites that sentence.
- **Implied**: the test checks behaviour the upstream code already had and the
  task text does not name.
- **Not determined**: the task text does not decide the outcome the test
  asserts.

A report shows the label beside every failed hidden test, and how many of a
stage's failures rest on something the task text does not state. A failure is
also flagged when it is a missing name or a wrong call signature that the task
text never mentions. A high share of implied and not-determined tests means
the task is vague, so a failure there says less about the agent. Labels never
change pass/fail, J, D or the quality composite; changing a task or a hidden
test because of a label is a separate, reviewed decision.

## Judge evidence and missingness

Each stage is judged once against a versioned rubric plus an evaluator gold
solution bound to the same task and stage as the candidate. The judge sees the
full content of every changed code file, including the candidate's tests, a diff
against the stage's starting tree, the stage's deterministic outcome (per-check
counts, failing test identities, and evaluator-restored protected test paths),
and the gold patch with the resulting source files. Changelogs, docs and the
reference's tests are shown through the diffs only. Gold is a comparison anchor, not a
template; a correct alternative design is not penalized and may rate above gold.
Test tampering or evaluation gaming is reported as a separate, cited integrity
concern (none, suspected or evident) that never changes correctness. Gold and
evaluator-only tests stay outside producer-visible inputs. Retain judge
model/version and settings, rubric and gold identities/digests, candidate-source
bindings, dimension ratings, rationale, citations, and rated coverage.

The default judge is GPT-6.2 Astra (`gpt-6.2-astra`). Judge scores are
comparable only under the same judge model: results judged by different models
are labelled and grouped separately, and a row or repeated cell spanning two
judge models withholds its judge score and F with the reason
`judge-models-differ`, while correctness and D stay visible. Earlier GPT-6
Astra judgments keep their recorded model and are not rescored.

Next to the integrity flag, reports show a deterministic **false-pass** count.
When a stage is graded, the regression command also runs once more over the
submission exactly as the producer left it, including any tests it edited. The
result goes to `grading/visible.json` and `visible.log`, beside the grade and
outside `grading.json`. A false pass is a stage whose producer-visible tests
passed this way while its hidden new-behavior or protected regression checks
failed. Each chart cell and report row shows `k/n`: k false passes out of the
n graded stages that have a visible-test record. Runs that are not scored (for
example, stopped by an execution limit) are not counted. When no stage has a
record, the cell shows `—`, not `0/0`. The count is report-only: it never changes
correctness, the quality composite or eligibility. It also does not read the
agent's final message for completion claims. Earlier saved runs can be regraded
for this record with `repository_grading.record_visible_check`, which reads the
retained archive and leaves `grading.json` and every digest bound to it unchanged.

A completed judge response may include explicit, rubric-permitted abstentions.
Do not count abstentions as zero or silently present partial coverage as full
coverage. Show the contributing dimensions and require the declared common
coverage for comparisons and an **All stages** summary. Ratings are valid only
as tenths from 1.0 to 5.0. A missing judge response is **not assessed**; a
present but invalid rating (for example 3.14, 6 or a non-number) makes J
**invalid**. Either withholds F with its reason. Never substitute D alone, fill a
missing judge score with zero, or drop missing stages to manufacture an overall
result.

Correctness and safety remain deterministic hard gates. Failed outcomes remain
failed and quality-composite-ineligible: F is withheld with the reason
`Correctness failed`, while D and J stay visible as diagnostics of the failing
code. Missing gate evidence is not a pass. Older registrations stored a
failure-zero penalty in place of D and F; displays read it unchanged but label it
as not measured rather than as a score.

## Multiple attempts

Runs usually use one attempt per cell (n=1). When a cell has several attempts,
it is shown as the pass rate with the attempt count, the mean of D and J over
its attempts, and the mean of F over eligible passing attempts only. Attempts are
combined only when they share an immutable task revision and the same stage,
model, effort, provider and harness; attempts without a task revision or stage
identity stay separate. Task revisions, profiles and harnesses are never mixed.

## Execution and correctness outcomes

Public runs record two separate outcomes. `execution_outcome` (`completed`,
`limits_exceeded`, `error`, `interrupted`) describes whether the bounded run
finished within its limits. `correctness_outcome` (`pass`, `fail`, `not_graded`)
comes only from the retained-source repository grader bound to the retained
source digest. Neither is inferred from the other. A run that exceeded its limits
while its retained source passes is shown as **correct, over budget**. It stays a
correctness pass with a separate execution qualification; budget adherence and
cost remain reported beside it, not folded into D or F. `not_graded` is missing
gate evidence, never a pass or a zero, and always carries a reason.

A two-stage lifecycle run (`cqb run --stages all`) keeps both outcomes per stage.
Stage 2 is graded cumulatively: its regression side includes the stage-1
behavioral verifier, so the recorded cumulative regression count shows whether
stage-2 changes broke stage-1 behavior. Limits and usage are per stage, with a
separate total. A stage-1 correctness failure does not skip stage 2; a stage-1
execution failure does, and the skipped stage is shown as skipped, never as a
fail or a pass.

## Reports, collections, and charts

Use a **Stage scores** or **Grading summary** table with one row per stage and an
**All stages** row. Lead with the correctness column, then keep deterministic,
LLM judge, and quality composite columns visible, with a separate **LLM judge
details** section for rubric dimensions and rationale. Charts comparing the
components should use the same 0–100 scale with clearly labeled Deterministic,
LLM judge (normalized), and Quality composite series. Missing values stay
missing, not zero-height bars. Preserve gate status and coverage beside the
chart, with a table alternative that does not depend on color or JavaScript.

The current retained collection is made up of **proof-of-concept microbenchmarks**.
Show it as a separate microbenchmark collection, not a repository-benchmark
leaderboard. Repository tasks are the main benchmark direction, but task
availability is not evidence of completed or judged repository runs. Never mix
invented-task scores into repository counts or rankings. Illustrative homepage
charts are not measurements from retained runs.

## What the tasks cannot show yet

The current tasks are small feature additions in well-kept Python libraries,
and their later stages are small follow-ups to the agent's own new code. That
is one slice of real work. It leaves out bug fixes, refactors, core changes,
messy code and other languages, and it has no later stage that cuts across the
first design.

One consequence: these tasks cannot tell whether better design pays off later.
In the v0.4 study (27 runs, Claude Opus 5.5) a better-designed first stage made
the later stages neither cheaper nor dearer. Each cell is the stage 1 design
score, then the cost of all later stages, average of three runs:

| Task | Later stages | Plain | Principles | Book rules |
| --- | ---: | --- | --- | --- |
| Boltons | 1 | 87, then $0.20 | 83, then $0.18 | 79, then $0.17 |
| TinyDB | 3 | 53, then $1.21 | 72, then $1.13 | 71, then $1.22 |
| WebSockets | 1 | 64, then $0.80 | 71, then $0.76 | 70, then $0.70 |

Within a task, the stage 1 design score and later cost are unrelated
(correlation 0.01), and every later stage passed its hidden tests whatever came
before. Read this as a limit of the tasks, not as a finding about software: a
small add-on fits onto almost any earlier design. Only TinyDB, with four
stages, shows design carrying forward into the design score of later stages
(correlation 0.76).

A task that could test it needs a later change that really happens in such a
project, is fixed before any agent runs, cuts across the first design, and
still lets several reasonable designs through.

## Implementation boundary

Existing compact benchmark reports support a correctness headline plus separate
deterministic, native judge, and normalized quality composite scores. Their
formula, scoring version, rated coverage and missingness remain visible; saved
receipts and inputs are never rescored in place. The canonical Core evidence vector
remains separate from this report projection. Optional-judge language in
earlier Core-only study contracts does not mean a deterministic-only result has
a completed quality composite.

The local browser's **`/benchmarks#microbenchmarks`** view adds a measured
correctness-and-diagnostics table and chart from explicit saved-input
registration. The homepage charts tasks passed on the three current repository
tasks, using the latest run per model and effort, and lists earlier passed runs
separately under Earlier runs. Legacy registrations without a summary stay
unavailable until refreshed from those inputs. The standalone historical
leaderboard/export remains separate and is not a measured view.

This documentation does not implement or authorize new judge calls, establish
that every retained grade used gold references, rescore historical artifacts, or
publish a comparative leaderboard.
