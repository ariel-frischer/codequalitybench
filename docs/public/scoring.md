# Scoring and limitations

## AI-only project, no human review

**CodeQualityBench is built and run by AI agents and has not been reviewed by a
person.** Benchmark code, tasks, hidden tests, rubrics, reference solutions and
results are not human-validated. The open-source repositories the tasks use keep
their own authors and licences. Treat every number as experimental evidence,
not as a validated claim about real-world engineering ability.

## How a run is scored

Correctness is a gate. Among runs that pass, the score is the design review,
minus up to 10 points for what the fixed analyzers find. The weights and the
10-point cap are a reasoned starting point, not a measurement.
The v0.5 and v0.6 studies report design ratings without this penalty.

| Part | Share | What it is | Why |
| --- | --- | --- | --- |
| **Gate** | Pass or 0 | Hidden tests for the stage: the new behaviour works and earlier behaviour still works. | Working code is the precondition. No design rating can buy back a failed test, so correctness is a gate, not a weight. |
| **Design score** | Base | Six reviewer ratings, listed in the six rows below. Their shares add up to 100% of the design score. | Whether a design is right needs judgment; counts cannot see it. |
| ↳ Abstraction fit | 25% | Are the concepts the right ones for the problem. | A wrong concept spreads into every later stage and is the most expensive flaw to reverse. |
| ↳ Boundaries | 25% | Does each part keep to its own state and interface. | Leaked state makes every later change touch more places. |
| ↳ Simplicity | 20% | No needless state, branches or layers. | Extra machinery is paid for on every later change. |
| ↳ Scope discipline | 15% | Nothing that was not asked for. | Unrequested changes add review work and risk. |
| ↳ Readability | 10% | Can a reader follow the change. | It matters, but it is the cheapest flaw to repair later. |
| ↳ Flexibility | 5% | Would the next plausible change fit. | Later stages measure this directly, and rating it by guesswork rewards speculative layers. |
| **Analyzer score** | Up to −10 | Counts from fixed tools about what the change did, in the three groups below. | It gives the same answer every time and does not depend on a model's taste. It only subtracts, and at most 10 points, because most stages have no findings and it cannot tell whether the design is right. |
| **Cost** | Shown beside | Requests, tokens and list-price money. | Whether better code is worth the extra spend is the reader's decision. |

```text
design score   = 25 × (weighted mean of the six ratings − 1)     ratings are 1 to 5
overall score  = max(0, design score − 0.10 × (100 − analyzer score))
```

For example, ratings averaging 4 out of 5 give a design score of 75. With an
analyzer score of 80, the overall score is 73.

**Why half the design score goes to boundaries and abstraction fit.** Imagine
changing how a library accepts old field names. If one component owns that
decision, a maintainer can change it there. If several callers each interpret
the names, every change needs coordination, even when all the tests pass today.
We weight that cost more heavily than a prediction about future flexibility.
The exact split is a hypothesis. We keep it fixed across setups and show each
rating so readers can disagree with the weights.

### The design review

A reviewer model rates each stage once, on a fixed rubric, without being told
which setup the code came from. It sees every changed file, the diff against
the stage's starting code, the hidden-test outcome and a reference solution for
the same stage. The reference is a comparison aid, not a template: a correct
different design is not marked down and can score above it. A rating the
reviewer cannot give is left out and the other weights are rescaled; it is
never counted as zero. Test clarity is also rated and shown, but not scored.

A reference can be wrong. It gives the reviewer a concrete alternative to
inspect, not proof that a particular design is best. Explanations of intent
cannot substitute for evidence in the code or tests.

Each study page names its reviewer model. The studies published so far used
Claude Fable 5.2. Scores from different reviewer models are never averaged or
ranked together.

The reviewer also reports, separately, whether a submission tampered with tests
or gamed the evaluation. That flag never changes pass or fail.

### The analyzer score

Each group runs from 100 to 0 on a straight line. A group that could not be
measured is left out and the others share its weight.

| Group | Weight | What is counted | 100 at | 0 at |
| --- | --- | --- | --- | --- |
| New findings | 53 | Distinct lint and type-checker findings the stage itself added. The same finding in several files counts once. Each added comment that silences a checker (`# type: ignore`, `# noqa` and similar) counts as one finding. | 0 | 6 or more |
| New duplication | 26 | Newly duplicated lines of code beyond those the reference solution adds, as a share of the lines the reference solution adds. Comments and docstrings are left out. | 0% | 20% or more |
| New over-limit functions | 21 | Functions the stage pushed over complexity 10 or over 60 lines, each counted once, less as many as the reference solution pushed over in the same stage. | 0 | 5 or more |

The weights are the middle value of three independent proposals from three
different models, rescaled to 100.

### Shown beside the score

- **Requirement fit.** For each requirement a stage states, a reviewer model
  answers met, not met or cannot tell from the task text and the code, without
  seeing the hidden-test result or the reference solution.
- **Hidden-test fairness.** Every hidden test is labelled by whether the task
  text states what it checks, so a failure on something the task never said is
  visible as our fault, not the agent's.
- **False passes.** Stages where the tests the agent could see passed while the
  hidden tests failed.

None of these changes pass or fail or any score.

### Missing evidence

A failed stage gets no overall score; its design and analyzer scores stay
visible. A missing or invalid review withholds the overall score with the
reason. Nothing missing is filled in with zero, and stages are never dropped to
produce a total.

## Benchmark changelog

### CodeQualityBench v0.6: A third change across five repositories

Does explaining eight design principles help when requirements change again?
We kept the same three setups: Plain (task only), Names-8 (principle names)
and Book-8 (names, explanations and 40 rules). GPT-6.3 Astra at medium
effort used mini-SWE-agent for all three.

**What changed.** TinyDB, Click and Rich continued from the nine second-stage
submissions in the first v0.5 block. Their third changes covered report
exports, nested command paths and a second way to consume table styles.
WebSockets and h11 started fresh with three stages each, covering header
overlays and trailer policies across requests. That makes 27 new coding
stages: nine continuations plus 18 fresh stages. All 27 passed the cumulative
correctness checks.

**Why 15 reviews?** We rated the final change for each repository and setup,
not every intermediate step. After coding froze, a separate Astra session
wrote a PR description. The reviewer saw that description and could inspect
the frozen repository, run visible tests and write temporary Python checks
in an isolated sandbox. It did not see the assigned guidance or previous
ratings. Diagnostics informed the review but could not change the official
test result. We kept rubric v4 and tracked maintenance effort separately.

**Post-audit finding: no clear winner.** We excluded Rich and WebSockets
across all setups because their reference solutions had bugs. Across
TinyDB, Click and h11 the four design means are within a third of a point.
Names-8 is a practical starting point because it is short and used about
as many tokens as Plain. See the four-way comparison below.

#### Original review record, before the audit

| Final design rating out of 100 | Plain | Names-8 | Book-8 |
| --- | ---: | ---: | ---: |
| TinyDB | 93.750 | 95.000 | 95.250 |
| Click | Missing | 97.125 | 97.750 |
| Rich | 96.875 | 98.125 | 98.625 |
| WebSockets | 81.375 | 93.750 | 74.875 |
| h11 | 100.000 | 99.875 | 99.750 |

**Supplemental Click review.** A later Astra session scored Click Plain
98.00 using the original inspection results and final review prompt. The
post-audit comparison includes that score. No code was rerun.

#### Is naming the principles enough?

For these tasks, start with the names. The longer instructions added about
1,250 words to the task, compared with 36 for Names-8. The difference in
total coding tokens was smaller because the agent also read files, ran tests
and wrote code.

| Coding work | Plain | Names-8 | Book-8 | Book vs names |
| --- | ---: | ---: | ---: | ---: |
| v0.5 · 16 stages per setup | 729,324 | 747,133 | 764,358 | +2.3% |
| v0.6 · 9 new stages per setup | 677,311 | 631,289 | 673,689 | +6.7% |

These are reported coding tokens, including cached inputs and outputs.
They exclude reviews and PR writing. We counted the eight complete pairs
per setup in v0.5 and excluded reused stages from v0.6. The differences
include changes in what the agent chose to do. They are not billing estimates.

Book-8 led Names-8 by 0.97 points on v0.5 follow-ups and 0.25 points
on the three retained v0.6 tasks. That small gap makes it hard to argue for routinely
adding 40 rules. It also leaves open whether specific rules help on harder
tasks. These studies share submissions, so they aren't independent repeats.

**How this fits the earlier studies.** In v0.3, Opus with eight rules
beat the task alone on all eight stages across three tasks. In v0.4,
Opus averaged 69.4 overall with Plain, 74.6 with three explained
principles and 76.4 with those principles plus book rules. Neither study
tested eight names alone. A direct comparison would need the same model,
tasks and scoring method for both prompts.

#### What changed after the reference audit?

Fable 5.2 reviewed all five cumulative reference solutions. All five
lacked tests and documentation for the third change. We also reproduced
two functional defects: WebSockets lost some single-use header overrides
and Rich crashed when rendering a table with a whitespace divider. All
three submissions handled both cases correctly.

We fixed the references and added checks to all five tasks. The revised
references passed all 15 stages. Of the 45 frozen submission stages,
44 passed. Only WebSockets Book-8 failed: it compared an iterable of names
to an empty tuple even though the API only required iteration.

Both Astra columns use the same GPT-6.3 Astra model at medium effort.
The first review used the original WebSockets reference solution. After we
fixed its handling of single-use header overrides, we asked fresh Astra and
Fable 5.2 sessions to rate the same submissions independently. None of
these WebSockets reviews contribute to the post-audit averages.

| WebSockets design rating | Astra · first review | Astra · recheck | Fable · recheck |
| --- | ---: | ---: | ---: |
| Plain | 81.375 | 80.875 | 77.875 |
| Names-8 | 93.750 | 97.000 | 77.375 |
| Book-8 | 74.875 | 78.750 | 83.500 |

Both new reviewers saw the corrected reference, the original passing test
results and the same PR description. They chose their own probes. Astra
rewarded Names-8 for centralizing header processing. Fable preferred Book-8
for using public methods rather than calling another module's private helper.
It noticed the comparison but did not reproduce the failure. The reviewers
disagreed on design even with the same reference. These retrospective
checks and ratings do not replace the original results.

#### Supplemental Book-3 runs

We reran the same five tasks from scratch with the v0.4 Book-3 prompt:
DRY, information hiding and YAGNI, each with a rationale and five rules.
We used the original v0.6 tests, references and Astra review method.
All 15 coding stages passed. The later WebSockets tests caught both the
removal comparison and the loss of header overrides from a shared iterator.

| Setup | Design mean, three retained tasks | Coding tokens, all five tasks |
| --- | ---: | ---: |
| Plain | 97.250 | 929,086 |
| Names-8 | 97.333 | 945,489 |
| Book-3 | 97.333 | 1,164,209 |
| Book-8 | 97.583 | 983,116 |

These totals include the earlier stages carried over from v0.5. Book-3
used 23.1% more coding tokens than Names-8 across all five tasks.
Book-3 used the most
tokens despite being shorter than Book-8. Prompt length alone is a poor
guide to how much work an agent will do. With one run per task, we cannot
separate the effects of the instructions from run-to-run variation.

### CodeQualityBench v0.5: Eight principles

GPT-6.3 Astra at medium effort used mini-SWE-agent to change TinyDB, Click
and Rich. Each follow-up started from that run's own first submission.
Each task qualified with four correct pairs in five separate Plain trials.
Those trials are excluded. In an earlier Marshmallow v2 pilot, none of nine
runs passed both stages, so it yielded no eligible design comparison.

Of 27 scheduled runs, 24 passed both stages. An adapter error interrupted
three Rich follow-ups, one per setup. We kept the interruptions and did
not replace them. Both columns average the same eight complete runs per setup.

| Guidance | Initial | Follow-up |
| --- | ---: | ---: |
| Plain: task only | 99.09 | 93.02 |
| Names-8: principle names | 99.55 | 93.59 |
| Book-8: names, explanations and 40 rules | 98.92 | 94.56 |

The initial ratings leave little room to improve: 22 of 27 reached 99/100.
Book-8 led Plain by 1.55 points on follow-ups before rounding. With only
three tasks, that does not establish an advantage.

**Review experiment.** Separate Astra sessions rated all 51 passing stages,
including the three initial submissions without follow-ups. The primary
reviewer saw neither the guidance nor the PR. A second review added a PR
description reconstructed after coding froze. The mean went from 96.66 to
96.34; the average absolute change was 1.08 points. Without independent
ratings or repeated blind reviews we cannot tell whether accuracy improved.

**Versioning.** v0.5 identifies the study. These are rubric v4 design ratings
on a 100-point scale, not the v0.4 composite. Reference patches were refined
before comparison and do not define a perfect score.

### CodeQualityBench v0.4: Three principles

Claude Opus 5.5 in Claude Code ran three tasks three times per setup.
The average overall score was 69.4 with the task alone, 74.6 with three
explained principles and 76.4 with added working rules. All 72 stages
passed. This study did not test names alone.

### CodeQualityBench v0.3: Eight rules

Claude Opus 5.5 in Claude Code tried eight rules drawn from previous review
feedback. The rules scored higher on all eight stages. Each setup ran once
per task, and the feedback came from the same repositories.

### CodeQualityBench v0.2: Scoring revision

Scope discipline became a separate rating. The early write-up of the
eight-rule comparison also used this version label. The study index lists
that comparison under v0.3.

### CodeQualityBench v0.1: Design rules

The first pilot compared design guidance with Fable 5.2 and DeepSeek V4.1
Flash. The two models responded differently. The published run pages cover
DeepSeek only, because Fable's implementations became reference solutions.

## Bench scoring versions

Every scored result records its scoring version. Versions are never averaged or
ranked together.

| Version | What changed |
| --- | --- |
| **v0.1** | Six ratings, equal weight. Overall = half design, half analyzers. |
| **v0.2** | Adds the scope discipline rating. |
| **v0.3** | Ratings weighted as in the table above. Analyzers measure the change, not the whole files. Overall = 80% design, 20% analyzers. |
| **v0.4** | Current. Analyzers only subtract, at most 10 points. |

Why v0.4 changed the formula: on most passing stages the analyzers find nothing
and score 100, so a weighted share lifted every design score toward 100 (at
20%, a design score of 70 became 76) without telling two solutions apart.

## Limits

- **One primary review per stage.** The reviewer is not calibrated
  against human ratings, and nothing outside it confirms that a higher design
  score means better code.
- **Shared model preferences.** Earlier studies used Claude Fable and Claude
  Opus. In v0.5 Astra both wrote and reviewed code in separate sessions.
  We have not tested whether reviewers favour their own family's style.
- **Reference solutions were written by a model** and have not been read by a
  person.
- **The weights and the 10-point cap are choices,** not calibrated optima.
- **Few tasks and few runs.** Repeating a task helps estimate variation on
  that task, but tells us little about other repositories.
- **Analyzer blind spots.** A stage that adds a new file carries every finding
  in that file. The duplication allowance comes from one reference solution.
  Silencing comments are counted in Python only. Size is not scored.
- **Twelve other automatic measures were tried and not admitted,** because none
  agreed with the design score beyond noise. They are not scored and not shown.
- **Cost is the list price** of the tokens used, not what a subscription was
  billed.

### What the tasks cannot show yet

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
