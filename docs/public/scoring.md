# Scoring and limitations

## AI-only project, no human review

**CodeQualityBench is built and run by AI agents and has not been reviewed by a
person.** Benchmark code, tasks, hidden tests, rubrics, reference solutions and
results are not human-validated. The open-source repositories the tasks use keep
their own authors and licences. Treat every number as experimental evidence,
not as a validated claim about real-world engineering ability.

## How a run is scored

**Adjusted overall** answers “How often did the setup deliver working code, and how good was it?” A failed required test or an agent running out of its allotted budget gives the entire run zero. Infrastructure interruptions are excluded from both the score and the pass denominator. We average eligible attempts within each repository, then give each repository equal weight. Five repeats on one repository cannot outweigh a single run on another.

- **Design** is the reviewer's rating before the penalty. Later tables keep the original study measurements and denominators.
- **Overall** for a passing run combines design with automatic checks. In v0.5 we average both design ratings. In v0.6 only the final change was rated. In both, we average analyzer scores across all stages before applying the penalty to the run. The original design ratings did not change.
- **v0.7:** As in v0.6, only the third change gets a design rating. We average all three analyzer scores. Compare Plain and Ponytail within each model and harness. Paired usage comparisons include only repeats where both setups passed on the same repository.
- **Historical coverage:** v0.3 and v0.4 use the existing capped scores averaged across stages. The v0.1 pilot shows only the public DeepSeek runs with its original unweighted design ratings and no analyzer penalty. Compare setups within one study.

**Scoring by study:** v0.6 · v0.5 · v0.4 · v0.3 · v0.2 · v0.1

Among runs that pass, the overall score is the design review,
minus up to 10 points for what the fixed analyzers find. The weights and the
10-point cap are a reasoned starting point, not a measurement.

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

A failed stage has no quality rating in the adjusted calculation. Its run still counts as zero. A missing review on a passing run is different: it withholds the total rather than creating a zero. Older stage counts remain visible even when a stronger test changed the final outcome.

## Bench scoring versions

A study version identifies the experiment. A scoring version identifies
the formula. A historical run can show a later recalculation, so check
the note on the run before comparing scores. The [changelog](history.md)
explains each version's formula and any corrections.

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

### API cost estimates

Both estimates price the same coding requests in USD. **No cache** prices
all input at the regular rate. **With cache** uses the recorded mix of
regular input, cache reads and cache writes, including write premiums.
Both include output once. Neither includes PR writing or reviews.

**Cache hit rate** is cached input divided by all input across the
requests, not the percentage of requests with a hit. A partial subtotal
counts only stages with usage records. Missing usage is not zero cost.

We use historical list rates, not live quotes or subscription bills.
For example, Astra 6.3 cost $8 per million regular input tokens, $0.40
per million cached reads and $40 per million output tokens. Opus 5.5
cache writes varied by duration. DeepSeek rates varied by run.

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
