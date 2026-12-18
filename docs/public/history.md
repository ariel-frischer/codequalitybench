# Benchmark history

## v0.7: Plain vs Ponytail

Does asking an agent to make the smallest sufficient change save work without losing correctness? We compared the task alone with the same task prefixed by the complete Ponytail skill. Astra 6.3 and Opus 5.5 each attempted three changes on five repositories, three times per setup.

**Scoring:** A separate Astra reviewer rated the final change without the setup label. We applied the capped analyzer penalty across all three stages. Failed tests and stage limits score zero. Three controller interruptions are excluded. Each repository counts equally.

### Results across 60 attempts

Of 60 attempts, 41 passed, 10 failed tests, six hit stage limits and three were interrupted. Two Ponytail failures on WebSockets left Plain ahead for Astra. Opus hit six stage limits with Plain and none with Ponytail. Only five Opus pairs passed both ways, so the measured savings on those pairs have limited coverage.

## v0.6: Eight Names or Forty Rules?

In v0.5, 22 of 27 first changes scored at least 99. Would a third request expose design decisions that looked fine at first? We extended three tasks, added two repositories and let reviewers test their suspicions.

**Scoring:** One blind Astra design rating for the final change, minus up to 10 points for automatic checks across all three changes. Failed runs count as zero. All five repositories count equally.

### 2026-12-18: Adjusted overall

We measured the stored submissions without asking for new reviews. Plain scored 95.72 and Names-8 scored 95.02. Both passed nine of nine. Book-3 had the second-highest design rating among passing submissions, but it failed three WebSockets attempts. Book-8 failed two, putting it ahead of Book-3 overall, 86.19 to 84.28. The difference comes from one repository. The separate Plain Low follow-up scored 88.12 with 14 of 15 passing.

### Plain at Low effort

We ran the task-only prompt three more times per repository at Low coding
effort. The reviewer stayed at Medium. Low passed 14 of 15 runs. One
WebSockets submission failed the third change and received no design rating.
For Rich’s second run, the reviewer returned its first inspection plan twice
in one response. We used one identical copy to continue the review.

Against four earlier Medium runs and the four Medium WebSockets repeats,
Low used 49% fewer coding tokens and took 30% less coding time. Design
averaged 94.77 versus 96.81 among passing runs, weighting repositories
equally. Using the original WebSockets run instead of the repeats gives
Medium 93.83 for design. Adjusted overall favors Medium either way:
96.32 with the repeats or 93.33 with the original, versus 88.12 for Low.
The headline Medium score of 95.72 includes all five WebSockets attempts.
The comparison is exploratory and separate from the four
prompt setups below.

### What changed in the experiment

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

**Why 15 initial reviews?** We rated only the final change for each of
five repositories and three initial setups. We kept rubric v4 and tracked
maintenance effort separately.

### Why every review now includes PR.md

In v0.5 we tested whether a pull request description changed the rating.
In v0.6 we included `PR.md` in every design review to make the process
more like reviewing a pull request. It gives the reviewer a summary of
the intended change and specific claims to check against the code.
We chose it for that context. The earlier experiment did not establish
that it made ratings more accurate.

After coding froze, a separate Astra session wrote `PR.md`. Reviewers
treated it as unverified context. The corrected-reference reviews reused
the same descriptions and code.

### Why we switched to agentic review

In v0.5 we chose what to put in front of the reviewer and asked for a
score in one pass. If the diff raised a question, the reviewer had no
way to follow up. Adding more code to the prompt still meant guessing
which files would matter.

In v0.6 each reviewer gets its own session with the frozen repository.
It starts with the diff, chooses which files to read and follows calls
into other parts of the code. It can run visible tests or write a small
Python check to see whether a suspected bug actually occurs. It gets
the results back and can investigate further before giving a score.

We tried both approaches on the two largest completed follow-up changes
from each of the three v0.5 repositories. Both reviews had the same PR
description. Across those six changes, Astra used **53% fewer review
tokens** with tools: 176,937 versus 376,122. In two TinyDB submissions,
a custom iterator reproduced an ordering difference that a fixed review
had already flagged as a risk.

We switched because reviewers could test a suspicion and used fewer
tokens in this pilot. We did not establish that their ratings were more
accurate. We selected large changes and changed the tools, repository
context and review process together.

The reviewer worked in an isolated sandbox without seeing the assigned
guidance or previous ratings. Its checks informed the design rating but
could not change the official test result.

Because we changed both the review process and the number of coding
stages, we cannot attribute a score difference to the third request alone.

### WebSockets replication: the lead reversed

We picked WebSockets after seeing the largest gap. On the original code,
Names-8 scored 97.000 and Plain 80.875. In four fresh runs per setup,
Plain averaged 95.81 and Names-8 averaged 83.34. Both passed all four times.
The original lead did not hold up.

We varied the order of the four setups across rounds. Each run started
from the same source and used the original three prompts, Astra 6.3 at
medium effort, mini-SWE-agent and the strengthened tests. Each passing
final change received a fresh PR-assisted review against the corrected
reference. Of 48 stages, 45 passed. Two Book-3 runs lost overrides when
layers shared a cursor. One Book-8 run assumed the names to remove
supported comparison. All three failed at the last stage.

### Updated mean with reruns

The [WebSockets repeats](https://codequalitybench.pages.dev/studies/5#websockets-repeats)
are shown separately and included in a new five-repository mean.
We average passing WebSockets ratings first, then give each repository
20% of the design mean. The two original book submissions failed the
stronger tests, so their ratings count only in the historical table.
Token totals include all attempts, even failures.

| Including reruns | Plain | Names-8 | Book-3 | Book-8 |
| --- | ---: | ---: | ---: | ---: |
| WebSockets passed | 5/5 | 5/5 | 2/5 | 3/5 |
| Adjusted overall | 95.72 | 95.02 | 84.28 | 86.19 |
| Passing design mean | 96.215 | 95.240 | 95.963 | 93.367 |

We chose this task after seeing the results. Repeating the other four
would help distinguish a stable difference from ordinary run-to-run noise.

### How to read the results

**Before the repeats, Names-8 scored highest.** It led Plain by 3.60 points
on average. Without WebSockets that gap was 0.47 points.

We temporarily left out Rich and WebSockets after finding bugs in our
reference solutions. We restored both after checking the frozen code and
PR descriptions and obtaining corrected-reference Astra reviews for all
eight submissions. No coding runs were repeated.

| Post-audit design | Plain | Names-8 | Book-3 | Book-8 |
| --- | ---: | ---: | ---: | ---: |
| Rich | 96.500 | 98.125 | 98.000 | 98.125 |
| WebSockets | 80.875 | 97.000 | 73.500 | 78.750 |
| Mean across all five | 93.825 | 97.425 | 92.700 | 93.925 |

### Original review record, before the audit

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

### Is naming the principles enough?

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

Book-8 led Names-8 by 0.97 points on v0.5 follow-ups but trailed by
3.50 on the five v0.6 tasks. Without WebSockets Book-8 led by 0.19.
That sensitivity makes it hard to argue for routinely
adding 40 rules. It also leaves open whether specific rules help on harder
tasks. These studies share submissions, so they aren't independent repeats.

**How this fits the earlier studies.** In v0.3, Opus with eight rules
beat the task alone on all eight stages across three tasks. In v0.4,
Opus averaged 69.4 overall with Plain, 74.6 with three explained
principles and 76.4 with those principles plus book rules. Neither study
tested eight names alone. A direct comparison would need the same model,
tasks and scoring method for both prompts.

### What changed after the reference audit?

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
Fable 5.2 sessions to rate the same submissions independently. Only the
Astra rechecks contribute to the post-audit WebSockets scores. We later
added the Astra review of Book-3, which Fable did not rate.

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
disagreed on design even with the same reference. The original ratings
remain in the audit record. The later tests did not change the original gates.

### Supplemental Book-3 runs

We reran the same five tasks from scratch with the v0.4 Book-3 prompt:
DRY, information hiding and YAGNI, each with a rationale and five rules.
We used the original v0.6 tests, references and Astra review method.
All 15 coding stages passed. The later WebSockets tests caught both the
removal comparison and the loss of header overrides from a shared iterator.

| Setup | Design mean, all five tasks | Coding tokens, all five tasks |
| --- | ---: | ---: |
| Plain | 93.825 | 929,086 |
| Names-8 | 97.425 | 945,489 |
| Book-3 | 92.700 | 1,164,209 |
| Book-8 | 93.925 | 983,116 |

These totals include the earlier stages carried over from v0.5. Book-3
used 23.1% more coding tokens than Names-8 across all five tasks.
Book-3 used the most
tokens despite being shorter than Book-8. Prompt length alone is a poor
guide to how much work an agent will do. With one run per task, we cannot
separate the effects of the instructions from run-to-run variation.

## v0.5: Eight principles

The longer rulebook in v0.4 had no clear advantage. Could the names alone remind an agent what to look for? We switched to Astra 6.3, tested eight principles, and compared reviews with and without a PR description.

**Scoring:** The adjusted total uses both blind ratings and both analyzer scores. Original tables show design alone for each change. PR-assisted reviews never enter either score.

### 2026-12-18: Adjusted overall

All 24 completed attempts passed. Three Rich adapter interruptions are excluded. Giving each repository equal weight and applying the capped penalty puts Names-8 at 96.41, Book-8 at 96.29 and Plain at 95.76. The original 1.55-point Book-8 advantage over Plain was for follow-up design alone. Across both changes the adjusted difference is 0.54 points, too small here to recommend the longer rulebook.

### Choosing tasks and handling interruptions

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

### First experiment with PR.md

Would the same code get a different rating if the reviewer also read
a pull request description? Separate Astra sessions rated all 51 passing stages,
including the three initial submissions without follow-ups. The primary
reviewer saw neither the guidance nor the PR. A second review added a PR
description reconstructed after coding froze. The mean went from 96.66 to
96.34; the average absolute change was 1.08 points. Without independent
ratings or repeated blind reviews we cannot tell whether accuracy improved.

**Versioning.** v0.5 identifies the study. These are rubric v4 design ratings
on a 100-point scale, not the v0.4 composite. Reference patches were refined
before comparison and do not define a perfect score.

## v0.4: Three principles

The previous rules came from reviews of the very tasks we used to test them. We tried general principles instead, repeated each setup, and used Fable 5.2 throughout so the reviewer no longer changed with the repository.

**Scoring:** Overall = design minus 10% of the analyzer shortfall, floored at zero. A design score of 70 with clean checks stays 70 instead of rising to 76 under the old blend.

### Separating instruction effects from variation

Claude Opus 5.5 in Claude Code ran three tasks three times per setup.
The average overall score was 69.4 with the task alone, 74.6 with three
explained principles and 76.4 with added working rules. All 72 stages
passed. This study did not test names alone.

We changed all three task versions and hid the setup, model and vendor
from the reviewer. We started with one run per setup, then expanded to
three and added a third setup: the same principles with 15 working rules.
That gave us a way to compare the gaps between prompts with variation
between runs of the same prompt.

### Why we rescored the stored code

Most passing changes got 100 from the analyzers. Giving that score 20%
of the total made different designs look more alike. We switched to a
penalty and kept the design ratings visible. The overall averages fell
roughly four to five points without changing the direction of the results.

We also fixed how the analyzers counted duplication and large functions.
Comparing file totals had hidden new branching inside individual functions.
The corrected check flagged all nine first-stage WebSockets changes.
We stopped counting Python comments and docstrings as code, followed
each repository's lint settings and checked for type-checker suppressions.
Twelve other candidate measures showed too little agreement with reviews
to earn a place in the score.

### Correcting the TinyDB reference

The old reference undid a half-finished update. We corrected it and
had the same reviewer reassess all 36 TinyDB stages. Design means fell
2.5 points for Plain, 1.1 for Principles and 1.7 for Book-3. This was a
new review of stored submissions, separate from the analyzer corrections.

## v0.3: Eight rules

Planning first had not helped in the first pilot. We dropped that setup, turned reviewer feedback into eight short rules and ran both setups through the same harness and hidden tests.

**Scoring:** The original composite used 80% weighted design and 20% analyzers. The study reports design separately. Run pages show the later penalty formula applied to the stored changes.

### What counted as better design?

Claude Opus 5.5 in Claude Code tried eight rules drawn from previous review
feedback. The rules scored higher on all eight stages. Each setup ran once
per task, and the feedback came from the same repositories.

We gave abstraction fit and boundaries half the design weight between
them. A misplaced responsibility can force edits across multiple modules
on the next request. The analyzers also started counting what the change
introduced rather than charging the agent for problems already in the file.

GPT-6.2 Astra reviewed Boltons. Fable 5.2 reviewed TinyDB and WebSockets.
The weighted design mean rose from 69 to 81, but two stage gaps were
only two points or less. The next study tested whether more general
instructions would still help across repeated runs.

## v0.2: Scoring revision

Passing tests did not tell us whether a change also introduced work nobody requested. We made scope discipline an explicit review question.

**Scoring:** The reviewer ratings still counted equally. The composite still split the score evenly between normalized design and automatic checks.

### Why there is no separate set of runs

Scope discipline became a separate rating. The early write-up of the
eight-rule comparison also used this version label. The study index lists
that comparison under v0.3.

## v0.1: Design rules

Would writing a plan or following design rules make later changes easier? We compared the task alone, a written plan before coding and a page of rules. The answer depended on the model.

**Scoring:** The pilot reported the simple mean of blind review ratings on a 0–100 scale. The early benchmark composite gave design and analyzers equal weight; that is a different number.

### What the first pilot exposed

The first pilot compared design guidance with Fable 5.2 and DeepSeek V4.1
Flash. The two models responded differently. The published run pages cover
DeepSeek only, because Fable's implementations became reference solutions.

GPT-6.2 Astra reviewed the code without the setup labels. Design rules
helped Fable's review scores but left DeepSeek's roughly flat, with more
hidden-test failures. Planning first helped neither. Fable used oh-my-pi
and DeepSeek used mini-SWE-agent, so this was not a controlled comparison
between models. We carried the reviewers' concrete complaints forward
into a shorter set of instructions.
