# CodeQualityBench

[![CI](https://github.com/ariel-frischer/codequalitybench/actions/workflows/ci.yml/badge.svg)](https://github.com/ariel-frischer/codequalitybench/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Passing tests says the code works today. CodeQualityBench asks what makes a
coding agent write code that is also well designed: which instructions, model
or harness. It gives an agent a maintenance task in a real open-source
repository, follows up with later requirements, and scores both whether the
code works and how well it is designed.

**Results, tasks and planned pilots: <https://codequalitybench.pages.dev>**

> **Experimental, built by AI agents, not reviewed by a person.** Treat every
> number as provisional. [Scoring and limitations](docs/public/scoring.md) says
> what that means.

## What we learned so far

### GPT-6.3 Astra: start with eight names

In [v0.6](https://codequalitybench.pages.dev/studies/5), Astra made three
successive changes in each of five repositories. We rated the last change
and counted coding tokens across all three changes, including work from v0.5.
After fixing the Rich and WebSockets reference solutions, we had Astra
review all eight affected submissions again. All five tasks count equally.

| Setup | Mean design / 100 | Coding tokens |
| --- | ---: | ---: |
| Plain | 93.825 | 929,086 |
| [Names-8](benchmarks/instruction-sets/principles-names-8.md) | 97.425 | 945,489 |
| [Book-3](benchmarks/instruction-sets/principles-book-rules.md) | 92.700 | 1,164,209 |
| [Book-8](benchmarks/instruction-sets/principles-book-rules-8.md) | 93.925 | 983,116 |

**Names-8 scored highest.** It is a practical starting point: short, easy to
maintain and close to Plain in token use. Its 3.60-point lead over Plain
shrinks to 0.47 without WebSockets. In [four fresh WebSockets runs per setup](https://codequalitybench.pages.dev/studies/5#websockets-repeats),
Plain averaged 95.81 versus 83.34 for Names-8. Both passed all four times.
In [v0.5](https://codequalitybench.pages.dev/studies/4),
Names-8 beat Plain on four of eight follow-ups and lost four.
The longer prompts did not consistently justify their extra tokens.

One run per setup per task in v0.6 leaves plenty of uncertainty. Book-3
ran later, and Click Plain used a supplemental rating. All stages passed
the original tests. Later WebSockets tests found defects in both book
setups. See the [study history](docs/public/history.md) for the reference
corrections and independent reviews, or [copy a starting prompt](docs/public/your-repo.md).

### Claude Opus 5.5: three principles with reasons

We did not test Names-8 with Opus. The tasks and scoring also differed
from the Astra studies, so compare setups within each study.

Claude Opus 5.5 at medium effort, in Claude Code, did three multi-stage tasks
three times each in three setups (27 runs). Every stage passed its hidden
tests, so the setups differ only in design quality, out of 100:

| Setup | Reviewer | Automatic checks | Overall |
| --- | ---: | ---: | ---: |
| Plain: the task alone | 70.6 | 87.7 | 69.4 |
| Plus a [211-word file of three design principles](benchmarks/instruction-sets/principles-why.md) | 75.4 | 92.2 | 74.6 |
| Plus a [524-word file adding rules from books](benchmarks/instruction-sets/principles-book-rules.md) | 76.8 | 96.0 | 76.4 |

- **A short principles file helped on two of three tasks.** The overall score
  rose from 66 to 78 on TinyDB and from 63 to 69 on WebSockets, and every run
  with a file scored above every plain run on both.
- **On the third task nothing clear changed.** Boltons scored 79 plain, 77 with
  principles and 80 with book rules, while the plain runs alone ranged from 73
  to 90.
- **The longer file added nothing we could measure.** At this size the two
  files cannot be told apart.
- **Correctness did not separate the setups.** All 72 stages passed.

These are three small tasks, three runs per setup, each reviewed once by one
reviewer model (Claude Fable 5.2). The size of each gap is approximate. Every
run happened inside Claude Code, which already carries its own design guidance,
so each result compares Claude Code plus a file with Claude Code alone. The
[full study](https://codequalitybench.pages.dev/studies/3) has the tables and
the limits.

## What we want to run next

These are plans, not results:

1. How much does a review vary when the same model reviews the same code twice?
2. Does thinking longer do the same job as a principles file?
3. Can the reviewer spot a weaker design in working code?
4. The model or harness you care about.
5. How do human maintainers rate the same changes?
6. Tasks closer to real work: changes taken from real project history, bug
   fixes and core changes as well as features, and later stages that depend on
   the design of earlier ones.

The [pilots section](https://codequalitybench.pages.dev/#pilots) gives the
reason for each.

## Fund a pilot

This is a personal project and every run is paid out of pocket. Funding goes to
model usage for the pilots above, and the results are published here either way.

- [Buy Me a Coffee](https://buymeacoffee.com/arielfrischer), or the Sponsor
  button at the top of this page.
- Want a specific model, harness or instruction file tested on the same tasks?
  [Tell me which](https://codequalitybench.pages.dev/about).

## How it works

1. **Real repositories.** Each task is an original maintenance change in pinned
   open-source code.
2. **Staged requirements.** The agent makes a change, then meets later
   requirements that build on its own earlier work.
3. **Hidden checks.** Correctness comes first: checks for the new behavior must
   pass, and so must the checks from earlier stages.
4. **Design score.** A stage that passes also gets a design score from an LLM
   judge rating the change against a rubric. Deterministic measurements can
   only subtract from it, by at most 10 points.

A comparison runs the same tasks under two or more instruction sets and reports
the difference with the run-to-run noise beside it.

## What is in this repository

| Path | Contents |
| --- | --- |
| `src/codequalitybench/` | The runner, graders, scoring, comparison and report site |
| `schemas/` | Language-neutral contracts for tasks, runs and results |
| `benchmarks/instruction-sets/` | The instruction sets compared so far |
| `examples/` | Illustrative task and result packages |
| `docs/public/` | Scoring rules and limitations |

The benchmark tasks themselves are **not** here. Their descriptions are on the
[site](https://codequalitybench.pages.dev/tasks); the hidden tests and
reference solutions stay private so that future models cannot be trained on
them. You can use the runner and schemas with tasks of your own.

The Python package is `codequalitybench` and the command is `cqb`. The project
was first called FactoryFlowBench. Identifiers written into stored records keep
that name (the `ffb:` identity prefix, schema ids, `FACTORYFLOWBENCH_*`
settings) so that earlier results stay readable.

## Try it

Requires Python 3.13 and [uv](https://docs.astral.sh/uv/).

```bash
make install        # locked dependencies
uv run cqb --help   # commands
make test           # tests
```

See [CONTRIBUTING.md](CONTRIBUTING.md) before sending a change.

## Licence and author

MIT, see [LICENSE](LICENSE). A personal project by
[Ariel Frischer](https://github.com/ariel-frischer).
