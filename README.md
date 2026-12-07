# CodeQualityBench

CodeQualityBench asks one question: which instructions make coding agents write
better-designed code? It gives an agent a maintenance task in a real open-source
repository, follows up with later requirements, and scores both whether the code
works and how well it is designed.

**Results, tasks and planned pilots: <https://codequalitybench.pages.dev>**

> **Experimental, built by AI agents, not reviewed by a person.** Treat every
> number as provisional. [Scoring and limitations](docs/public/scoring.md) says
> what that means.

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

A comparison runs the same tasks under two or more instruction sets, for example
no extra instructions against a short list of design principles, and reports the
difference with the run-to-run noise beside it.

## What is in this repository

| Path | Contents |
| --- | --- |
| `src/codequalitybench/` | The runner, graders, scoring, comparison and report site |
| `schemas/` | Language-neutral contracts for tasks, runs and results |
| `benchmarks/instruction-sets/` | The instruction sets compared so far |
| `examples/` | Illustrative task and result packages |
| `docs/public/` | Scoring rules and limitations |

The benchmark tasks themselves are **not** here. Their hidden tests and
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

## Licence and author

MIT, see [LICENSE](LICENSE). A personal project by
[Ariel Frischer](https://github.com/ariel-frischer).
