"""Offline reference-passes / negatives-fail matrix for the current lifecycle drafts.

Every stage's reference solution must pass the real stage grader and every
deliberately wrong patch under ``evaluator/negative`` must fail it. Grading runs
inside the grader's bubblewrap containment (no network, no model, no Docker).
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from codequalitybench.pilot.lifecycle_authoring import (
    check_lifecycle_variant,
    lifecycle_variants,
)
from codequalitybench.repository_task_drafts import (
    BOLTONS_LIFECYCLE_V5_TASK_ID,
    TINYDB_LIFECYCLE_V8_TASK_ID,
    WEBSOCKETS_LIFECYCLE_V5_TASK_ID,
    lifecycle_stages,
)

CURRENT_DRAFTS = (
    BOLTONS_LIFECYCLE_V5_TASK_ID,
    WEBSOCKETS_LIFECYCLE_V5_TASK_ID,
    TINYDB_LIFECYCLE_V8_TASK_ID,
)

# Returns whether the variant is graded correct at the stage.
Grade = Callable[[str, str], bool]


@dataclass(frozen=True, slots=True)
class MatrixResult:
    """Counts and failures of one draft's reference/negative matrix."""

    task_id: str
    references_passed: int
    references_total: int
    negatives_rejected: int
    negatives_total: int
    failures: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return not self.failures

    def line(self) -> str:
        return (
            f"{'ok' if self.ok else 'FAIL'} {self.task_id}: "
            f"reference pass {self.references_passed}/{self.references_total}, "
            f"negatives rejected {self.negatives_rejected}/{self.negatives_total}"
        )


def check_matrix(
    task_id: str, stages: Sequence[str], negatives: Sequence[str], grade: Grade
) -> MatrixResult:
    """Grade each stage reference and every negative patch of one draft.

    A negative named ``<stage>-...`` targets that stage and must fail it. Any
    other negative must fail at some stage; stages are tried in order and the
    first failure rejects it, because later stages repeat earlier behavior.
    """
    failures: list[str] = []
    references = 0
    for stage in stages:
        if grade(stage, "reference"):
            references += 1
        else:
            failures.append(f"reference fails {stage}")
    rejected = 0
    for name in negatives:
        targeted = name.split("-", 1)[0]
        scanned = (targeted,) if targeted in stages else tuple(stages)
        if any(not grade(stage, f"negative:{name}") for stage in scanned):
            rejected += 1
        else:
            failures.append(f"negative {name} passes {'/'.join(scanned)}")
    if not negatives:
        failures.append("draft has no negative controls")
    return MatrixResult(
        task_id, references, len(stages), rejected, len(negatives), tuple(failures)
    )


def check_draft(repository: Path, task_id: str, output: Path) -> MatrixResult:
    """Run one draft's matrix with the real contained stage grader."""
    stages = lifecycle_stages(task_id)
    prefix = "negative:"
    negatives = [
        variant.removeprefix(prefix)
        for variant in lifecycle_variants(repository, task_id, stages[0])
        if variant.startswith(prefix)
    ]
    count = 0

    def grade(stage: str, variant: str) -> bool:
        nonlocal count
        count += 1
        result = check_lifecycle_variant(
            repository, task_id, stage, variant, output / f"grade-{count}"
        )
        return bool(result["correctness"])

    return check_matrix(task_id, stages, negatives, grade)


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--repository", type=Path, default=Path.cwd())
    parser.add_argument(
        "--execute-authoring-checks",
        action="store_true",
        required=True,
        help="explicitly run contained offline checks, never a model",
    )
    args = parser.parse_args(arguments)
    repository = args.repository.resolve()
    results: list[MatrixResult] = []
    with tempfile.TemporaryDirectory(prefix="ffb-negative-controls-") as temporary:
        for task_id in CURRENT_DRAFTS:
            try:
                result = check_draft(repository, task_id, Path(temporary) / task_id)
            except (OSError, KeyError, ValueError, subprocess.SubprocessError) as error:
                print(f"error {task_id}: {error}", file=sys.stderr)
                return 2
            results.append(result)
            print(result.line(), flush=True)
    for result in results:
        for failure in result.failures:
            print(f"  {result.task_id}: {failure}", file=sys.stderr)
    return 0 if all(result.ok for result in results) else 1


if __name__ == "__main__":
    sys.exit(main())
