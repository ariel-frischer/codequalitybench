"""Run treatments: instruction sets and harnesses, compared one at a time.

An instruction set is one tracked Markdown file under
``benchmarks/instruction-sets``. A run that names one receives its text in
every stage: before the task prompt under mini-SWE-agent, as the user
``CLAUDE.md`` memory file under Claude Code. The public request, the task
prompt and its digest stay unchanged, so two runs that differ only in
instruction set share every control and differ only in the treatment identity
recorded here. The harness (``codequalitybench.harnesses``) is the second
treatment dimension in the same record.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from codequalitybench.harnesses import (
    MINI_SWE_AGENT,
    MINI_SWE_AGENT_VERSION,
    HarnessError,
    validate_harness_record,
)
from codequalitybench.repository_tasks import digest

INSTRUCTION_SET_ROOT = "benchmarks/instruction-sets"
INSTRUCTION_SET_DELIVERY = "task-prompt-prefix"
CLAUDE_MD_DELIVERY = "claude-md"
INSTRUCTION_SET_DELIVERIES = frozenset({INSTRUCTION_SET_DELIVERY, CLAUDE_MD_DELIVERY})
INSTRUCTION_SET_SEPARATOR = b"\n\n"
MAX_INSTRUCTION_SET_BYTES = 16_384
TREATMENT_DIMENSIONS = ("instruction_set", "harness")
_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\Z")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
_TREATMENT_FIELDS = frozenset({"id", "digest", "delivery"})
# A result without a harness record ran the default harness at this version.
_DEFAULT_HARNESS = (MINI_SWE_AGENT, MINI_SWE_AGENT_VERSION)


class InstructionSetError(ValueError):
    """Raised when an instruction set or its recorded identity is unusable."""


@dataclass(frozen=True)
class InstructionSet:
    """One loaded instruction set; its identity is the digest of ``text``."""

    id: str
    text: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.id, str) or _NAME.fullmatch(self.id) is None:
            raise InstructionSetError(
                "instruction set name must be a lowercase slug of letters, "
                "digits and hyphens"
            )
        if not isinstance(self.text, bytes) or not self.text.strip():
            raise InstructionSetError("instruction set is empty")
        if len(self.text) > MAX_INSTRUCTION_SET_BYTES:
            raise InstructionSetError(
                f"instruction set exceeds {MAX_INSTRUCTION_SET_BYTES} bytes"
            )
        try:
            self.text.decode("utf-8")
        except UnicodeDecodeError:
            raise InstructionSetError("instruction set is not UTF-8 text") from None

    @property
    def digest(self) -> str:
        return digest(self.text)

    def identity(self) -> dict[str, str]:
        """The stage-identity fields that bind this set to one executed stage."""
        return {"instruction_set_id": self.id, "instruction_set_digest": self.digest}

    def treatment(self, delivery: str = INSTRUCTION_SET_DELIVERY) -> dict[str, Any]:
        """The treatment record written to previews, results and reports."""
        if delivery not in INSTRUCTION_SET_DELIVERIES:
            raise InstructionSetError("unknown instruction set delivery")
        return {
            "instruction_set": {
                "id": self.id,
                "digest": self.digest,
                "delivery": delivery,
            }
        }

    def apply(self, task_instruction: bytes) -> bytes:
        """Return the agent instruction: this set, then the unchanged task prompt."""
        return self.text + INSTRUCTION_SET_SEPARATOR + task_instruction


def load_instruction_set(repository: Path, name: str) -> InstructionSet:
    """Load one tracked instruction set by name without following links."""
    if not isinstance(name, str) or _NAME.fullmatch(name) is None:
        raise InstructionSetError(
            "instruction set name must be a lowercase slug of letters, "
            "digits and hyphens"
        )
    root = Path(repository) / INSTRUCTION_SET_ROOT
    path = root / f"{name}.md"
    if root.is_symlink() or path.is_symlink() or not path.is_file():
        raise InstructionSetError(
            f"unknown instruction set: {name} (expected {INSTRUCTION_SET_ROOT}/"
            f"{name}.md)"
        )
    if path.stat().st_size > MAX_INSTRUCTION_SET_BYTES:
        raise InstructionSetError(
            f"instruction set exceeds {MAX_INSTRUCTION_SET_BYTES} bytes"
        )
    return InstructionSet(name, path.read_bytes())


def validate_treatment(value: object) -> dict[str, Any]:
    """Check a recorded treatment's shape and return a plain copy."""
    if (
        not isinstance(value, Mapping)
        or not value
        or not set(value) <= set(TREATMENT_DIMENSIONS)
    ):
        raise InstructionSetError("treatment record is malformed")
    checked: dict[str, Any] = {}
    if "instruction_set" in value:
        record = value["instruction_set"]
        if (
            not isinstance(record, Mapping)
            or set(record) != _TREATMENT_FIELDS
            or not isinstance(record["id"], str)
            or _NAME.fullmatch(record["id"]) is None
            or not isinstance(record["digest"], str)
            or _DIGEST.fullmatch(record["digest"]) is None
            or record["delivery"] not in INSTRUCTION_SET_DELIVERIES
        ):
            raise InstructionSetError("treatment record is malformed")
        checked["instruction_set"] = dict(record)
    if "harness" in value:
        try:
            checked["harness"] = validate_harness_record(value["harness"])
        except HarnessError as error:
            raise InstructionSetError("treatment record is malformed") from error
    return checked


def task_requirements(instruction: bytes, metadata: Mapping[str, Any]) -> bytes:
    """Return the task-only prompt of a retained stage instruction.

    ``metadata`` is the retained ``task.toml`` metadata. Without an instruction
    set the instruction is the task prompt. With a prefixed one, the recorded
    prefix is removed and both parts are checked against their recorded
    digests, so instruction-set text is never read as a task requirement. A
    ``CLAUDE.md``-delivered set never entered the instruction, which must then
    equal the recorded task prompt.
    """
    expected = metadata.get("instruction_set_digest")
    if expected is None:
        return instruction
    if metadata.get("instruction_set_delivery") == CLAUDE_MD_DELIVERY:
        if digest(instruction) != metadata.get("task_prompt_digest"):
            raise InstructionSetError(
                "retained instruction does not match its recorded task prompt"
            )
        return instruction
    length = metadata.get("instruction_set_bytes")
    if (
        isinstance(length, bool)
        or not isinstance(length, int)
        or not 0 < length <= MAX_INSTRUCTION_SET_BYTES
    ):
        raise InstructionSetError("retained instruction set length is malformed")
    prefix = instruction[:length]
    end = length + len(INSTRUCTION_SET_SEPARATOR)
    task = instruction[end:]
    if (
        digest(prefix) != expected
        or instruction[length:end] != INSTRUCTION_SET_SEPARATOR
        or digest(task) != metadata.get("task_prompt_digest")
    ):
        raise InstructionSetError(
            "retained instruction does not match its recorded instruction set"
        )
    return task


_Identity = tuple[tuple[str, str] | None, tuple[str, str]]


def _treatment_identity(record: Mapping[str, Any]) -> _Identity:
    """(instruction set, harness) of a record; absent harness is the default."""
    treatment = record.get("treatment")
    if treatment is None:
        return None, _DEFAULT_HARNESS
    checked = validate_treatment(treatment)
    instruction_set = checked.get("instruction_set")
    harness = checked.get("harness")
    return (
        None
        if instruction_set is None
        else (instruction_set["id"], instruction_set["digest"]),
        _DEFAULT_HARNESS if harness is None else (harness["id"], harness["version"]),
    )


def _controls(record: Mapping[str, Any]) -> tuple[Any, ...] | None:
    """The fields two lifecycle runs must share to be a matched pair.

    A harness-bound route records ``control_request_digest``: the digest of the
    same request on the API route of its model, so it matches the request
    digest of a default-harness run on that route.
    """
    stages = record.get("stages")
    if not isinstance(stages, list) or not stages or not isinstance(stages[0], Mapping):
        return None
    initial = stages[0]
    controls = (
        record.get("task_id"),
        record.get("control_request_digest", record.get("request_digest")),
        initial.get("lifecycle_stage_id"),
        initial.get("task_prompt_digest"),
        len(stages),
    )
    return None if any(value is None for value in controls) else controls


def differing_dimensions(left: _Identity, right: _Identity) -> list[str]:
    """Treatment dimensions in which two identities differ."""
    return [
        name
        for name, a, b in zip(TREATMENT_DIMENSIONS, left, right, strict=True)
        if a != b
    ]


def _control_groups(
    records: Iterable[tuple[str, Mapping[str, Any]]],
) -> dict[tuple[Any, ...], list[tuple[str, _Identity]]]:
    groups: dict[tuple[Any, ...], list[tuple[str, _Identity]]] = {}
    for label, record in records:
        controls = _controls(record)
        if controls is None:
            continue
        groups.setdefault(controls, []).append((label, _treatment_identity(record)))
    return groups


def treatment_pairs(
    records: Iterable[tuple[str, Mapping[str, Any]]],
) -> list[dict[str, Any]]:
    """List pairs of lifecycle runs that differ in exactly one treatment.

    ``records`` are ``(label, lifecycle record)`` items. Two runs pair when
    their task, control request (model, effort and limits on one billing
    route), stage identity and task prompt are equal and exactly one of
    instruction set and harness differs. A run without an instruction set is
    the ``None`` arm; a run without a harness record ran mini-SWE-agent.
    """
    pairs: list[dict[str, Any]] = []
    for controls, runs in _control_groups(records).items():
        for index, (left_label, left) in enumerate(runs):
            for right_label, right in runs[index + 1 :]:
                differs = differing_dimensions(left, right)
                if len(differs) != 1:
                    continue
                pairs.append(
                    {
                        "task_id": controls[0],
                        "request_digest": controls[1],
                        "differs": differs[0],
                        "runs": [
                            {"run": left_label, **_arm(left)},
                            {"run": right_label, **_arm(right)},
                        ],
                    }
                )
    return pairs


def treatment_arms(
    records: Iterable[tuple[str, Mapping[str, Any]]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Group lifecycle runs into arms and list the comparable arm pairs.

    Runs with equal controls and equal treatment identity are replicates of one
    arm. Two arms are comparable under the rule of ``treatment_pairs``: equal
    controls and exactly one differing treatment dimension. Arms are
    ``{"task_id", "request_digest", "instruction_set", "harness", "runs"}``
    with the run labels in input order; pairs are ``{"differs", "arms"}`` with
    indexes into the returned arm list.
    """
    arms: list[dict[str, Any]] = []
    pairs: list[dict[str, Any]] = []
    for controls, runs in _control_groups(records).items():
        first = len(arms)
        identities: list[_Identity] = []
        for label, identity in runs:
            if identity in identities:
                arms[first + identities.index(identity)]["runs"].append(label)
                continue
            identities.append(identity)
            arms.append(
                {
                    "task_id": controls[0],
                    "request_digest": controls[1],
                    **_arm(identity),
                    "runs": [label],
                }
            )
        for left in range(len(identities)):
            for right in range(left + 1, len(identities)):
                differs = differing_dimensions(identities[left], identities[right])
                if len(differs) == 1:
                    pairs.append(
                        {"differs": differs[0], "arms": [first + left, first + right]}
                    )
    return arms, pairs


def _arm(identity: _Identity) -> dict[str, Any]:
    instruction_set, harness = identity
    return {
        "instruction_set": None
        if instruction_set is None
        else {"id": instruction_set[0], "digest": instruction_set[1]},
        "harness": {"id": harness[0], "version": harness[1]},
    }
