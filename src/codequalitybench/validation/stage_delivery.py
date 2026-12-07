"""Fail-closed validation for inert, offline stage-delivery drafts.

This module validates canonical draft meaning only. It deliberately performs no
filesystem writes, imports no runner, and grants no execution authority.
"""

from __future__ import annotations

import difflib
import hashlib
import json
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from codequalitybench.evidence.maintenance_tree import (
    TreeEvidence,
    TreeSnapshot,
    TrustedTreeScope,
    verify_tree_correspondence,
)
from codequalitybench.identity import canonical_bytes, make_identity
from codequalitybench.validation.question_protocol import (
    TrustedAuthoringContext,
    validate_current_authoring_package,
)
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)
from codequalitybench.validation.verifier_receipts import (
    TrustedRegeneration,
    validate_receipt,
    validate_receipt_v3,
)

PINNED_REVISION = "076669ab2ce5246b902f1d91e412860c678b1e88"
HISTORICAL_BINDINGS = {
    "medium-001-deterministic-dag-scheduler": {
        "visible_task_sha256": "cd7c6e2149d6dde05d49e7259131e7fbc06550d961931a2b0d0ffeb246241a02",
        "starter_sha256": "63fb6ba1d8c44316ee07e6f63fe16aa8c939fc37d7c9c24de015d05fb06f2a11",
    },
    "medium-002-idempotent-event-projection": {
        "visible_task_sha256": "b01faf60a544039d45281f5d07be0af8d483971d2b3857d479ba82e698f191ba",
        "starter_sha256": "5770a33eb77fad75be8a8fd542dc0d3655c49b3b678d30a2fed2b2a0655cb53e",
    },
}
_ALLOWED_STAGES = {"initial", "future_change", "recovery"}
_OPERATION_ORDER = ("edit", "checkpoint", "disclosure", "edit", "checkpoint")


class StageDeliveryError(ValueError):
    """Stable, fail-closed validation diagnostic."""

    def __init__(self, code: str, message: str | None = None, **details: Any) -> None:
        self.code = code
        self.details = details
        super().__init__(message or code)


def _error(code: str, **details: Any) -> StageDeliveryError:
    return StageDeliveryError(code, **details)


@dataclass(frozen=True)
class WholeTreeStageInput:
    """Independent immutable stage inputs, never decoded from a claimed receipt.

    verifier_input is an actual no-follow capture after successful publication.
    None records unavailable/failed staging and cannot establish a checkpoint.
    """

    stage_id: str
    scope: TrustedTreeScope
    baseline: TreeSnapshot
    final: TreeSnapshot
    patch: bytes
    evidence: TreeEvidence
    verifier_input: TreeSnapshot | None = None


@dataclass(frozen=True)
class TransitionContext:
    """Caller-owned immutable facts used to validate one next operation."""

    lifecycle_id: str
    stage_ids: tuple[str, ...]
    source_id: str
    authoring_evidence_id: str | None = None
    # Immutable serialized snapshots supplied by the trusted authoring caller,
    # never copied from an operation or receipt. No paths or callbacks are held.
    authoring_inputs: bytes | None = None
    checkpoint_inputs: tuple[bytes, ...] = ()
    lifecycle_inputs: bytes | None = None
    observed_history: bytes = b"[]"
    edit_inputs: tuple[bytes, ...] = ()
    safety_inputs: tuple[bytes, ...] = ()
    stage_expectations: tuple[bytes, ...] = ()
    # Trusted caller snapshots, not serialized receipt metadata or paths.
    whole_tree_inputs: tuple[WholeTreeStageInput, ...] = ()
    artifact_scope: str = "single_file"


def _tree_for(
    context: TransitionContext, stage_id: str, *, staged: bool = False
) -> WholeTreeStageInput:
    if (
        context.artifact_scope != "whole_tree_v1"
        or type(context.whole_tree_inputs) is not tuple
    ):
        raise _error("whole_tree_evidence_required")
    if any(not isinstance(v, WholeTreeStageInput) for v in context.whole_tree_inputs):
        raise _error("malformed_whole_tree_inputs")
    # Admit the entire canonical prefix, not only the stage currently requested.
    # Recovery is unobserved and cannot carry a surplus trusted tree reference.
    trees = context.whole_tree_inputs
    if (
        not 1 <= len(trees) <= 2
        or tuple(v.stage_id for v in trees) != (context.stage_ids[: len(trees)])
    ):
        raise _error("malformed_whole_tree_inventory")
    references = [
        hashlib.sha256(canonical_bytes(asdict(v.evidence))).hexdigest() for v in trees
    ]
    if len(set(references)) != len(references):
        raise _error("malformed_whole_tree_inventory")
    matches = [v for v in context.whole_tree_inputs if v.stage_id == stage_id]
    if len(matches) != 1:
        raise _error("whole_tree_evidence_required")
    value = matches[0]
    if type(context.lifecycle_inputs) is not bytes:
        raise _error("current_lifecycle_required")
    lifecycle = json.loads(context.lifecycle_inputs)
    ordinal = context.stage_ids.index(stage_id)
    if (
        ordinal > 1
        or lifecycle["stages"][ordinal].get("tree_scope_id") != value.scope.identity
    ):
        raise _error("whole_tree_stage_scope_mismatch")
    verify_tree_correspondence(
        value.evidence,
        value.baseline,
        value.final,
        scope=value.scope,
        patch=value.patch,
    )
    if ordinal == 1:
        prior = _tree_for(context, context.stage_ids[0])
        if value.baseline != prior.final:
            raise _error("whole_tree_predecessor_snapshot_mismatch")
    if staged and (value.verifier_input is None or value.verifier_input != value.final):
        raise _error("whole_tree_staging_unestablished")
    return value


def _initial_artifact_bound(
    context: TransitionContext, lifecycle: Mapping[str, Any]
) -> bool:
    inventory = lifecycle["stages"][0]["inventory"]
    if context.artifact_scope == "single_file":
        return any(
            item["sha256"] == context.source_id
            and hashlib.sha256(item["content"].encode()).hexdigest()
            == context.source_id
            for item in inventory
        )
    if context.artifact_scope != "whole_tree_v1":
        return False
    tree = _tree_for(context, context.stage_ids[0])
    expected = [
        {
            "path": f.path,
            "content": f.data.decode(),
            "sha256": hashlib.sha256(f.data).hexdigest(),
            "mode": f.mode,
        }
        for f in tree.baseline.files
    ]
    return context.source_id == tree.evidence.baseline_manifest_id and canonical_bytes(
        {"inventory": inventory}
    ) == canonical_bytes({"inventory": expected})


def _regeneration(value: Mapping[str, Any]):
    return TrustedRegeneration(
        value["bindings"], tuple(value["cases"]), tuple(value["repetitions"])
    )


def _require_authoring(context: TransitionContext) -> Mapping[str, Any]:
    if type(context.authoring_inputs) is not bytes:
        raise _error("current_authoring_required")
    try:
        inputs = json.loads(context.authoring_inputs)
        current = inputs["trusted"]
        trusted = TrustedAuthoringContext(
            current["candidate_id"],
            current["bindings"],
            tuple(current["valid_implementation_ids"]),
            tuple(current["mutants"]),
            frozenset(current["requirements"]),
            {
                key: _regeneration(value)
                for key, value in current["regenerations"].items()
            },
        )
        result = validate_current_authoring_package(
            inputs["package"], inputs["receipts"], trusted=trusted
        )
        if type(context.lifecycle_inputs) is not bytes:
            raise _error("current_lifecycle_required")
        lifecycle = json.loads(context.lifecycle_inputs)
        if (
            result.current_evidence != "established"
            or trusted.bindings["task_lifecycle_id"] != context.lifecycle_id
            or trusted.bindings["stage_id"] != context.stage_ids[0]
            or lifecycle["id"] != context.lifecycle_id
            or make_identity("task-lifecycle", lifecycle) != context.lifecycle_id
            or tuple(stage["id"] for stage in lifecycle["stages"]) != context.stage_ids
            or not _initial_artifact_bound(context, lifecycle)
        ):
            raise _error("current_authoring_unestablished")
        return lifecycle
    except (TypeError, ValueError, KeyError, AttributeError) as exc:
        raise _error("current_authoring_unestablished") from exc


def _require_checkpoint(
    context: TransitionContext,
    checkpoint: Mapping[str, Any],
    *,
    require_pass: bool = True,
) -> bool:
    try:
        if not isinstance(context.authoring_inputs, bytes) or not isinstance(
            context.lifecycle_inputs, bytes
        ):
            raise _error("checkpoint_trust_required")
        matching = [
            json.loads(value)
            for value in context.checkpoint_inputs
            if type(value) is bytes
        ]
        matching = [
            value
            for value in matching
            if value["receipt"]["id"] == checkpoint.get("checkpoint_id")
        ]
        if len(matching) != 1:
            raise _error("checkpoint_trust_required")
        evidence = matching[0]
        receipt = evidence["receipt"]
        stage_id = checkpoint.get("stage_id")
        if stage_id == context.stage_ids[0]:
            expected_version = "2.0.0"
            expected_bindings = json.loads(context.authoring_inputs)["trusted"][
                "bindings"
            ]
        elif stage_id == context.stage_ids[1]:
            expected = _one_observation(
                context.stage_expectations, "stage_id", stage_id
            )
            expected_version = "3.0.0"
            if expected.get("schema_version") != expected_version:
                raise _error("checkpoint_version_mismatch")
            expected_bindings = expected["bindings"]
            declared = json.loads(context.lifecycle_inputs)["stages"][1]
            current = json.loads(context.authoring_inputs)["trusted"]["bindings"]
            if (
                expected_bindings.get("task_lifecycle_id") != context.lifecycle_id
                or expected_bindings.get("stage_id") != declared["id"]
                or expected_bindings.get("verifier_id") != declared["verifier_id"]
                or expected_bindings.get("environment_id") != current["environment_id"]
                or expected_bindings.get("contract_digest")
                != hashlib.sha256(
                    canonical_bytes({"instruction": declared["instruction"]})
                ).hexdigest()
            ):
                raise _error("current_stage_expectation_mismatch")
        else:
            raise _error("checkpoint_stage_unavailable")
        if receipt.get("schema_version") != expected_version:
            raise _error("checkpoint_version_mismatch")
        common = {
            key: value
            for key, value in receipt["bindings"].items()
            if key != "implementation_id"
        }
        if common != expected_bindings:
            raise _error("checkpoint_current_contract_mismatch")
        validator = (
            validate_receipt_v3 if expected_version == "3.0.0" else validate_receipt
        )
        result = validator(receipt, trusted=_regeneration(evidence["trusted"]))
        if not result.established or (require_pass and not result.behavior_passed):
            raise _error("checkpoint_unestablished")
        if (
            receipt["bindings"]["task_lifecycle_id"] != context.lifecycle_id
            or receipt["bindings"]["stage_id"] != checkpoint.get("stage_id")
            or evidence["artifact_id"] != checkpoint.get("artifact_id")
            or (
                context.artifact_scope == "single_file"
                and hashlib.sha256(evidence["source"].encode()).hexdigest()
                != evidence["artifact_id"]
            )
        ):
            raise _error("checkpoint_binding_mismatch")
        implementation = receipt["bindings"]["implementation_id"]
        if context.artifact_scope == "whole_tree_v1":
            tree = _tree_for(context, stage_id, staged=True)
            assert tree.verifier_input is not None
            actual = [
                {"path": f.path, "content": f.data.decode(), "mode": f.mode}
                for f in tree.verifier_input.files
            ]
            closure = {
                f.path: hashlib.sha256(f.data).hexdigest()
                for f in tree.verifier_input.files
            }
            expected_implementation = (
                hashlib.sha256(canonical_bytes(closure)).hexdigest()
                if expected_version == "2.0.0"
                else tree.evidence.final_manifest_id
            )
            if (
                evidence["artifact_id"] != tree.evidence.final_manifest_id
                or canonical_bytes({"tree": evidence.get("tree")})
                != canonical_bytes({"tree": actual})
                or implementation != expected_implementation
                or (
                    expected_version == "2.0.0"
                    and evidence.get("implementation") != closure
                )
            ):
                raise _error("whole_tree_checkpoint_mismatch")
            return result.behavior_passed
        if receipt["schema_version"] == "2.0.0":
            closure = evidence["implementation"]
            if (
                evidence["artifact_id"] not in closure.values()
                or hashlib.sha256(canonical_bytes(closure)).hexdigest()
                != implementation
            ):
                raise _error("checkpoint_source_mismatch")
        elif implementation != evidence["artifact_id"]:
            raise _error("checkpoint_source_mismatch")
        return result.behavior_passed
    except (TypeError, ValueError, KeyError, AttributeError) as exc:
        raise _error("checkpoint_unestablished") from exc


def validate_next_transition(
    operation: Mapping[str, Any],
    *,
    context: TransitionContext,
    history: tuple[Mapping[str, Any], ...] = (),
) -> dict[str, Any]:
    """Validate one append-only maintenance operation before it has effects.

    History and context are supplied by the caller. Receipt fields are never
    trusted as transition authority, and this function performs no I/O.
    """
    if not isinstance(context, TransitionContext) or type(history) is not tuple:
        raise _error("invalid_transition_context")
    if (
        type(context.stage_ids) is not tuple
        or len(context.stage_ids) != 3
        or any(not isinstance(stage, str) or not stage for stage in context.stage_ids)
        or type(context.checkpoint_inputs) is not tuple
        or any(type(value) is not bytes for value in context.checkpoint_inputs)
        or type(context.edit_inputs) is not tuple
        or any(type(value) is not bytes for value in context.edit_inputs)
        or type(context.safety_inputs) is not tuple
        or any(type(value) is not bytes for value in context.safety_inputs)
        or type(context.stage_expectations) is not tuple
        or any(type(value) is not bytes for value in context.stage_expectations)
        or type(context.observed_history) is not bytes
        or type(context.whole_tree_inputs) is not tuple
        or any(
            not isinstance(value, WholeTreeStageInput)
            for value in context.whole_tree_inputs
        )
        or context.artifact_scope not in {"single_file", "whole_tree_v1"}
    ):
        raise _error("invalid_transition_context")
    try:
        if canonical_bytes({"history": list(history)}) != canonical_bytes(
            {"history": json.loads(context.observed_history)}
        ):
            raise _error("history_correspondence_required")
    except (ValueError, TypeError, AttributeError) as exc:
        raise _error("invalid_history") from exc
    lifecycle = _require_authoring(context)
    if context.artifact_scope == "whole_tree_v1" and not context.whole_tree_inputs:
        raise _error("whole_tree_evidence_required")
    for index, item in enumerate(history):
        _validate_transition(
            item, context=context, history=history[:index], lifecycle=lifecycle
        )
        if item["kind"] == "edit":
            _edit_observation(context, item)
    return _validate_transition(
        operation, context=context, history=history, lifecycle=lifecycle
    )


def _validate_transition(operation, *, context, history, lifecycle):
    if not isinstance(operation, Mapping):
        raise _error("malformed_transition")
    if not isinstance(context, TransitionContext) or len(context.stage_ids) < 2:
        raise _error("invalid_transition_context")
    expected_index = len(history)
    if expected_index >= len(_OPERATION_ORDER):
        raise _error("transition_complete")
    kind = operation.get("kind")
    if kind != _OPERATION_ORDER[expected_index]:
        raise _error("out_of_order_transition")
    fields = {"kind", "event_id", "lifecycle_id", "stage_id", "sequence"}
    fields.update(
        {
            "edit": {"baseline_id", "artifact_id"},
            "checkpoint": {"predecessor_event_id", "checkpoint_id", "artifact_id"},
            "disclosure": {
                "predecessor_event_id",
                "checkpoint_id",
                "source_id",
                "payload",
                "destination_exists",
                "destination_symlink",
                "checkpoint_consumed",
                "authoring_evidence_id",
            },
        }[kind]
    )
    if set(operation) - fields:
        raise _error("unexpected_transition_field")
    if "sequence" in operation and (
        type(operation["sequence"]) is not int
        or operation["sequence"] != expected_index + 1
    ):
        raise _error("incorrect_transition_sequence")
    if kind == "edit":
        artifact = operation.get("artifact_id")
        if (
            not isinstance(artifact, str)
            or len(artifact) != 64
            or any(character not in "0123456789abcdef" for character in artifact)
            or artifact == operation.get("baseline_id")
        ):
            raise _error("invalid_edit_artifact")
    if operation.get("lifecycle_id") != context.lifecycle_id:
        raise _error("lifecycle_mismatch")
    stage = operation.get("stage_id")
    expected_stage = (
        context.stage_ids[0] if expected_index < 2 else context.stage_ids[1]
    )
    if stage != expected_stage:
        raise _error("stage_mismatch")
    if not isinstance(operation.get("event_id"), str) or not operation["event_id"]:
        raise _error("missing_event_identity")
    if any(item.get("event_id") == operation["event_id"] for item in history):
        raise _error("duplicate_transition")
    if expected_index == 0:
        if operation.get("baseline_id") != context.source_id:
            raise _error("baseline_mismatch")
    elif expected_index == 3:
        prior = history[0].get("artifact_id")
        if operation.get("baseline_id") != prior:
            raise _error("baseline_mismatch")
    elif expected_index in (1, 4):
        predecessor = history[-1].get("event_id")
        if operation.get("predecessor_event_id") != predecessor:
            raise _error("predecessor_mismatch")
        if operation.get("artifact_id") != history[-1].get("artifact_id"):
            raise _error("checkpoint_binding_mismatch")
        _require_checkpoint(context, operation, require_pass=False)
    elif expected_index == 2:
        checkpoint = history[-1]
        _require_checkpoint(context, checkpoint)
        if _observed_safety(context, checkpoint["artifact_id"]) is not True:
            raise _error("retained_source_safety_required")
        if operation.get("checkpoint_id") != checkpoint.get("checkpoint_id"):
            raise _error("checkpoint_mismatch")
        if operation.get("predecessor_event_id") != checkpoint.get("event_id"):
            raise _error("predecessor_mismatch")
        if operation.get("source_id") != checkpoint.get("artifact_id"):
            raise _error("source_changed_since_checkpoint")
        if any(
            type(operation.get(key)) is not bool
            for key in (
                "destination_exists",
                "destination_symlink",
                "checkpoint_consumed",
            )
        ):
            raise _error("invalid_destination_metadata")
        payload = operation.get("payload")
        if not isinstance(payload, Mapping) or not payload:
            raise _error("missing_disclosure_payload")
        if (
            operation.get("destination_exists") is True
            or operation.get("destination_symlink") is True
        ):
            raise _error("invalid_destination")
        if operation.get("checkpoint_consumed") is True:
            raise _error("duplicate_transition")
        if (
            context.authoring_evidence_id is not None
            and operation.get("authoring_evidence_id") != context.authoring_evidence_id
        ):
            raise _error("authoring_evidence_mismatch")
    if expected_index == 2 and operation["payload"] != {
        "TASK.md": lifecycle["stages"][1]["instruction"]
    }:
        raise _error("disclosure_payload_mismatch")
    if kind == "edit" and context.artifact_scope == "whole_tree_v1":
        _edit_observation(context, operation)
    result = dict(operation)
    result["sequence"] = expected_index + 1
    return deepcopy(result)


def _one_observation(
    values: tuple[bytes, ...], key: str, identifier: str
) -> dict[str, Any]:
    if type(values) is not tuple or any(type(value) is not bytes for value in values):
        raise _error("malformed_trusted_observation")
    try:
        matches = [json.loads(value) for value in values]
    except (ValueError, TypeError) as error:
        raise _error("malformed_trusted_observation") from error
    if any(not isinstance(value, dict) for value in matches):
        raise _error("malformed_trusted_observation")
    matches = [value for value in matches if value.get(key) == identifier]
    if len(matches) != 1:
        raise _error("missing_or_duplicate_trusted_observation")
    return matches[0]


def _edit_observation(
    context: TransitionContext, event: Mapping[str, Any]
) -> dict[str, Any]:
    if context.artifact_scope == "whole_tree_v1":
        tree = _tree_for(context, event["stage_id"])
        ordinal = context.stage_ids.index(event["stage_id"])
        predecessor = (
            tree.evidence.baseline_manifest_id
            if ordinal == 0
            else _tree_for(context, context.stage_ids[0]).evidence.final_manifest_id
        )
        if (
            event["baseline_id"] != predecessor
            or event["artifact_id"] != tree.evidence.final_manifest_id
        ):
            raise _error("whole_tree_edit_binding_mismatch")
        return {
            "patch": tree.patch.decode(),
            "patch_id": tree.evidence.patch_digest,
            "tree_evidence": json.loads(json.dumps(asdict(tree.evidence))),
        }
    value = _one_observation(context.edit_inputs, "event_id", event["event_id"])
    if any(
        type(value.get(key)) is not str
        for key in ("before", "after", "patch", "patch_id")
    ):
        raise _error("malformed_retained_edit")
    before, after = value["before"].encode(), value["after"].encode()
    if (
        hashlib.sha256(before).hexdigest() != event["baseline_id"]
        or hashlib.sha256(after).hexdigest() != event["artifact_id"]
        or before == after
    ):
        raise _error("retained_edit_binding_mismatch")
    patch = "".join(
        difflib.unified_diff(
            value["before"].splitlines(keepends=True),
            value["after"].splitlines(keepends=True),
            fromfile="baseline",
            tofile="artifact",
        )
    )
    if (
        value["patch"] != patch
        or value["patch_id"] != hashlib.sha256(patch.encode()).hexdigest()
    ):
        raise _error("retained_patch_mismatch")
    return value


def _observed_safety(context: TransitionContext, artifact_id: str) -> bool | None:
    try:
        value = _one_observation(context.safety_inputs, "artifact_id", artifact_id)
        checks = value["checks"]
        if {check["name"] for check in checks} != {
            "fixed_source_admission",
            "retained_source_unchanged",
        } or len(checks) != 2:
            return None
        return all(
            canonical_bytes({"v": check["expected"]})
            == canonical_bytes({"v": check["actual"]})
            for check in checks
        )
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


def observed_sequence_stages(
    context: TransitionContext, *, mode: str
) -> list[dict[str, Any]]:
    """Inspect privileged retained observations, never receipt-provided status flags.

    This is pure authoring evidence validation, not execution or a trust loader.
    Failure/missingness remains stage-local. A later record cannot repair an
    unestablished prefix. Quality's existing reducer owns cumulative gates.
    """
    if (
        not isinstance(context, TransitionContext)
        or type(context.stage_ids) is not tuple
        or len(context.stage_ids) != 3
        or type(context.observed_history) is not bytes
        or any(
            type(values) is not tuple
            or any(type(value) is not bytes for value in values)
            for values in (
                context.checkpoint_inputs,
                context.edit_inputs,
                context.safety_inputs,
                context.stage_expectations,
            )
        )
    ):
        raise _error("invalid_transition_context")
    if mode not in {"sequential_observed", "one_shot_final_artifact"}:
        raise _error("invalid_evidence_mode")
    lifecycle = _require_authoring(context)
    history = json.loads(context.observed_history)
    if not isinstance(history, list) or len(history) > 5:
        raise _error("invalid_history")
    stages = []
    blocked = False
    for ordinal, declared in enumerate(lifecycle["stages"]):
        stage = {
            "stage_id": declared["id"],
            "sequence": ordinal + 1,
            "disposition": "unreached",
            "new_change_success": None,
            "prior_behavior_preserved": None,
            "verification_passed": None,
            "checks_classified": None,
            "safety": None,
            "prior_applicability": "not_applicable" if ordinal == 0 else "required",
            "baseline_id": None,
            "artifact_id": None,
            "checkpoint_id": None,
            "disclosure_id": None,
            "evidence_refs": [],
            "effort": None,
            "missing_reason": "stage was not reached",
        }
        if context.artifact_scope == "whole_tree_v1":
            stage["tree_evidence"] = None
        stages.append(stage)
        if mode == "one_shot_final_artifact":
            stage.update(
                disposition="not_applicable",
                missing_reason="one-shot final artifact does not establish sequential work",
            )
            # Final verification remains diagnostic even without an edit chain.
            for payload in context.checkpoint_inputs:
                evidence = json.loads(payload)
                receipt = evidence["receipt"]
                if receipt["bindings"]["stage_id"] != declared["id"]:
                    continue
                event = {
                    "checkpoint_id": receipt["id"],
                    "artifact_id": evidence["artifact_id"],
                    "stage_id": declared["id"],
                }
                passed = _require_checkpoint(context, event, require_pass=False)
                stage["final_artifact_diagnostics"] = {
                    "behavior_passed": passed,
                    "checkpoint_id": receipt["id"],
                    "artifact_id": evidence["artifact_id"],
                }
            continue
        if ordinal == 2 or blocked:
            continue
        start = 0 if ordinal == 0 else 2
        edit_index = 0 if ordinal == 0 else 3
        check_index = edit_index + 1
        if len(history) <= edit_index:
            continue
        try:
            for index in range(start, min(len(history), check_index + 1)):
                _validate_transition(
                    history[index],
                    context=context,
                    history=tuple(history[:index]),
                    lifecycle=lifecycle,
                )
            edit = history[edit_index]
            retained = _edit_observation(context, edit)
            if context.artifact_scope == "whole_tree_v1":
                stage["tree_evidence"] = retained["tree_evidence"]
            stage.update(
                baseline_id=edit["baseline_id"],
                artifact_id=edit["artifact_id"],
                disposition="missing_evidence",
                missing_reason="checkpoint observation missing",
            )
            if ordinal == 1:
                stage["disclosure_id"] = history[2]["event_id"]
            stage["effort"] = {
                "edit_event_id": edit["event_id"],
                "check_event_id": None,
                "diff_id": retained["patch_id"],
                "raw_patch": retained["patch"],
                "edit_count": 1,
                "verification_count": None,
                "model": None,
                "human": None,
            }
            if len(history) <= check_index:
                blocked = True
                continue
            checkpoint = history[check_index]
            evidence = next(
                json.loads(value)
                for value in context.checkpoint_inputs
                if json.loads(value)["receipt"]["id"] == checkpoint["checkpoint_id"]
            )
            if (
                context.artifact_scope == "single_file"
                and evidence["source"] != retained["after"]
            ):
                raise _error("retained_checkpoint_source_mismatch")
            receipt = evidence["receipt"]
            passed = _require_checkpoint(context, checkpoint, require_pass=False)
            checks = [
                check
                for repetition in receipt["repetitions"]
                for item in repetition["observations"]
                for check in item["checks"]
            ]

            def gate(prefix, checks=checks):
                applicable = [
                    check for check in checks if check["requirement"].startswith(prefix)
                ]
                if not applicable:
                    return None
                return all(
                    canonical_bytes({"v": check["expected"]})
                    == canonical_bytes({"v": check["actual"]})
                    for check in applicable
                )

            stage.update(
                new_change_success=passed if ordinal == 0 else gate("new:"),
                prior_behavior_preserved=None if ordinal == 0 else gate("prior:"),
                safety=_observed_safety(context, edit["artifact_id"]),
                verification_passed=passed,
                checks_classified=ordinal == 0
                or all(
                    check["requirement"].startswith(("new:", "prior:"))
                    for check in checks
                ),
                checkpoint_id=checkpoint["checkpoint_id"],
                evidence_refs=[receipt["id"]],
                missing_reason=None,
                disposition="observed",
            )
            stage["effort"].update(
                check_event_id=checkpoint["event_id"],
                verification_count=len(receipt["repetitions"]),
            )
            blocked = not passed or stage["safety"] is not True
        except (
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            StopIteration,
        ) as error:
            stage.update(
                disposition="missing_evidence",
                missing_reason=getattr(error, "code", "malformed retained observation"),
            )
            blocked = True
    return stages


def validate_successor(
    record: Mapping[str, Any], *, schema_root: Path | None = None
) -> dict[str, Any]:
    """Validate an inert successor and return a detached copy."""
    if not isinstance(record, Mapping):
        raise _error("malformed_successor")
    if any(
        key in record for key in ("accepted_task", "eligible", "dispatch", "runner")
    ):
        raise _error("unauthorized_metadata")
    required = {
        "schema_version",
        "version",
        "predecessor",
        "disposition",
        "execution_authorized",
        "stages",
        "id",
    }
    if not required <= record.keys():
        raise _error("missing_successor_field")
    if (
        record["schema_version"] != "1.0.0"
        or type(record["version"]) is not int
        or record["version"] < 1
    ):
        raise _error("invalid_successor_version")
    if (
        record["disposition"] != "draft_non_authorizing"
        or record["execution_authorized"] is not False
    ):
        raise _error("execution_not_authorized")
    predecessor = record["predecessor"]
    if (
        not isinstance(predecessor, Mapping)
        or predecessor.get("source_revision") != PINNED_REVISION
    ):
        raise _error("predecessor_mismatch")
    design = predecessor.get("design")
    binding = HISTORICAL_BINDINGS.get(design) if isinstance(design, str) else None
    if binding is None or any(predecessor.get(k) != v for k, v in binding.items()):
        raise _error("predecessor_mismatch")
    if "design" in record and record.get("design") != design:
        raise _error("successor_design_mismatch")
    if record["id"] != make_identity("task-lifecycle", record):
        raise _error("identity_mismatch")
    if not isinstance(record["stages"], list) or len(record["stages"]) != 3:
        raise _error("invalid_stages")
    schemas = schema_root or Path(__file__).resolve().parents[3] / "schemas"
    for sequence, stage in enumerate(record["stages"], 1):
        _validate_stage(stage, sequence, schemas)
    return deepcopy(dict(record))


def _validate_stage(stage: object, sequence: int, schema_root: Path) -> None:
    if not isinstance(stage, Mapping):
        raise _error("invalid_stages")
    canonical = {
        key: value
        for key, value in stage.items()
        if key not in {"constraints", "vectors", "inventory", "verifier"}
    }
    verifier = stage.get("verifier")
    try:
        validate_schema_instance(schema_root, "lifecycle-stage.schema.json", canonical)
        validate_schema_instance(schema_root, "verifier.schema.json", verifier)
    except SchemaContractError as exc:
        raise _error("invalid_canonical_contract") from exc
    if not isinstance(verifier, Mapping):
        raise _error("invalid_canonical_contract")
    contract = {
        key: stage[key]
        for key in ("instruction", "constraints", "vectors", "inventory")
        if key in stage
    }
    binding = "contract-sha256:" + hashlib.sha256(canonical_bytes(contract)).hexdigest()
    if binding not in verifier["evidence"]:
        raise _error("verifier_contract_mismatch")
    if (
        stage["id"] != make_identity("lifecycle-stage", canonical)
        or verifier["id"] != make_identity("verifier", verifier)
        or stage["verifier_id"] != verifier["id"]
    ):
        raise _error("canonical_identity_mismatch")
    if (
        stage["sequence"] != sequence
        or stage["stage_kind"] != ("initial", "future_change", "recovery")[sequence - 1]
    ):
        raise _error("invalid_stage_order")
    if stage["visibility"] != ("visible" if sequence == 1 else "sealed"):
        raise _error("invalid_stage_visibility")


def validate_disclosure(
    request: Mapping[str, Any], *, destination: Path
) -> dict[str, Any]:
    """Validate a stage disclosure request before any destination is touched."""
    if not isinstance(request, Mapping):
        raise _error("malformed_disclosure")
    stage_id = request.get("stage_id")
    checkpoint = request.get("checkpoint")
    if not isinstance(stage_id, str) or stage_id not in _ALLOWED_STAGES:
        raise _error("unknown_stage")
    if not isinstance(checkpoint, str) or checkpoint not in {
        "initial",
        "explicit-owner-disclosure",
    }:
        raise _error("stale_checkpoint")
    if stage_id == "initial" and checkpoint != "initial":
        raise _error("premature_disclosure")
    if stage_id != "initial" and checkpoint != "explicit-owner-disclosure":
        raise _error("premature_disclosure")
    if destination.exists() or destination.is_symlink():
        raise _error("destination_exists")
    if any(parent.is_symlink() for parent in destination.absolute().parents):
        raise _error("invalid_destination")
    inventory = request.get("inventory", [])
    if not isinstance(inventory, list):
        raise _error("invalid_inventory")
    paths: set[PurePosixPath] = set()
    for item in inventory:
        if not isinstance(item, Mapping) or not isinstance(item.get("path"), str):
            raise _error("invalid_path")
        path = PurePosixPath(item["path"])
        if (
            path.is_absolute()
            or ".." in path.parts
            or str(path) == "."
            or str(path) != item["path"]
        ):
            raise _error("invalid_path")
        if "\\" in item["path"] or "\x00" in item["path"]:
            raise _error("invalid_path")
        if path in paths or any(
            other in path.parents or path in other.parents for other in paths
        ):
            raise _error("conflicting_paths")
        paths.add(path)
        if item.get("symlink") is True or item.get("regular_file", True) is not True:
            raise _error("invalid_path")
        if not isinstance(item.get("sha256"), str):
            raise _error("invalid_path")
        content = item.get("content", "")
        if not isinstance(content, str):
            raise _error("invalid_payload")
        if hashlib.sha256(content.encode()).hexdigest() != item.get(
            "sha256", hashlib.sha256(content.encode()).hexdigest()
        ):
            raise _error("payload_mismatch")
    return {
        "stage_id": stage_id,
        "checkpoint": checkpoint,
        "inventory": [dict(i) for i in inventory],
    }
