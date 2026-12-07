"""Root acceptance regressions from the rejected first implementation."""

import pytest

from codequalitybench.quality.checks import normalize_sequential_evidence
from codequalitybench.validation.stage_delivery import (
    StageDeliveryError,
    TransitionContext,
    validate_next_transition,
)


def test_receipt_only_complete_verifier_failure_remains_failed():
    lifecycle = {
        "mode": "sequential_observed",
        "stages": [
            {
                "stage_id": "future",
                "sequence": 2,
                "disposition": "failed",
                "new_change_success": True,
                "prior_behavior_preserved": True,
                "safety": True,
                "verification_passed": False,
            }
        ],
    }
    stage = normalize_sequential_evidence(lifecycle)[0]
    assert stage.get("verification_passed") is False
    assert stage["cumulative_survival"] is False
    assert stage["disposition"] == "failed"
    assert stage["scoring_eligible"] is False
    assert stage["new_change_success"] is None
    assert stage["prior_behavior_preserved"] is None
    assert stage["safety"] is None


def test_pass_label_never_converts_observed_false_gates_to_true():
    lifecycle = {
        "mode": "sequential_observed",
        "stages": [
            {
                "stage_id": "fake",
                "sequence": 1,
                "disposition": "passed",
                "new_change_success": False,
                "prior_behavior_preserved": False,
                "safety": False,
            }
        ],
    }
    result = normalize_sequential_evidence(lifecycle)
    assert not any(stage.get("cumulative_survival") is True for stage in result)
    assert not any(stage.get("safety") is True for stage in result)


def test_fabricated_checkpoint_without_authoring_transaction_cannot_disclose():
    context = TransitionContext("life", ("initial", "future"), "starter")
    history = (
        {"kind": "edit", "event_id": "e1", "artifact_id": "a1"},
        {
            "kind": "checkpoint",
            "event_id": "e2",
            "checkpoint_id": "c1",
            "artifact_id": "a1",
            "established": True,
            "cumulative_survival": True,
        },
    )
    with pytest.raises(StageDeliveryError):
        validate_next_transition(
            {
                "kind": "disclosure",
                "lifecycle_id": "life",
                "stage_id": "future",
                "event_id": "e3",
                "checkpoint_id": "c1",
                "predecessor_event_id": "e2",
                "payload": {"future": "bytes"},
            },
            context=context,
            history=history,
        )
