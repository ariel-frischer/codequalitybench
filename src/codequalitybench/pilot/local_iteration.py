"""Private, fixed three-slot iteration admission. No runtime effects.

Receipts are trusted coordinator observations, not self-authenticating approval.
The caller verifies the actual user's batch approval and actual process, broker,
container and network absence. Missing logs never supply those observations.
Permanent state and predecessors are immutable and never cleaned up here.
"""

from __future__ import annotations

import json
import math
import os
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from codequalitybench.pilot.local_luna_contract import (
    SCOPE,
    digest,
    is_simple002_three_effort,
    simple002_effort_scope,
    validate_local_runtime,
    validate_operator_input,
)

BATCH_NAME = "iteration-batch.json"
SLOT_NAMES = ("iteration-1.json", "iteration-2.json", "iteration-3.json")
EVIDENCE_NAMES = (
    "runtime.json",
    "outcome.json",
    "cleanup.json",
    "broker-private/dispatch-owner.json",
    "broker-private/agent-outcome.json",
    "broker-private/requests.jsonl",
    "broker-private/terminal.json",
)
OPTIONAL_NAMES = frozenset(EVIDENCE_NAMES[-2:])


def _binding(value: Mapping[str, Any]) -> str:
    return digest(json.dumps(dict(value), sort_keys=True, allow_nan=False).encode())


def _present(path: Path) -> bool:
    return path.exists() or path.is_symlink()


def _chain(
    permanent: Path,
) -> tuple[list[tuple[Path, dict[str, Any]]], dict[str, Any] | None]:
    from codequalitybench.pilot.local_operator import _load, _private

    _private(permanent, directory=True)
    if _present(permanent / "REVOKED"):
        raise ValueError("local scope revoked")
    chain = []
    for name in ("attempt.json", "recovery.json", "second-attempt.json"):
        path = permanent / name
        _private(path)
        chain.append((path, _load(path)))
    _original, recovery, second = [marker for _, marker in chain]
    original_hash, recovery_hash, anchor_hash = [
        digest(p.read_bytes()) for p, _ in chain
    ]
    if (
        recovery.get("recovery_of") != original_hash
        or second.get("original_attempt_of") != original_hash
        or second.get("second_attempt_of") != recovery_hash
        or type(second.get("attempt_ordinal")) is not int
        or second["attempt_ordinal"] != 2
    ):
        raise ValueError("iteration anchor chain mismatch")
    batch = None
    batch_path = permanent / BATCH_NAME
    if _present(batch_path):
        _private(batch_path)
        batch = _load(batch_path)
        if (
            set(batch) != {"scope", "batch_approval", "max_attempts", "anchor_digest"}
            or batch.get("scope") != SCOPE
            or type(batch.get("max_attempts")) is not int
            or batch["max_attempts"] != 3
            or batch.get("anchor_digest") != anchor_hash
            or not isinstance(batch.get("batch_approval"), str)
            or not batch["batch_approval"].strip()
        ):
            raise ValueError("iteration batch mismatch")
    gap = False
    for ordinal, name in enumerate(SLOT_NAMES, 1):
        path = permanent / name
        if not _present(path):
            gap = True
            continue
        _private(path)
        marker = _load(path)
        if (
            gap
            or batch is None
            or marker.get("batch_digest") != digest(batch_path.read_bytes())
            or marker.get("batch_approval") != batch["batch_approval"]
            or type(marker.get("iteration_ordinal")) is not int
            or marker["iteration_ordinal"] != ordinal
            or marker.get("previous_marker_digest") != digest(chain[-1][0].read_bytes())
        ):
            raise ValueError("iteration predecessor chain mismatch")
        chain.append((path, marker))
    roots: list[Path] = []
    for _, marker in chain:
        if marker.get("scope") != SCOPE or marker.get("non_resumable") is not True:
            raise ValueError("iteration marker scope mismatch")
        run = Path(marker["evidence"])
        root = run.parent
        if run.name != "local-luna-low-0001" or any(
            root.is_relative_to(old) or old.is_relative_to(root) for old in roots
        ):
            raise ValueError("iteration roots overlap")
        roots.append(root)
    return chain, batch


def _prior_roots(chain: list[tuple[Path, dict[str, Any]]]) -> None:
    """Host-only admission checks. These paths are not mounted in the broker."""
    from codequalitybench.pilot.local_operator import _load, _private

    for _, marker in chain:
        run = Path(marker["evidence"])
        _private(run.parent, directory=True)
        if _present(run / "broker-private/REVOKED"):
            raise ValueError("prior scope revoked")
        terminal = run / "broker-private/terminal.json"
        if _present(terminal):
            _private(terminal)
            if _load(terminal).get("reason") == "user-revoked":
                raise ValueError("prior terminal scope revoked")


def validate_iteration_binding(runtime: Mapping[str, Any], permanent: Path) -> None:
    """Accept only the latest fixed slot, denying every predecessor binding.

    Root's existing broker selector calls this whenever BATCH_NAME exists, even
    before slot 1 exists. A batch without a slot admits no runtime.
    """
    chain, batch = _chain(permanent)
    marker = chain[-1][1]
    if (
        batch is None
        or len(chain) == 3
        or marker.get("binding") != runtime.get("manifest_digest")
        or marker.get("evidence") != runtime.get("run_dir")
        or _binding(runtime["operator_input"]) != marker["binding"]
        or runtime["operator_input"].get("conversation_reference")
        != batch["batch_approval"]
    ):
        raise ValueError("latest iteration binding mismatch")


def _prior_evidence(
    observation: dict[str, Any],
    previous: dict[str, Any],
    marker: dict[str, Any],
    policy: Path,
) -> None:
    from codequalitybench.pilot.local_operator import (
        _LOCAL_EXIT_STATUSES,
        _load,
        _private,
        _unique,
    )

    prior = Path(marker["evidence"])
    _private(prior, directory=True)
    hashes = observation.get("prior_evidence_digests")
    if not isinstance(hashes, dict) or set(hashes) != set(EVIDENCE_NAMES):
        raise ValueError("complete prior evidence bindings required")
    evidence: dict[str, Any] = {}
    journal = None
    for name in EVIDENCE_NAMES:
        source = prior / name
        if name in OPTIONAL_NAMES and not _present(source):
            if hashes[name] is not None:
                raise ValueError("absent prior evidence binding mismatch")
            evidence[name] = None
            continue
        _private(source)
        if hashes[name] != digest(source.read_bytes()):
            raise ValueError("prior evidence hash mismatch")
        if name == "broker-private/requests.jsonl":
            journal = [
                json.loads(line, object_pairs_hook=_unique)
                for line in source.read_text().splitlines()
            ]
        else:
            evidence[name] = _load(source)
    runtime = evidence["runtime.json"]
    validate_local_runtime(runtime | {"policy_path": str(policy)})
    owner = runtime["container_owner"]
    outcome, cleanup = evidence["outcome.json"], evidence["cleanup.json"]
    agent = evidence["broker-private/agent-outcome.json"]
    expected_scope = (
        simple002_effort_scope(previous["limits"]["reasoning_effort"])
        if is_simple002_three_effort(previous)
        else SCOPE
    )
    if (
        runtime["operator_input"] != previous
        or runtime["manifest_digest"] != marker["binding"]
        or runtime["run_dir"] != str(prior)
        or observation.get("container_owner") != owner
        or cleanup.get("owner") != owner
        or cleanup.get("status") != "owned-container-absence-verified"
        or cleanup.get("owned_network_status") != "absence-verified"
        or evidence["broker-private/dispatch-owner.json"]
        != {"binding": marker["binding"], "non_resumable": True}
        or agent.get("container_owner") != owner
        or agent.get("exit_status") not in _LOCAL_EXIT_STATUSES
        or (
            agent.get("exit_status") not in {"Submitted", "AgentError"}
            and (
                outcome.get("outcome") != "failed"
                or outcome.get("terminal_reason") != "agent-" + agent["exit_status"]
            )
        )
        or outcome.get("agent_exit_status") != agent["exit_status"]
        or outcome.get("outcome") not in {"completed", "failed"}
        or outcome.get("attempt_reserved") is not True
        or outcome.get("scope") != expected_scope
        or outcome.get("revision") != previous["revision"]
        or outcome.get("conversation_reference") != previous["conversation_reference"]
        or outcome.get("cleanup_status") != cleanup["status"]
        or outcome.get("owned_network_status") != cleanup["owned_network_status"]
        or outcome.get("terminal_reason") == "user-revoked"
    ):
        raise ValueError("prior terminal outcome or owned cleanup mismatch")
    terminal = evidence.get("broker-private/terminal.json")
    if terminal is not None and (
        not isinstance(terminal.get("reason"), str)
        or not terminal["reason"]
        or terminal["reason"] == "user-revoked"
        or terminal["reason"] != outcome.get("terminal_reason")
        or outcome["outcome"] != "failed"
    ):
        raise ValueError("prior terminal mismatch or revoked")
    if journal is None:
        if (
            terminal is not None
            or "accounting" in outcome
            or outcome.get("provider_requests") != "unknown-until-journal-read"
            or outcome["outcome"] != "failed"
            or agent["exit_status"] != "AgentError"
        ):
            raise ValueError("missing prior dispatch evidence mismatch")
        return
    if not 1 <= len(journal) <= 21:
        raise ValueError("bounded prior journal required")
    count, pending, ended = 0, False, False
    for row in journal:
        if ended:
            raise ValueError("prior journal continued after terminal")
        if (
            not isinstance(row, dict)
            or row.get("scope") != expected_scope
            or row.get("durable_attempt_reserved") is not True
            or type(row.get("provider_requests")) is not int
            or row.get("stop_reason") == "user-revoked"
        ):
            raise ValueError("prior journal scope mismatch or revoked")
        status = row.get("status")
        ended = status in {"terminal-denial", "finished"}
        if status == "reserved-before-transport" and not pending:
            count += 1
            pending = True
        elif status == "terminal-denial" or (
            status == "response-accounted" and pending
        ):
            pending = False
        elif status != "finished" or pending:
            raise ValueError("prior journal sequence mismatch")
        if row["provider_requests"] != count or not 0 <= count <= 10:
            raise ValueError("prior journal count mismatch")
    last = journal[-1]
    if (
        pending
        or outcome.get("accounting") != last
        or type(outcome.get("provider_requests")) is not int
        or outcome["provider_requests"] != count
        or (terminal is not None and last.get("stop_reason") != terminal["reason"])
        or (
            outcome["outcome"] == "completed"
            and (
                agent["exit_status"] != "Submitted"
                or terminal is not None
                or last.get("stop_reason") is not None
                or last.get("accounting_status") != "reported"
            )
        )
    ):
        raise ValueError("prior journal terminal outcome mismatch")


def reserve_iteration(
    receipt_path: Path, value: dict[str, Any], permanent: Path, policy: Path
) -> dict[str, Any]:
    """Validate trusted fresh receipt and consume one of exactly three slots.

    Receipt fields: scope, batch_approval, conversation_reference, max_attempts
    (integer 3), prior_marker_digest (raw bytes), prior_input (absolute path),
    prior_input_digest (raw bytes), prior_evidence_digests (exact EVIDENCE_NAMES,
    nullable only for absent journal/terminal), new_input_binding (sorted JSON),
    container_owner, observed_at_unix (finite, age 0..300s), observation_reference,
    controller_absent/broker_absent/containers_absent/networks_absent (true).
    All slots reuse batch_approval as the new input's conversation_reference.
    Caller performs normal input/revision/fixture admission before this helper,
    then creates run_dir and runtime only after successful exclusive reservation.
    """
    from codequalitybench.pilot.local_operator import (
        RUN_NAME,
        _exclusive_json,
        _load,
        _private,
    )

    chain, batch = _chain(permanent)
    _prior_roots(chain)
    ordinal = len(chain) - 2
    if ordinal > 3:
        raise ValueError("iteration batch exhausted")
    _private(receipt_path)
    observation = _load(receipt_path)
    fields = {
        "scope",
        "batch_approval",
        "conversation_reference",
        "max_attempts",
        "prior_marker_digest",
        "prior_input",
        "prior_input_digest",
        "prior_evidence_digests",
        "new_input_binding",
        "container_owner",
        "observed_at_unix",
        "observation_reference",
        "controller_absent",
        "broker_absent",
        "containers_absent",
        "networks_absent",
    }
    if set(observation) != fields:
        raise ValueError("iteration receipt fields mismatch")
    validate_operator_input(value, policy=policy.read_bytes())
    new_root = Path(value["evidence_root"])
    _private(new_root, directory=True)
    prior_path, marker = chain[-1]
    input_path = Path(observation["prior_input"])
    _private(input_path)
    previous = _load(input_path)
    validate_operator_input(previous, policy=policy.read_bytes())
    observed = observation["observed_at_unix"]
    if (
        observation["scope"] != SCOPE
        or observation["batch_approval"] != value["conversation_reference"]
        or observation["conversation_reference"] != value["conversation_reference"]
        or (
            batch is not None
            and observation["batch_approval"] != batch["batch_approval"]
        )
        or type(observation["max_attempts"]) is not int
        or observation["max_attempts"] != 3
        or observation["prior_marker_digest"] != digest(prior_path.read_bytes())
        or observation["prior_input_digest"] != digest(input_path.read_bytes())
        or marker["binding"] != _binding(previous)
        or marker["evidence"] != str(Path(previous["evidence_root"]) / RUN_NAME)
        or input_path.parent != Path(previous["evidence_root"])
        or observation["new_input_binding"] != _binding(value)
        or value["owner_uid"] != os.getuid()
        or any(
            previous[key] != value[key]
            for key in previous
            if key not in {"revision", "evidence_root", "conversation_reference"}
        )
        or any(
            new_root.is_relative_to(Path(old["evidence"]).parent)
            or Path(old["evidence"]).parent.is_relative_to(new_root)
            for _, old in chain
        )
        or new_root.is_relative_to(permanent)
        or permanent.is_relative_to(new_root)
        or not isinstance(observed, (int, float))
        or isinstance(observed, bool)
        or not math.isfinite(observed)
        or not 0 <= time.time() - observed <= 300
        or not isinstance(observation["observation_reference"], str)
        or not observation["observation_reference"].strip()
        or any(
            observation[key] is not True
            for key in (
                "controller_absent",
                "broker_absent",
                "containers_absent",
                "networks_absent",
            )
        )
    ):
        raise ValueError("iteration observation, scope or approval mismatch")
    _prior_evidence(observation, previous, marker, policy)
    descriptor = {
        "scope": SCOPE,
        "batch_approval": observation["batch_approval"],
        "max_attempts": 3,
        "anchor_digest": digest((permanent / "second-attempt.json").read_bytes()),
    }
    batch_path = permanent / BATCH_NAME
    if batch is None:
        # Concurrent contenders may lose here. Never retry admission internally.
        _exclusive_json(batch_path, descriptor)
    elif batch != descriptor:
        raise ValueError("iteration batch approval mismatch")
    result = {
        "scope": SCOPE,
        "non_resumable": True,
        "binding": _binding(value),
        "evidence": str(new_root / RUN_NAME),
        "iteration_ordinal": ordinal,
        "batch_approval": descriptor["batch_approval"],
        "batch_digest": digest(batch_path.read_bytes()),
        "previous_marker_digest": digest(prior_path.read_bytes()),
        "observation": observation,
        "observation_digest": digest(receipt_path.read_bytes()),
    }
    # Recheck revocation and immutable predecessor selection before consuming.
    current, _ = _chain(permanent)
    _prior_roots(current)
    if (
        current != chain
        or digest(prior_path.read_bytes()) != observation["prior_marker_digest"]
    ):
        raise ValueError("iteration predecessor changed")
    _exclusive_json(permanent / SLOT_NAMES[ordinal - 1], result)
    return result
