"""Offline reconciliation of reviewed authority inputs and eligibility records.

Restrictive validators only; they select no execution authority and grant none.
"""

from __future__ import annotations

import ast
import hashlib
import re
from collections.abc import Mapping
from dataclasses import asdict
from pathlib import Path

from codequalitybench.identity import (
    verify_identity,
)
from codequalitybench.validation.diagnostics import Diagnostic
from codequalitybench.validation.private_pilot_contract import (
    EXPECTED_TASK_SLUGS,
    HISTORICAL_POLICY_PATH,
    POLICY_PATH,
    PREPARED_TASK_IDS,
    PRIVATE_PILOT_ID,
    PrivatePilotError,
    _load_json,
    load_yaml_mapping,
)
from codequalitybench.validation.private_pilot_credit import (
    _first_compatibility_difference,
)


def validate_exact_live_policy_repository(root: Path) -> list[Diagnostic]:
    """Validate the historical ten-cell compatibility policy entirely offline.

    This check reads only repository-owned non-secret declarations. It performs
    no credential lookup, reservation, runner start, network access, or workload
    execution.
    """

    from codequalitybench.pilot.live_policy import (
        LIVE_AUTHORIZATION_VERSION,
        LIVE_PILOT_POLICY,
        PREDECESSOR_POLICY_SHA256,
        TASK_IDENTITIES,
    )

    LIVE_PILOT_POLICY.validate()
    task_ids = {
        slug: (task_identity, lifecycle_identity)
        for slug, task_identity, lifecycle_identity in TASK_IDENTITIES
    }
    for slug, expected in task_ids.items():
        task_root = root / "benchmarks" / "tasks" / slug / "metadata"
        task = _load_json(task_root / "task.json")
        lifecycle = _load_json(task_root / "lifecycle.json")
        if (task.get("id"), lifecycle.get("id")) != expected:
            raise PrivatePilotError(f"accepted task identity drifted: {slug}")

    retained_path = (
        root / "specs/012-promote-medium-study/evidence/retained-results.yaml"
    )
    retained = load_yaml_mapping(retained_path)
    if retained.get("policy_identity") != LIVE_PILOT_POLICY.policy_id:
        raise PrivatePilotError("retained results policy identity mismatch")
    if retained.get("authorization_version") != LIVE_AUTHORIZATION_VERSION:
        raise PrivatePilotError("retained results authorization version mismatch")
    if retained.get("matrix_digest") != LIVE_PILOT_POLICY.matrix_digest:
        raise PrivatePilotError("retained results matrix digest mismatch")
    expected_retained = [asdict(item) for item in LIVE_PILOT_POLICY.retained_results]
    if retained.get("retained_results") != expected_retained:
        raise PrivatePilotError("retained result identities are missing or changed")
    accounting = retained.get("accounting_treatment")
    if not isinstance(accounting, Mapping) or accounting != {
        "historical_usage_and_cost_reporting": "included_with_original_provenance",
        "prospective_profile_reservation_caps": "excluded_no_new_reservation",
        "prospective_study_reservation_caps": "excluded_no_new_reservation",
        "prospective_attempts_consumed": 0,
        "refund_or_credit_inference": "prohibited",
        "ambiguity": "deny",
    }:
        raise PrivatePilotError("retained result accounting treatment is ambiguous")

    safety = (root / HISTORICAL_POLICY_PATH).read_text(encoding="utf-8")
    required_policy_text = (
        "Active authorization version:** `ten-cell-replicate-0004`",
        "four Terra xhigh, four Sol medium, and two Luna max",
        "historical_non_executable",
        "maximum concurrency `2`",
        "No LLM judge",
        "Execution authorized by tracked repository artifacts:** false",
    )
    if not all(fragment in safety for fragment in required_policy_text):
        raise PrivatePilotError("binding safety policy is incomplete or stale")

    archived_safety = (
        root
        / "archive/private-pilot-history/private-pilot-v1-luna-replicate-0003/docs/safety.md"
    )
    archived_digest = (
        f"sha256:{hashlib.sha256(archived_safety.read_bytes()).hexdigest()}"
    )
    if archived_digest != PREDECESSOR_POLICY_SHA256:
        raise PrivatePilotError("predecessor policy bytes are missing or changed")
    predecessor = load_yaml_mapping(
        root / "specs/010-luna-only-pilot/authorization.yaml"
    )
    if (
        predecessor.get("status") != "historical_non_authorizing"
        or predecessor.get("superseded_by") != LIVE_AUTHORIZATION_VERSION
    ):
        raise PrivatePilotError("predecessor authorization remains active or ambiguous")

    matrix_path = root / "specs/012-promote-medium-study/evidence/policy-matrix.yaml"
    if matrix_path.exists():
        matrix = load_yaml_mapping(matrix_path)
        if matrix.get("matrix_digest") != LIVE_PILOT_POLICY.matrix_digest:
            raise PrivatePilotError("policy matrix digest mismatch")
        if matrix.get("cells") != [asdict(cell) for cell in LIVE_PILOT_POLICY.cells]:
            raise PrivatePilotError("policy matrix membership is missing or changed")
    return []


def _validate_reviewed_authority_inputs(root: Path, safety: str) -> None:
    """Compare existing structured evidence with the trusted policy/eligibility boundary.

    Compatibility is a disposition record, not an authorization registry. The
    ten-cell historical/prospective projection stays intact, while only the two
    simple fixtures can pass the independent constitutional eligibility gate.
    """
    from codequalitybench.pilot.live_policy import (
        LIVE_AUTHORIZATION_VERSION,
        LIVE_PILOT_POLICY,
        TASK_IDENTITIES,
    )
    from codequalitybench.validation.repository_policy import EXPECTED_PRIVATE_TASKS

    feature = root / "specs/022-reconcile-authority-eligibility"
    constitution = load_yaml_mapping(root / ".autospec/constitution.yaml")
    if constitution.get("constitution") != {
        "project_name": "FactoryFlowBench",
        "version": "7.0.0",
        "ratified": "2026-08-26",
        "last_amended": "2026-09-11",
    }:
        raise PrivatePilotError(
            ".autospec/constitution.yaml: reviewed identity differs"
        )
    principles = constitution.get("principles")
    if not isinstance(principles, list):
        raise PrivatePilotError(
            ".autospec/constitution.yaml: principles must be a list"
        )
    corpus_rules = [
        item
        for item in principles
        if isinstance(item, Mapping) and item.get("id") == "PRIN-005"
    ]
    if len(corpus_rules) != 1:
        raise PrivatePilotError(
            ".autospec/constitution.yaml: unique corpus principle required"
        )
    expected_exceptions = [
        (
            "Invented illustrative mocks remain non-executable examples. Unaccepted "
            "candidate designs remain outside the accepted corpus; a private experimental "
            "run follows PRIN-013 without promoting the task."
        ),
        (
            "Exactly the two explicitly named private-pilot task fixtures may be accepted "
            "as local, immutable, non-public task records only after every PRIN-005 and "
            "PRIN-006 authoring gate, independent governance review, contamination and "
            "license review, and revision-bound evidence receipt passes. The acceptance "
            "must identify the task and pilot scope, preserve all provenance, and does "
            "not authorize any provider, credential, runtime, container, agent, model, "
            "or benchmark action."
        ),
    ]
    if corpus_rules[0].get("exceptions") != expected_exceptions:
        raise PrivatePilotError(
            ".autospec/constitution.yaml: reviewed corpus exceptions differ"
        )
    if EXPECTED_PRIVATE_TASKS != PREPARED_TASK_IDS or len(PREPARED_TASK_IDS) != 2:
        raise PrivatePilotError(
            "reviewed eligibility requires exactly two simple fixtures"
        )
    compatibility = load_yaml_mapping(feature / "compatibility.yaml")
    if set(compatibility) != {
        "feature",
        "decision_id",
        "status",
        "execution_authorized",
        "maintainer",
        "approved_at",
        "review_status",
        "constitutional_scope",
        "operational_compatibility",
        "bindings",
    }:
        raise PrivatePilotError(
            "compatibility.yaml: missing or unknown disposition fields"
        )
    if compatibility.get("execution_authorized") is not False:
        raise PrivatePilotError(
            "compatibility.yaml: execution_authorized must be literal false"
        )
    expected = {
        "decision_id": "D-001",
        "status": "approved_two_fixture_disposition",
        "execution_authorized": False,
        "constitutional_scope": {
            "version": "4.1.0",
            "accepted_task_fixtures": list(EXPECTED_TASK_SLUGS),
            "medium_disposition": "rejected_as_constitutionally_ineligible_pending_reviewed_amendment",
        },
        "operational_compatibility": {
            "policy_source": POLICY_PATH.as_posix(),
            "policy_identity": PRIVATE_PILOT_ID,
            "authorization_version": LIVE_AUTHORIZATION_VERSION,
            "disposition": "prospective_policy_cells_are_not_admissible_without_constitutional_eligibility",
            "fallback": "prohibited",
        },
    }
    difference = _first_compatibility_difference(
        expected,
        {key: compatibility[key] for key in expected if key in compatibility},
        "compatibility.yaml",
    )
    if difference:
        raise PrivatePilotError(
            f"reviewed non-authorizing disposition differs: {difference}"
        )

    # Dispositions bind individual historical bytes, never runtime authority.
    inventory = load_yaml_mapping(feature / "source-inventory.json")
    source_bindings = {item["path"]: item for item in inventory["immutable_baseline"]}
    source_bindings.update({item["path"]: item for item in inventory["sources"]})
    bindings = compatibility.get("bindings")
    if not isinstance(bindings, list) or len(bindings) != len(source_bindings):
        raise PrivatePilotError(
            "compatibility.yaml: individual binding coverage differs"
        )
    seen: set[str] = set()
    for binding in bindings:
        if not isinstance(binding, Mapping):
            raise PrivatePilotError("compatibility.yaml: binding must be a mapping")
        path = binding.get("source_path")
        if not isinstance(path, str) or path not in source_bindings or path in seen:
            raise PrivatePilotError("compatibility.yaml: unknown or duplicate binding")
        seen.add(path)
        source = source_bindings[path]
        medium_history = (
            path.startswith("benchmarks/tasks/medium-")
            or path == "benchmarks/tasks/README.md"
        )
        expected_disposition = (
            "reject_current_eligibility"
            if medium_history
            else "supersede_explanation"
            if "successor_identity" in binding
            else "preserve"
        )
        if binding.get("disposition") != expected_disposition:
            raise PrivatePilotError(
                f"compatibility.yaml: binding disposition differs for {path}"
            )
        if "successor_identity" in binding:
            digest = hashlib.sha256((root / path).read_bytes()).hexdigest()
            if (
                binding.get("successor_digest") != digest
                or binding["successor_identity"] != f"sha256:{digest}"
                or digest == source["sha256"]
                or path in {item["path"] for item in inventory["immutable_baseline"]}
                or path == "docs/private-harbor-ec2-single-policy.json"
            ):
                raise PrivatePilotError(
                    f"compatibility.yaml: invalid binding successor for {path}"
                )
        if (
            binding.get("source_identity") != f"git:{inventory['revision']}:{path}"
            or binding.get("source_revision") != inventory["revision"]
            or binding.get("source_digest") != source["sha256"]
            or not binding.get("owner")
            or source.get("owner", binding["owner"]) != binding["owner"]
            or binding.get("disposition")
            not in {"preserve", "reject_current_eligibility", "supersede_explanation"}
            or binding.get("review_reference")
            != "decision-record.md#d-001-approved-two-fixture-disposition"
            or binding.get("independent_review")
            != "pending_root_governance_security_review"
            or binding.get("execution_authorized") is not False
            or "non-authorizing" not in binding.get("rationale", "")
        ):
            raise PrivatePilotError(
                f"compatibility.yaml: invalid binding receipt for {path}"
            )

    # This existing check binds all four preserved task/lifecycle identities and
    # historical result identities. It never treats the medium packages as new
    # accepted corpus or imports their implementation Python.
    validate_exact_live_policy_repository(root)
    task_root = root / "benchmarks/tasks"
    stored = {path.name for path in task_root.iterdir() if path.is_dir()}
    if stored != {item[0] for item in TASK_IDENTITIES}:
        raise PrivatePilotError(
            "benchmarks/tasks: exact reviewed and preserved fixture inventory differs"
        )
    for slug, task_identity, _ in TASK_IDENTITIES:
        task_path = root / "benchmarks/tasks" / slug / "metadata/task.json"
        task = _load_json(task_path)
        if (
            not verify_identity(task, expected_kind="task")
            or task.get("id") != task_identity
        ):
            raise PrivatePilotError(f"{task_path}: immutable task identity differs")
        if slug in PREPARED_TASK_IDS and (
            task.get("evaluation_eligible") is not True
            or task.get("non_executable") is not True
        ):
            raise PrivatePilotError(
                f"{task_path}: accepted fixture must remain eligible and inert"
            )

    matrix_path = root / "specs/012-promote-medium-study/evidence/policy-matrix.yaml"
    matrix = load_yaml_mapping(matrix_path)
    if matrix.get("execution_authorized") is not False:
        raise PrivatePilotError(
            f"{matrix_path}: execution_authorized must be literal false"
        )
    if set(matrix) != {
        "classification",
        "format_version",
        "policy_identity",
        "authorization_version",
        "authorization_status",
        "execution_authorized",
        "matrix_digest",
        "canonical_order",
        "profile_distribution",
        "accepted_task_bindings",
        "controls",
        "per_cell_limits",
        "profile_cost_caps",
        "study_limits",
        "dag_runtime",
        "cells",
        "cell_identities",
        "retained_result_identities",
        "representative_denied_combinations",
        "side_effect_observation",
    }:
        raise PrivatePilotError(f"{matrix_path}: missing or unknown projection fields")
    expected_matrix = {
        "policy_identity": LIVE_PILOT_POLICY.policy_id,
        "authorization_version": LIVE_AUTHORIZATION_VERSION,
        "authorization_status": "active",
        "execution_authorized": False,
        "canonical_order": "profile_terra_then_sol_then_luna__task_registry_order",
        "accepted_task_bindings": [
            {
                "task_id": slug,
                "task_identity": task_id,
                "lifecycle_identity": lifecycle_id,
            }
            for slug, task_id, lifecycle_id in TASK_IDENTITIES
        ],
        "cells": [asdict(cell) for cell in LIVE_PILOT_POLICY.cells],
    }
    difference = _first_compatibility_difference(
        expected_matrix,
        {key: matrix[key] for key in expected_matrix if key in matrix},
        str(matrix_path),
    )
    if difference:
        raise PrivatePilotError(
            f"non-authorizing policy projection differs: {difference}"
        )

    # Legacy receipts bind their historical section, not the new operator policy.
    # This is compatibility validation only and cannot activate a legacy runner.
    safety = safety.split("## Historical compatibility policy\n", 1)[-1]
    # Parse only the published field and ordered-table grammar, not arbitrary prose.
    for label, value in (
        ("Policy identity", f"`{PRIVATE_PILOT_ID}`"),
        ("Stable policy identity", f"`{PRIVATE_PILOT_ID}`"),
        ("Active authorization version", f"`{LIVE_AUTHORIZATION_VERSION}`"),
        ("Status", "current, sole active policy scope"),
        (
            "Predecessor",
            "`luna-replicate-0003`, archived historical and non-authorizing",
        ),
        ("Authority owner", "this file"),
        ("Execution authorized by tracked repository artifacts", "false"),
    ):
        values = re.findall(
            r"^- \*\*" + re.escape(label) + r":\*\* (.*)$", safety, re.MULTILINE
        )
        if values != [value]:
            raise PrivatePilotError(
                f"{HISTORICAL_POLICY_PATH}: missing, duplicate or changed {label}"
            )
    rows = [
        [column.strip().strip("`") for column in line.strip("|").split("|")]
        for line in safety.splitlines()
        if re.match(r"^\|\s*[0-9]+\s*\|", line)
    ]
    expected_rows = [
        [str(index), cell.task_id, cell.model, cell.reasoning_effort, cell.replicate_id]
        for index, cell in enumerate(LIVE_PILOT_POLICY.cells, 1)
    ]
    if rows != expected_rows:
        raise PrivatePilotError(
            f"{HISTORICAL_POLICY_PATH}: exact ordered prospective cells differ"
        )


def validate_authority_eligibility_consistency(root: Path) -> list[Diagnostic]:
    """Check the reviewed corpus boundary without changing policy identities.

    The legacy study policy remains an immutable, non-authorizing projection. This
    validator checks the small set of explicit claims that can affect scope,
    rather than attempting to interpret arbitrary prose.
    """

    from codequalitybench.validation.validators import validate_governance_source_claims

    diagnostics = validate_governance_source_claims(root)
    if any(item.code == "FFB-GOVERNANCE-PATH" for item in diagnostics):
        return diagnostics
    decision_path = (
        root / "specs/022-reconcile-authority-eligibility/decision-record.md"
    )
    inventory_path = (
        root / "specs/022-reconcile-authority-eligibility/source-inventory.json"
    )
    policy_path = root / "src/codequalitybench/pilot/live_policy.py"
    selector_path = root / "src/codequalitybench/pilot/policy.py"
    safety_path = root / HISTORICAL_POLICY_PATH
    predecessor_path = root / "specs/028-practical-operator-policy/previous-safety.md"
    try:
        decision = decision_path.read_text(encoding="utf-8")
        inventory = load_yaml_mapping(inventory_path)
        policy = policy_path.read_text(encoding="utf-8")
        selector = selector_path.read_text(encoding="utf-8")
        safety = safety_path.read_text(encoding="utf-8")
        predecessor = predecessor_path.read_text(encoding="utf-8")
    except (OSError, ValueError) as exc:
        return [Diagnostic("FFB-AUTHORITY-SCOPE", str(decision_path), str(exc))]

    # The moved record must stay byte-identical to the retained 028 predecessor.
    if not safety.split("## Historical compatibility policy\n", 1)[-1].endswith(
        predecessor
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-AUTHORITY-HISTORY",
                str(safety_path),
                "historical compatibility record differs from the retained predecessor",
            )
        )

    required_decision = (
        "D-001 approved two-fixture disposition",
        "exactly the two named simple fixtures",
        "Medium task and profile combinations are prospective",
        "This record grants no execution",
    )
    for marker in required_decision:
        if marker not in decision:
            diagnostics.append(
                Diagnostic(
                    "FFB-AUTHORITY-SCOPE",
                    str(decision_path),
                    f"missing approved scope marker: {marker}",
                )
            )
    if (
        inventory.get("status") != "approved_two_fixture_disposition"
        or inventory.get("execution_authorized") is not False
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-AUTHORITY-INVENTORY",
                str(inventory_path),
                "inventory must preserve the approved two-fixture, non-authorizing disposition",
            )
        )
    # Static editorial assertions are not semantic enforcement or authorization.
    judge_sentence = (
        "No LLM judge, opaque aggregate score, OpenRouter path, cloud execution, "
        "or public execution command is authorized."
    )
    if judge_sentence not in safety:
        diagnostics.append(
            Diagnostic(
                "FFB-AUTHORITY-JUDGE",
                str(safety_path),
                "editorial judge-denial assertion is missing or changed",
            )
        )

    # Never import or execute Python from a supplied repository. AST equality is
    # only a source-compatibility fence against the installed trusted checker.
    # Actual denial behavior is checked separately below and in direct tests.
    for candidate, text, code in (
        (policy_path, policy, "FFB-AUTHORITY-POLICY"),
        (selector_path, selector, "FFB-AUTHORITY-SELECTOR"),
    ):
        trusted_path = Path(__file__).parents[1] / "pilot" / candidate.name
        try:
            if ast.dump(ast.parse(text)) != ast.dump(
                ast.parse(trusted_path.read_text())
            ):
                raise PrivatePilotError(
                    "candidate source differs from trusted implementation"
                )
        except (OSError, SyntaxError, PrivatePilotError) as exc:
            diagnostics.append(Diagnostic(code, str(candidate), str(exc)))

    from codequalitybench.pilot import policy as trusted_selector
    from codequalitybench.pilot.live_policy import LIVE_PILOT_POLICY

    try:
        _validate_reviewed_authority_inputs(root, safety)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        diagnostics.append(Diagnostic("FFB-AUTHORITY-SCOPE", str(root), str(exc)))

    # Pure calls to repository-owned code only. No fixtures supply executable
    # functions and no successful metadata selection grants execution authority.
    requests = [
        asdict(cell)
        for cell in LIVE_PILOT_POLICY.cells
        if cell.task_id not in PREPARED_TASK_IDS
    ]
    if LIVE_PILOT_POLICY.cells:
        first = asdict(LIVE_PILOT_POLICY.cells[0])
        requests.extend(
            first | change
            for change in (
                {"task_id": "unknown"},
                {"profile_id": "unknown"},
                {"replicate_id": "historical"},
                {"replicate_id": "future"},
                {"execution_disposition": "historical_non_executable"},
                {"judge_authorized": True},
                {"authority": "decision-record.md"},
            )
        )
    for request in requests:
        try:
            trusted_selector.select_cell(request)
        except trusted_selector.PilotDenied:
            continue
        except (ValueError, TypeError, KeyError) as exc:
            diagnostics.append(
                Diagnostic(
                    "FFB-AUTHORITY-SELECTOR",
                    str(selector_path),
                    f"selector did not fail closed: {exc}",
                )
            )
            break
        diagnostics.append(
            Diagnostic(
                "FFB-AUTHORITY-SELECTOR",
                str(selector_path),
                "selector accepted an ineligible or nonallowlisted request",
            )
        )
        break
    return diagnostics
