from __future__ import annotations

import ast
import hashlib
import json
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from codequalitybench.graders.contracts import DIAGNOSTIC_DIMENSIONS, WEAK_PROXIES
from codequalitybench.identity import verify_identity
from codequalitybench.validation.compatibility import (
    CompatibilityContractError,
    validate_compatibility_matrix,
    validate_observability_compatibility_matrix,
)
from codequalitybench.validation.diagnostics import Diagnostic, ValidationReport, report
from codequalitybench.validation.observability import validate_observability_repository
from codequalitybench.validation.private_pilot import validate_private_pilot_repository
from codequalitybench.validation.private_pilot_authority import (
    validate_authority_eligibility_consistency,
)
from codequalitybench.validation.readiness import validate_readiness
from codequalitybench.validation.repository_drafts import (
    validate_repository_task_drafts,
)
from codequalitybench.validation.repository_policy import validate_repository_policy
from codequalitybench.validation.research_policy import validate_research_policy
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_set,
)
from codequalitybench.validation.study_packages import validate_pilot_study_packages
from codequalitybench.validation.towncrier_evidence import validate_towncrier_evidence
from codequalitybench.validation.traceability import validate_traceability


class DocumentError(ValueError):
    pass


def load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise DocumentError(str(exc)) from exc
    if not isinstance(value, dict):
        raise DocumentError("top-level document must be an object")
    return value


def _read_text(path: Path) -> tuple[str | None, list[Diagnostic]]:
    try:
        return path.read_text(), []
    except OSError as exc:
        return None, [Diagnostic("FFB-REFOCUS-READ", str(path), str(exc))]


def _validate_schema_registry(root: Path) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    registry_path = root / "schemas" / "registry.json"
    try:
        registry = load_json(registry_path)
    except DocumentError as exc:
        return [Diagnostic("FFB-SCHEMA-REGISTRY", str(registry_path), str(exc))]
    try:
        matrix = registry.get("compatibility_matrix")
        if not isinstance(matrix, dict):
            raise CompatibilityContractError("compatibility_matrix must be an object")
        validate_compatibility_matrix(matrix)
    except CompatibilityContractError as exc:
        diagnostics.append(
            Diagnostic("FFB-SCHEMA-COMPATIBILITY", str(registry_path), str(exc))
        )
    try:
        observability_matrix = registry.get("observability_compatibility_matrix")
        if not isinstance(observability_matrix, dict):
            raise CompatibilityContractError(
                "observability_compatibility_matrix must be an object"
            )
        validate_observability_compatibility_matrix(observability_matrix)
    except CompatibilityContractError as exc:
        diagnostics.append(
            Diagnostic("FFB-OBSERVABILITY-COMPATIBILITY", str(registry_path), str(exc))
        )
    if not all(
        registry.get(key) is True
        for key in ("canonical", "runtime_neutral", "language_neutral")
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-SCHEMA-BOUNDARY",
                str(registry_path),
                "registry neutrality flags must be true",
            )
        )
    entries = registry.get("schemas")
    if not isinstance(entries, list):
        return diagnostics + [
            Diagnostic(
                "FFB-SCHEMA-ENTRIES", str(registry_path), "schemas must be a list"
            )
        ]
    raw_registered_paths = [
        entry.get("path") for entry in entries if isinstance(entry, dict)
    ]
    registered_paths = [path for path in raw_registered_paths if isinstance(path, str)]
    schema_paths = sorted(
        path.name for path in (root / "schemas").glob("*.schema.json")
    )
    if (
        len(registered_paths) != len(raw_registered_paths)
        or len(registered_paths) != len(set(registered_paths))
        or sorted(registered_paths) != schema_paths
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-SCHEMA-COVERAGE",
                str(registry_path),
                "registry must contain every canonical schema path exactly once",
            )
        )
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            diagnostics.append(
                Diagnostic(
                    "FFB-SCHEMA-ENTRY", str(registry_path), "invalid schema entry"
                )
            )
            continue
        path = root / "schemas" / entry["path"]
        try:
            schema = load_json(path)
        except DocumentError as exc:
            diagnostics.append(Diagnostic("FFB-SCHEMA-PARSE", str(path), str(exc)))
            continue
        if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
            diagnostics.append(
                Diagnostic(
                    "FFB-SCHEMA-DRAFT", str(path), "must use JSON Schema Draft 2020-12"
                )
            )
        version_contract = schema.get("properties", {}).get("schema_version", {})
        if (
            isinstance(version_contract, dict)
            and "const" in version_contract
            and entry.get("version") != version_contract["const"]
        ):
            diagnostics.append(
                Diagnostic(
                    "FFB-SCHEMA-VERSION",
                    str(path),
                    "registry version must match the schema_version constant",
                )
            )
        forbidden = {"harbor", "pier", "swebench", "locus", "python", "provider"}
        required = schema.get("required", [])
        if isinstance(required, list) and forbidden.intersection(required):
            diagnostics.append(
                Diagnostic(
                    "FFB-SCHEMA-RUNNER",
                    str(path),
                    "canonical required fields are runner-specific",
                )
            )
    try:
        validate_schema_set(root / "schemas")
    except SchemaContractError as exc:
        diagnostics.append(
            Diagnostic("FFB-SCHEMA-COMPILE", str(root / "schemas"), str(exc))
        )
    return diagnostics


def validate_conditional_policy_claim(
    root: Path, *, evaluated_at: datetime
) -> list[Diagnostic]:
    """Classify the singular record, never select, refresh, or activate it.

    Time is supplied by the offline caller, not a wall clock or operator service.
    Even a temporally current record has no independent authority over PRIN-005.
    """
    from codequalitybench.validation.private_pilot_contract import load_yaml_mapping

    path = root / "docs/private-harbor-ec2-single-policy.json"
    classification = "missing"
    if path.exists():
        try:
            record = load_yaml_mapping(path)
            start = datetime.fromisoformat(record["valid_from"])
            end = datetime.fromisoformat(record["expires_at"])
            if start.tzinfo is None or end.tzinfo is None:
                raise ValueError("timezone required")
            if (
                start >= end
                or record.get("policy_id") != "private-harbor-ec2-single-v2"
                or record.get("status") not in {"active", "historical"}
            ):
                classification = "contradictory"
            elif record["status"] == "historical":
                classification = "historical"
            elif evaluated_at < start:
                classification = "future"
            elif evaluated_at >= end:
                classification = "stale"
            else:
                classification = "current_but_constitutionally_ineligible"
        except (OSError, ValueError, TypeError, KeyError):
            classification = "unparseable"
    return [
        Diagnostic(
            "FFB-GOVERNANCE-TEMPORAL",
            str(path),
            f"role=conditional operational record; owner=fprx; classification={classification}; "
            "non-authorizing; no selection, refresh, fallback, or approval reuse",
        )
    ]


def _scope_paragraphs(text: str) -> tuple[str, ...]:
    """Bounded source-compatibility fence, not a natural-language authority parser."""
    text = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
    return tuple(
        " ".join(paragraph.split())
        for paragraph in re.split(r"\n\s*\n", text)
        if re.search(
            r"pilot|fixture|authoriz|judge|replicate|policy|eligib",
            paragraph,
            re.IGNORECASE,
        )
    )


def validate_governance_source_claims(root: Path) -> list[Diagnostic]:
    """Fence the already inventoried sources against exact compatibility receipts.

    Prose and AST comparison only detect drift. Actual scope/admission behavior
    remains owned by the existing policy checks and injected selector tests.
    Historical files use the original inventory digests, not current prose.
    """
    from codequalitybench.validation.private_pilot_contract import load_yaml_mapping

    inventory_path = Path(
        "specs/022-reconcile-authority-eligibility/source-inventory.json"
    )
    try:
        inventory = load_yaml_mapping(root / inventory_path)
        compatibility = load_yaml_mapping(
            root / inventory_path.parent / "compatibility.yaml"
        )
    except (OSError, ValueError) as exc:
        return [
            Diagnostic(
                "FFB-GOVERNANCE-SOURCE",
                str(root / inventory_path),
                f"missing or unparseable provenance receipt; non-authorizing: {exc}",
            )
        ]
    try:
        immutable = {
            item["path"]: item["sha256"] for item in inventory["immutable_baseline"]
        }
        sources = {item["path"]: item for item in inventory["sources"]}
        receipts = {item["source_path"]: item for item in compatibility["bindings"]}
    except (TypeError, KeyError):
        return [
            Diagnostic(
                "FFB-GOVERNANCE-SOURCE",
                str(root / inventory_path),
                "unparseable individual source/binding receipt; non-authorizing",
            )
        ]
    diagnostics: list[Diagnostic] = []
    try:
        declared_sources = inventory["sources"]
        if not isinstance(declared_sources, list) or len(declared_sources) != 35:
            raise ValueError("exact 35-source ownership inventory required")
        seen: set[str] = set()
        for source in declared_sources:
            relative = source["path"]
            if relative in seen or relative not in sources:
                raise ValueError("unknown or duplicate source owner binding")
            seen.add(relative)
            receipt = receipts[relative]
            if any(
                source.get(field) != receipt[receipt_field]
                for field, receipt_field in (
                    ("owner", "owner"),
                    ("role", "source_role"),
                    ("revision", "source_revision"),
                    ("sha256", "source_digest"),
                )
            ) or source.get("disposition") != (
                "preserve immutable source; apply approved two-fixture disposition; non-authorizing"
            ):
                raise ValueError(
                    f"{relative}: ownership, role, or revision-bound disposition differs"
                )
    except (OSError, ValueError, TypeError, KeyError) as exc:
        diagnostics.append(
            Diagnostic(
                "FFB-GOVERNANCE-OWNERSHIP",
                str(root / inventory_path),
                f"role=provenance only; owner=source owners unchanged; classification=contradictory; non-authorizing: {exc}",
            )
        )
    for relative in sorted(set(immutable) | set(sources)):
        path = root / relative
        source = sources.get(relative, {})
        role = source.get("role", "immutable historical binding")
        owner = source.get("owner", "historical artifact owner; no ownership transfer")
        code = (
            "FFB-GOVERNANCE-HISTORY"
            if relative in immutable
            else "FFB-GOVERNANCE-SOURCE"
        )
        classification = "historical" if relative in immutable else "contradictory"
        try:
            if not path.resolve().is_relative_to(root.resolve()):
                diagnostics.append(
                    Diagnostic(
                        "FFB-GOVERNANCE-PATH",
                        str(path),
                        f"role={role}; owner={owner}; classification=foreign; non-authorizing; source escapes candidate ownership",
                    )
                )
                continue
            candidate = path.read_bytes()
            if relative in immutable:
                matches = hashlib.sha256(candidate).hexdigest() == immutable[relative]
            else:
                if path.suffix == ".py":
                    claim = ast.dump(ast.parse(candidate))
                elif path.suffix == ".md":
                    claim = json.dumps(_scope_paragraphs(candidate.decode()))
                else:
                    claim = json.dumps(load_yaml_mapping(path), sort_keys=True)
                matches = (
                    hashlib.sha256(claim.encode()).hexdigest()
                    == receipts[relative]["current_claim_digest"]
                )
            if matches:
                continue
        except FileNotFoundError:
            classification = "missing"
        except (OSError, ValueError, SyntaxError, TypeError, KeyError):
            classification = "unparseable"
        diagnostics.append(
            Diagnostic(
                code,
                str(path),
                f"role={role}; owner={owner}; classification={classification}; "
                "scope/identity differs from the reviewed source; non-authorizing",
            )
        )
        if relative == "docs/private-harbor-ec2-single-policy.json":
            # Revision-bound classification of the preserved expired record.
            diagnostics.extend(
                validate_conditional_policy_claim(
                    root, evaluated_at=datetime(2026, 9, 5, tzinfo=UTC)
                )
            )
    return diagnostics


def _validate_governance_ownership(root: Path) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    paths = {
        "constitution": root / ".autospec" / "constitution.yaml",
        "safety": root / "docs" / "safety.md",
        "roadmap": root / "ROADMAP.md",
        "agents": root / "AGENTS.md",
        "claude": root / "CLAUDE.md",
    }
    texts: dict[str, str] = {}
    for name, path in paths.items():
        text, read_diagnostics = _read_text(path)
        diagnostics.extend(read_diagnostics)
        if text is not None:
            texts[name] = text.lower()
    if len(texts) != len(paths):
        return diagnostics

    constitution = texts["constitution"]
    required_constitution = (
        "this constitution does not authorize a specific live evaluation",
        "versioned safety policy",
        "roadmap",
        "task lifecycle",
        "execution trajectory",
    )
    forbidden_constitution = (
        "pilot-python-" + "parcel-status-v1",
        "mini-swe-agent",
        "gpt-5.6-luna",
        "chatgpt oauth",
        "chatgpt-oauth",
        "xhigh",
        "at most three lifetime attempts",
    )
    if any(phrase not in constitution for phrase in required_constitution) or any(
        phrase in constitution for phrase in forbidden_constitution
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-GOVERNANCE-CONSTITUTION",
                str(paths["constitution"]),
                "constitution must contain durable principles without active allowlist details",
            )
        )

    safety = texts["safety"]
    if any(
        phrase not in safety
        for phrase in (
            "current policy identity:",
            "status:** active policy",
            "authority owner:** this file",
            "sole current private pilot policy",
            "no fallback",
        )
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-GOVERNANCE-SAFETY",
                str(paths["safety"]),
                "active authorization must remain explicit, versioned, and fail closed",
            )
        )

    roadmap = " ".join(texts["roadmap"].split())
    if any(
        phrase not in roadmap
        for phrase in (
            "single public planning owner",
            "does not authorize any evaluation",
            "bead status",
            "must fail closed before side effects",
        )
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-GOVERNANCE-ROADMAP",
                str(paths["roadmap"]),
                "roadmap and Bead state must remain planning-only and non-authorizing",
            )
        )

    for name in ("agents", "claude"):
        if "docs/safety.md" not in texts[name]:
            diagnostics.append(
                Diagnostic(
                    "FFB-GOVERNANCE-INSTRUCTIONS",
                    str(paths[name]),
                    "repository instructions must identify docs/safety.md as the authorization source",
                )
            )
    return diagnostics


def _validate_experiment_refocus(root: Path) -> list[Diagnostic]:
    path = root / "schemas" / "experiment.schema.json"
    try:
        schema = load_json(path)
    except DocumentError as exc:
        return [Diagnostic("FFB-REFOCUS-EXPERIMENT", str(path), str(exc))]

    expected_controls = {
        "workflow_comparison": (
            "outer_workflow",
            {
                "task_lifecycle_id",
                "repository_snapshot",
                "environment",
                "tools",
                "permissions",
                "budgets",
                "model",
                "inner_harness",
            },
        ),
        "model_comparison": (
            "model",
            {
                "task_lifecycle_id",
                "repository_snapshot",
                "environment",
                "tools",
                "permissions",
                "budgets",
                "outer_workflow",
                "inner_harness",
            },
        ),
        "harness_comparison": (
            "inner_harness",
            {
                "task_lifecycle_id",
                "repository_snapshot",
                "environment",
                "tools",
                "permissions",
                "budgets",
                "outer_workflow",
                "model",
            },
        ),
    }
    branches = schema.get("allOf")
    if not isinstance(branches, list):
        return [
            Diagnostic(
                "FFB-REFOCUS-PHASES", str(path), "study phase branches are missing"
            )
        ]
    by_kind: dict[str, dict[str, Any]] = {}
    for branch in branches:
        if not isinstance(branch, dict):
            continue
        try:
            kind = branch["if"]["properties"]["study_kind"]["const"]
        except (KeyError, TypeError):
            continue
        if isinstance(kind, str):
            by_kind[kind] = branch

    diagnostics: list[Diagnostic] = []
    for kind, (treatment, controls) in expected_controls.items():
        then = by_kind.get(kind, {}).get("then", {})
        properties = then.get("properties", {}) if isinstance(then, dict) else {}
        actual_treatment = properties.get("treatment_kind", {}).get("const")
        actual_controls = set(properties.get("controls", {}).get("required", ()))
        excluded = properties.get("controls", {}).get("not", {}).get("required", ())
        if (
            actual_treatment != treatment
            or actual_controls != controls
            or excluded != [treatment]
        ):
            diagnostics.append(
                Diagnostic(
                    "FFB-REFOCUS-CONTROLS",
                    str(path),
                    f"{kind} must vary only {treatment} and require every non-treatment control",
                )
            )

    interaction = by_kind.get("interaction_generalization", {}).get("then", {})
    interaction_properties = (
        interaction.get("properties", {}) if isinstance(interaction, dict) else {}
    )
    varied_factors = schema.get("properties", {}).get("varied_factors", {})
    if (
        interaction_properties.get("treatment_kind", {}).get("const") != "multiple"
        or varied_factors.get("minItems") != 2
        or "interpretation_limit" not in interaction.get("required", ())
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-REFOCUS-INTERACTION",
                str(path),
                "interaction studies must disclose multiple varied factors and an interpretation limit",
            )
        )
    return diagnostics


def _validate_lifecycle_compatibility(root: Path) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    registry_path = root / "schemas" / "registry.json"
    try:
        registry = load_json(registry_path)
        task = load_json(root / "schemas" / "task.schema.json")
        lifecycle = load_json(root / "schemas" / "task-lifecycle.schema.json")
        execution = load_json(
            root / "schemas" / "agent-execution-trajectory.schema.json"
        )
    except DocumentError as exc:
        return [Diagnostic("FFB-REFOCUS-LIFECYCLE", str(registry_path), str(exc))]

    if "task_lifecycle_id" not in task.get(
        "required", ()
    ) or "trajectory_id" in task.get("properties", {}):
        diagnostics.append(
            Diagnostic(
                "FFB-REFOCUS-TERMINOLOGY",
                str(root / "schemas" / "task.schema.json"),
                "new task records must reference task lifecycle identity, not legacy trajectory identity",
            )
        )
    if not {
        "repository_snapshot_id",
        "seal_policy",
        "stage_ids",
    } <= set(lifecycle.get("required", ())):
        diagnostics.append(
            Diagnostic(
                "FFB-REFOCUS-LIFECYCLE",
                str(root / "schemas" / "task-lifecycle.schema.json"),
                "task lifecycle must own the sealed ordered change scenario",
            )
        )
    identity_role = execution.get("properties", {}).get("identity_role", {})
    if (
        "treatment_outcome_id" not in execution.get("required", ())
        or identity_role.get("const") != "provenance_only"
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-REFOCUS-EXECUTION-TRAJECTORY",
                str(root / "schemas" / "agent-execution-trajectory.schema.json"),
                "agent execution trajectory must remain provenance for one treatment outcome",
            )
        )

    compatibility = registry.get("compatibility", {})
    expected_dispositions = {
        "legacy_trajectory_schema": "frozen",
        "legacy_trajectory_stage_schema": "frozen",
        "legacy_task_trajectory_field": "governed_translation",
        "legacy_trajectory_as_execution_provenance": "rejected",
        "result_schema_1_x": "superseded",
        "scoring_schema_1_x": "superseded",
    }
    if any(
        not isinstance(compatibility.get(key), dict)
        or compatibility[key].get("disposition") != disposition
        for key, disposition in expected_dispositions.items()
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-REFOCUS-COMPATIBILITY",
                str(registry_path),
                "legacy lifecycle, trajectory, result, and scoring meanings need explicit dispositions",
            )
        )
    return diagnostics


def _validate_quality_refocus(root: Path) -> list[Diagnostic]:
    result_path = root / "schemas" / "result.schema.json"
    scoring_path = root / "schemas" / "scoring.schema.json"
    try:
        result_schema = load_json(result_path)
        scoring_schema = load_json(scoring_path)
    except DocumentError as exc:
        return [Diagnostic("FFB-REFOCUS-QUALITY", str(result_path), str(exc))]

    diagnostics: list[Diagnostic] = []
    result_required = set(result_schema.get("required", ()))
    result_properties = set(result_schema.get("properties", {}))
    if not set(DIAGNOSTIC_DIMENSIONS) <= result_required & result_properties:
        diagnostics.append(
            Diagnostic(
                "FFB-REFOCUS-QUALITY-DIMENSIONS",
                str(result_path),
                "every gate-first quality and resource dimension must remain separately required",
            )
        )
    pareto = result_schema.get("properties", {}).get("pareto_axes", {})
    if pareto.get("const") != ["quality", "cost", "latency", "human_effort"]:
        diagnostics.append(
            Diagnostic(
                "FFB-REFOCUS-PARETO",
                str(result_path),
                "quality, cost, latency, and human effort must remain visible Pareto axes",
            )
        )
    scoring_properties = scoring_schema.get("properties", {})
    weak_proxies = scoring_properties.get("weak_proxies", {}).get("properties", {})
    if not set(WEAK_PROXIES) <= set(weak_proxies) or any(
        proxy.get("properties", {}).get("diagnostic_only", {}).get("const") is not True
        for proxy in weak_proxies.values()
        if isinstance(proxy, dict)
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-REFOCUS-WEAK-PROXIES",
                str(scoring_path),
                "weak analyzer proxies must remain explicit and diagnostic-only",
            )
        )
    if scoring_properties.get("aggregate_score_required", {}).get("const") is not False:
        diagnostics.append(
            Diagnostic(
                "FFB-REFOCUS-NO-AGGREGATE",
                str(scoring_path),
                "the canonical quality contract cannot require an aggregate score",
            )
        )

    scoring_judge = scoring_properties.get("llm_judge", {})
    expected_judge = {
        "optional": True,
        "diagnostic_only": True,
        "can_set_gates": False,
        "can_replace_maintainers": False,
        "calibration_required": True,
    }
    scoring_judge_properties = scoring_judge.get("properties", {})
    result_judge = result_schema.get("properties", {}).get("llm_judge", {})
    result_judge_branches = result_judge.get("oneOf", ())
    result_judge_object = next(
        (
            branch
            for branch in result_judge_branches
            if isinstance(branch, dict) and branch.get("type") == "object"
        ),
        {},
    )
    result_judge_properties = result_judge_object.get("properties", {})
    if any(
        scoring_judge_properties.get(key, {}).get("const") is not expected
        for key, expected in expected_judge.items()
    ) or any(
        result_judge_properties.get(key, {}).get("const") is not expected
        for key, expected in {
            "diagnostic_only": True,
            "can_set_gates": False,
            "can_replace_maintainers": False,
        }.items()
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-REFOCUS-JUDGE-ISOLATION",
                str(scoring_path),
                "LLM judge evidence must be optional, calibrated, diagnostic-only, and unable to set gates or replace maintainers",
            )
        )
    return diagnostics


def _validate_refocus_contracts(root: Path) -> list[Diagnostic]:
    """Validate feature-003 semantics using static repository artifacts only."""

    return [
        *_validate_governance_ownership(root),
        *_validate_experiment_refocus(root),
        *_validate_lifecycle_compatibility(root),
        *_validate_quality_refocus(root),
    ]


def _validate_mock_record(path: Path, record: dict[str, Any]) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    required_flags = {
        "illustrative_only": True,
        "non_benchmark": True,
        "evaluation_eligible": False,
        "non_executable": True,
        "invented_origin": True,
        "external_code_copied": False,
    }
    for key, expected in required_flags.items():
        if record.get(key) is not expected:
            diagnostics.append(
                Diagnostic("FFB-MOCK-FLAG", str(path), f"{key} must be {expected!r}")
            )
    if not verify_identity(record, expected_kind="illustrative-mock"):
        diagnostics.append(
            Diagnostic(
                "FFB-MOCK-IDENTITY", str(path), "mock identity does not match content"
            )
        )
    nested_kinds = {
        "snapshot": "repository-snapshot",
        "provenance": "corpus-provenance",
        "trajectory": "trajectory",
        "verifier": "verifier",
        "task": "task",
    }
    for key, kind in nested_kinds.items():
        value = record.get(key)
        if not isinstance(value, dict) or not verify_identity(
            value, expected_kind=kind
        ):
            diagnostics.append(
                Diagnostic("FFB-MOCK-NESTED-ID", str(path), f"invalid {key} identity")
            )
    stages = record.get("stages")
    if not isinstance(stages, list) or not stages:
        diagnostics.append(
            Diagnostic("FFB-MOCK-STAGES", str(path), "mock stages are missing")
        )
    else:
        orders = [item.get("order") for item in stages if isinstance(item, dict)]
        if orders != list(range(1, len(stages) + 1)):
            diagnostics.append(
                Diagnostic(
                    "FFB-MOCK-STAGE-ORDER", str(path), "stage order must be contiguous"
                )
            )
        for item in stages:
            if not isinstance(item, dict) or not verify_identity(
                item, expected_kind="trajectory-stage"
            ):
                diagnostics.append(
                    Diagnostic("FFB-MOCK-STAGE-ID", str(path), "invalid stage identity")
                )
    return diagnostics


def _validate_mocks(root: Path) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    manifest_path = root / "benchmarks" / "mocks" / "manifest.json"
    try:
        manifest = load_json(manifest_path)
    except DocumentError as exc:
        return [Diagnostic("FFB-MOCK-MANIFEST", str(manifest_path), str(exc))]
    entries = manifest.get("records")
    paths = sorted((root / "benchmarks" / "mocks").glob("illustrative-*/mock.json"))
    if (
        manifest.get("count") != 2
        or not isinstance(entries, list)
        or len(entries) != 2
        or len(paths) != 2
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-MOCK-COUNT",
                str(manifest_path),
                "exactly two standalone mocks are required",
            )
        )
        return diagnostics
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
            diagnostics.append(
                Diagnostic(
                    "FFB-MOCK-ENTRY", str(manifest_path), "invalid mock manifest entry"
                )
            )
            continue
        path = manifest_path.parent / entry["path"]
        try:
            record = load_json(path)
        except DocumentError as exc:
            diagnostics.append(Diagnostic("FFB-MOCK-PARSE", str(path), str(exc)))
            continue
        if entry.get("id") != record.get("id"):
            diagnostics.append(
                Diagnostic(
                    "FFB-MOCK-MANIFEST-ID", str(path), "manifest identity mismatch"
                )
            )
        diagnostics.extend(_validate_mock_record(path, record))
    real_files = [
        path
        for path in (root / "benchmarks" / "tasks").rglob("*")
        if path.is_file() and path.name != "README.md"
    ]
    allowed_private_tasks = {
        root / "benchmarks" / "tasks" / name
        for name in PRIVATE_PILOT_CANDIDATES | PROMOTED_MEDIUM_CANDIDATES
    }
    unauthorized_files = [
        path
        for path in real_files
        if not any(
            path.is_relative_to(task_root) for task_root in allowed_private_tasks
        )
    ]
    if unauthorized_files:
        diagnostics.append(
            Diagnostic(
                "FFB-CORPUS-NONEMPTY",
                "benchmarks/tasks",
                "only the four reviewed private task trees may be present",
            )
        )
    return diagnostics


def _validate_example_previews(root: Path) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    examples_root = root / "examples"
    expected_names = ["illustrative-001", "illustrative-002"]
    required_files = {
        "README.md",
        "question-visible.md",
        "author-only-next-stage.md",
        "workflow-crossing.md",
        "quality-evidence.md",
        "temporary-repository/tree.txt",
    }
    directories = (
        sorted(
            path.name
            for path in examples_root.iterdir()
            if path.is_dir() and path.name.startswith("illustrative-")
        )
        if examples_root.is_dir()
        else []
    )
    if directories != expected_names:
        diagnostics.append(
            Diagnostic(
                "FFB-EXAMPLE-COUNT",
                str(examples_root),
                "exactly two static example preview directories are required",
            )
        )
        return diagnostics

    for name in expected_names:
        example = examples_root / name
        paths = {
            path.relative_to(example).as_posix()
            for path in example.rglob("*")
            if path.is_file()
        }
        missing = sorted(required_files - paths)
        if missing:
            diagnostics.append(
                Diagnostic(
                    "FFB-EXAMPLE-FILES",
                    str(example),
                    f"missing required preview files: {', '.join(missing)}",
                )
            )

        readme_path = example / "README.md"
        try:
            readme = readme_path.read_text()
        except OSError as exc:
            diagnostics.append(
                Diagnostic("FFB-EXAMPLE-README", str(readme_path), str(exc))
            )
        else:
            mock_path = f"benchmarks/mocks/{name}/mock.json"
            if "NON-EXECUTABLE" not in readme or mock_path not in readme:
                diagnostics.append(
                    Diagnostic(
                        "FFB-EXAMPLE-BOUNDARY",
                        str(readme_path),
                        "preview must declare NON-EXECUTABLE and link its mock",
                    )
                )

        repository_preview = example / "temporary-repository"
        for path in repository_preview.rglob("*"):
            if path.is_symlink():
                diagnostics.append(
                    Diagnostic(
                        "FFB-EXAMPLE-SYMLINK",
                        str(path),
                        "temporary repository previews must not contain symlinks",
                    )
                )
                continue
            if not path.is_file():
                continue
            if path.suffix not in {".md", ".txt"}:
                diagnostics.append(
                    Diagnostic(
                        "FFB-EXAMPLE-TYPE",
                        str(path),
                        "temporary repository previews allow only .md and .txt files",
                    )
                )
            if path.stat().st_mode & 0o111:
                diagnostics.append(
                    Diagnostic(
                        "FFB-EXAMPLE-MODE",
                        str(path),
                        "temporary repository preview files must not be executable",
                    )
                )
    return diagnostics


EXPECTED_CANDIDATES = {
    "simple-001-diagnostic-bag": ("simple", "Python", "diagnostics"),
    "simple-002-canonical-header-map": ("simple", "Go", "protocol-metadata"),
    "medium-001-deterministic-dag-scheduler": (
        "medium",
        "TypeScript",
        "dependency-scheduling",
    ),
    "medium-002-idempotent-event-projection": (
        "medium",
        "Python",
        "event-projection",
    ),
    "difficult-001-crash-safe-job-journal": (
        "difficult",
        "Go",
        "durable-state",
    ),
    "difficult-002-incremental-artifact-cache": (
        "difficult",
        "Rust",
        "incremental-build-cache",
    ),
    "medium-003-config-publication": (
        "medium",
        "Go",
        "configuration-publication",
    ),
    "medium-004-layered-config": (
        "medium",
        "TypeScript",
        "configuration-resolution",
    ),
}

PRIVATE_PILOT_CANDIDATES = frozenset(
    {"simple-001-diagnostic-bag", "simple-002-canonical-header-map"}
)
PROMOTED_MEDIUM_CANDIDATES = frozenset(
    {
        "medium-001-deterministic-dag-scheduler",
        "medium-002-idempotent-event-projection",
    }
)

CANDIDATE_REQUIRED_FILES = {
    "candidate.json",
    "README.md",
    "task/question.md",
    "trajectory/author-only.md",
    "verifier/plan.md",
    "quality/plan.md",
    "provenance.md",
    "review-checklist.md",
    "repository/tree.txt",
}

NEW_STATIC_CANDIDATE_API_FILES = {
    "medium-003-config-publication": "repository/src/api.go.txt",
    "medium-004-layered-config": "repository/src/api.ts.txt",
}


def _validate_new_static_preview(candidate: Path, api_file: str) -> list[Diagnostic]:
    """Check inert file and disclosure boundaries, not semantic task acceptance."""
    diagnostics: list[Diagnostic] = []
    preview = {
        "task/question.md",
        "repository/README.md",
        "repository/CONTRACT.md",
        "repository/tree.txt",
        "repository/test/README.md",
        api_file,
    }
    paths = list(candidate.rglob("*"))
    actual = {
        path.relative_to(candidate).as_posix()
        for path in paths
        if path.is_file() and path.relative_to(candidate).parts[0] == "repository"
    } | {"task/question.md"}
    if actual != preview:
        diagnostics.append(
            Diagnostic(
                "FFB-CANDIDATE-PREVIEW",
                str(candidate),
                "new static designs require exactly the declared initial preview files",
            )
        )
    forbidden = (
        "rollback",
        "no_previous",
        "remove_namespace",
        "sealed_followup",
        "verifier_plan",
        "reference_plan",
        "author-only",
        "go-03",
        "ts-03",
    )
    for path in paths:
        if path.is_symlink():
            diagnostics.append(
                Diagnostic(
                    "FFB-CANDIDATE-SYMLINK",
                    str(path),
                    "new static packages must not contain symlinks",
                )
            )
            continue
        if not path.is_file():
            continue
        relative = path.relative_to(candidate).as_posix()
        if relative != "candidate.json" and path.suffix not in {".md", ".txt"}:
            diagnostics.append(
                Diagnostic(
                    "FFB-CANDIDATE-TYPE",
                    str(path),
                    "new static packages allow only metadata JSON and inert text",
                )
            )
        if path.stat().st_mode & 0o111:
            diagnostics.append(
                Diagnostic(
                    "FFB-CANDIDATE-MODE",
                    str(path),
                    "new static package files must not be executable",
                )
            )
        if relative in preview:
            try:
                text = path.read_text().lower()
            except (OSError, UnicodeError) as exc:
                diagnostics.append(
                    Diagnostic("FFB-CANDIDATE-READ", str(path), str(exc))
                )
                continue
            if any(marker in text for marker in forbidden):
                diagnostics.append(
                    Diagnostic(
                        "FFB-CANDIDATE-DISCLOSURE",
                        str(path),
                        "initial preview contains author-only future or verification material",
                    )
                )
    return diagnostics


def _validate_candidate_designs(root: Path) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    candidates_root = root / "candidates"
    directories = (
        sorted(path.name for path in candidates_root.iterdir() if path.is_dir())
        if candidates_root.is_dir()
        else []
    )
    if directories != sorted(EXPECTED_CANDIDATES):
        diagnostics.append(
            Diagnostic(
                "FFB-CANDIDATE-COUNT",
                str(candidates_root),
                "exactly eight authorized candidate directories are required",
            )
        )

    records: list[dict[str, Any]] = []
    for name in directories:
        candidate = candidates_root / name
        if name in NEW_STATIC_CANDIDATE_API_FILES:
            if candidate.is_symlink():
                diagnostics.append(
                    Diagnostic(
                        "FFB-CANDIDATE-SYMLINK",
                        str(candidate),
                        "new static candidate directories must not be symlinks",
                    )
                )
                continue
            preview_diagnostics = _validate_new_static_preview(
                candidate, NEW_STATIC_CANDIDATE_API_FILES[name]
            )
            diagnostics.extend(preview_diagnostics)
            if any(
                item.code == "FFB-CANDIDATE-SYMLINK" for item in preview_diagnostics
            ):
                continue
        paths = {
            path.relative_to(candidate).as_posix()
            for path in candidate.rglob("*")
            if path.is_file()
        }
        missing = sorted(CANDIDATE_REQUIRED_FILES - paths)
        if missing:
            diagnostics.append(
                Diagnostic(
                    "FFB-CANDIDATE-FILES",
                    str(candidate),
                    f"missing required candidate files: {', '.join(missing)}",
                )
            )

        metadata_path = candidate / "candidate.json"
        try:
            record = load_json(metadata_path)
        except DocumentError as exc:
            diagnostics.append(
                Diagnostic("FFB-CANDIDATE-PARSE", str(metadata_path), str(exc))
            )
        else:
            records.append(record)
            expected = EXPECTED_CANDIDATES.get(name)
            if expected is None or (
                record.get("provisional_id"),
                record.get("difficulty"),
                record.get("language"),
                record.get("domain"),
            ) != (name, *expected):
                diagnostics.append(
                    Diagnostic(
                        "FFB-CANDIDATE-METADATA",
                        str(metadata_path),
                        "candidate identity, difficulty, language, or domain mismatch",
                    )
                )
            if name in PRIVATE_PILOT_CANDIDATES:
                required_flags = {
                    "status": "accepted-private-pilot",
                    "execution_authorized": False,
                    "invented_origin": True,
                    "external_code": False,
                    "private_pilot_scope": "proposed-multi-model-pilot",
                    "promotion_gate": "all-prin005-prin006-gates-and-independent-review-complete",
                    "independent_governance_review": "specs/006-prepare-oauth-pilot/evidence/policy-review.yaml",
                }
                immutable_fields: tuple[str, ...] = (
                    "accepted_task_identity",
                    "source_snapshot",
                )
            elif name in PROMOTED_MEDIUM_CANDIDATES:
                required_flags = {
                    "status": "promoted-historical-candidate",
                    "execution_authorized": False,
                    "invented_origin": True,
                    "external_code": False,
                    "private_pilot_scope": "012-promote-medium-study",
                }
                immutable_fields = (
                    "accepted_task_identity",
                    "source_snapshot",
                )
            else:
                required_flags = {
                    "status": "unaccepted-static-candidate",
                    "execution_authorized": False,
                    "invented_origin": True,
                    "external_code": False,
                    "accepted_task_identity": None,
                    "source_snapshot": None,
                }
                immutable_fields = ()
            if name in NEW_STATIC_CANDIDATE_API_FILES:
                required_flags["private_pilot_scope"] = None
            for key, expected_value in required_flags.items():
                if record.get(key) != expected_value or (
                    name in NEW_STATIC_CANDIDATE_API_FILES
                    and (
                        key not in record
                        or type(record[key]) is not type(expected_value)
                    )
                ):
                    diagnostics.append(
                        Diagnostic(
                            "FFB-CANDIDATE-BOUNDARY",
                            str(metadata_path),
                            f"{key} must be {expected_value!r}",
                        )
                    )
            for key in immutable_fields:
                value = record.get(key)
                if (
                    not isinstance(value, str)
                    or not value.startswith("ffb:")
                    or ":sha256:" not in value
                ):
                    diagnostics.append(
                        Diagnostic(
                            "FFB-CANDIDATE-BOUNDARY",
                            str(metadata_path),
                            f"{key} must be an immutable accepted-artifact identity",
                        )
                    )

        required_markers = {
            "README.md": (
                "PRIVATE-PILOT ACCEPTED"
                if name in PRIVATE_PILOT_CANDIDATES
                else (
                    "PROMOTED HISTORICAL RECORD"
                    if name in PROMOTED_MEDIUM_CANDIDATES
                    else "UNACCEPTED"
                ),
                "NON-EXECUTABLE",
                "not a benchmark dataset entry",
            ),
            "task/question.md": ("Visible question", "Acceptance boundary"),
            "trajectory/author-only.md": ("AUTHOR-ONLY", "Never expose"),
            "verifier/plan.md": (
                "Deterministic correctness gate",
                "Safety gate",
                "No verifier is implemented",
            ),
            "quality/plan.md": (
                "Maintainability",
                "Automated maintainability diagnostics",
                "LLM judge",
                "diagnostic-only",
            ),
            "provenance.md": (
                "Wholly invented",
                "License disposition",
                "Contamination",
            ),
            "review-checklist.md": ("Difficulty calibration", "Reject if"),
        }
        for relative, markers in required_markers.items():
            path = candidate / relative
            try:
                text = path.read_text()
            except OSError as exc:
                diagnostics.append(
                    Diagnostic("FFB-CANDIDATE-READ", str(path), str(exc))
                )
                continue
            missing_markers = [marker for marker in markers if marker not in text]
            if missing_markers:
                diagnostics.append(
                    Diagnostic(
                        "FFB-CANDIDATE-CONTENT",
                        str(path),
                        f"missing required markers: {', '.join(missing_markers)}",
                    )
                )

        repository = candidate / "repository"
        for path in repository.rglob("*"):
            if path.is_symlink():
                diagnostics.append(
                    Diagnostic(
                        "FFB-CANDIDATE-SYMLINK",
                        str(path),
                        "candidate repository previews must not contain symlinks",
                    )
                )
                continue
            if not path.is_file():
                continue
            if path.suffix not in {".md", ".txt"}:
                diagnostics.append(
                    Diagnostic(
                        "FFB-CANDIDATE-TYPE",
                        str(path),
                        "candidate repository previews allow only .md and .txt files",
                    )
                )
            if path.stat().st_mode & 0o111:
                diagnostics.append(
                    Diagnostic(
                        "FFB-CANDIDATE-MODE",
                        str(path),
                        "candidate repository preview files must not be executable",
                    )
                )

    difficulties = Counter(record.get("difficulty") for record in records)
    if difficulties != {"simple": 2, "medium": 4, "difficult": 2}:
        diagnostics.append(
            Diagnostic(
                "FFB-CANDIDATE-DIFFICULTY",
                str(candidates_root),
                "candidate difficulty split must be simple=2, medium=4, difficult=2",
            )
        )
    if len({record.get("language") for record in records}) < 4:
        diagnostics.append(
            Diagnostic(
                "FFB-CANDIDATE-LANGUAGE",
                str(candidates_root),
                "candidate set must cover at least four implementation languages",
            )
        )
    if len({record.get("domain") for record in records}) != 8:
        diagnostics.append(
            Diagnostic(
                "FFB-CANDIDATE-DOMAIN",
                str(candidates_root),
                "candidate set must cover eight distinct domains",
            )
        )
    if len({record.get("trajectory_kind") for record in records}) < 3:
        diagnostics.append(
            Diagnostic(
                "FFB-CANDIDATE-TRAJECTORY",
                str(candidates_root),
                "candidate set must cover at least three trajectory kinds",
            )
        )
    return diagnostics


def _validate_agent_profiles(root: Path) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    profiles_root = root / "profiles" / "agents"
    paths = sorted(profiles_root.glob("*.json"))
    expected_path = profiles_root / "codex-chatgpt-oauth.json"
    if paths != [expected_path]:
        diagnostics.append(
            Diagnostic(
                "FFB-PROFILE-COUNT",
                str(profiles_root),
                "exactly one authorized future-only agent profile is required",
            )
        )
        return diagnostics

    try:
        profile = load_json(expected_path)
    except DocumentError as exc:
        return [Diagnostic("FFB-PROFILE-PARSE", str(expected_path), str(exc))]

    expected = {
        "schema_version": "1",
        "profile_id": "codex-chatgpt-oauth",
        "status": "future-only-disabled",
        "agent": "codex-cli",
        "auth_mode": "chatgpt-oauth",
        "enabled": False,
        "execution_authorized": False,
        "credential_material": "absent",
        "credential_source": "existing-user-codex-login-at-authorized-runtime",
        "model_policy": "pin-explicitly-before-authorized-run",
        "runner_boundary": "adapter-only",
    }
    for key, expected_value in expected.items():
        if profile.get(key) != expected_value:
            diagnostics.append(
                Diagnostic(
                    "FFB-PROFILE-DISABLED",
                    str(expected_path),
                    f"{key} must be {expected_value!r}",
                )
            )

    forbidden_keys = {
        "api_key",
        "access_token",
        "refresh_token",
        "password",
        "secret",
        "command",
        "args",
    }
    present_forbidden = sorted(forbidden_keys.intersection(profile))
    if present_forbidden:
        diagnostics.append(
            Diagnostic(
                "FFB-PROFILE-SECRET",
                str(expected_path),
                f"forbidden profile keys: {', '.join(present_forbidden)}",
            )
        )
    return diagnostics


def _validate_minimal_harness_pilot(root: Path) -> list[Diagnostic]:
    diagnostics: list[Diagnostic] = []
    pilot_path = root / "pilots" / "minimal-harness" / "pilot.json"
    try:
        pilot = load_json(pilot_path)
    except DocumentError as exc:
        return [Diagnostic("FFB-PILOT-PARSE", str(pilot_path), str(exc))]

    expected_top_level_keys = {
        "allowed_current_actions",
        "comparison_policy",
        "execution_authorized",
        "forbidden_current_actions",
        "matrix",
        "oauth_broker",
        "oauth_candidate",
        "pilot_id",
        "reference_arm",
        "schema_version",
        "security_boundary",
        "status",
    }
    if set(pilot) != expected_top_level_keys:
        diagnostics.append(
            Diagnostic(
                "FFB-PILOT-SHAPE",
                str(pilot_path),
                "pilot manifest must use the reviewed static top-level field set",
            )
        )

    disabled_fields = {
        "schema_version": "1",
        "pilot_id": "minimal-harness-oauth-smoke",
        "status": "future-only-blocked",
        "execution_authorized": False,
    }
    if any(pilot.get(key) != value for key, value in disabled_fields.items()):
        diagnostics.append(
            Diagnostic(
                "FFB-PILOT-DISABLED",
                str(pilot_path),
                "pilot must remain future-only, blocked, and execution-unauthorized",
            )
        )

    expected_reference = {
        "auth_mode": "external-provider-configuration",
        "inner_harness": "mini-swe-agent-v2",
        "integration_status": "documented-upstream",
        "isolation": "docker",
        "runner": "harbor",
    }
    if pilot.get("reference_arm") != expected_reference:
        diagnostics.append(
            Diagnostic(
                "FFB-PILOT-REFERENCE",
                str(pilot_path),
                "reference arm must remain Harbor plus mini-SWE-agent v2",
            )
        )

    oauth_candidate = pilot.get("oauth_candidate")
    expected_oauth_fields = {
        "agent_location": "trusted-host",
        "auth_mode": "chatgpt-oauth",
        "credential_access": "prohibited-in-current-phase",
        "inner_harness": "mini-swe-agent-v2",
        "integration_status": "external-adapter-and-model-class-design-required",
        "model_catalog_status": "unverified",
        "model_transport": "trusted-host-oauth-broker",
        "runner": "harbor-external-agent",
        "task_environment": "docker-network-disabled",
        "workspace_access": "harbor-base-environment-only",
    }
    expected_oauth_keys = {*expected_oauth_fields, "blockers"}
    if (
        not isinstance(oauth_candidate, dict)
        or set(oauth_candidate) != expected_oauth_keys
        or any(
            oauth_candidate.get(key) != value
            for key, value in expected_oauth_fields.items()
        )
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-PILOT-OAUTH",
                str(pilot_path),
                "OAuth candidate must keep mini-SWE fixed behind the disabled host broker",
            )
        )

    expected_blockers = [
        "harbor-external-mini-swe-adapter-not-implemented",
        "mini-swe-oauth-model-class-not-implemented",
        "luna-terra-catalog-unverified",
        "broker-peer-isolation-unreviewed",
        "evaluation-not-authorized",
    ]
    if (
        not isinstance(oauth_candidate, dict)
        or oauth_candidate.get("blockers") != expected_blockers
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-PILOT-BLOCKERS",
                str(pilot_path),
                "all pilot blockers must remain explicit and unresolved",
            )
        )

    expected_oauth_broker = {
        "auth_library": "pi-ai-openai-codex-provider",
        "auth_material_owner": "dedicated-trusted-host-process",
        "controller_auth_material": "absent",
        "controller_transport": "unix-domain-socket",
        "provider_egress": "broker-only",
        "request_policy": "fixed-provider-model-budget-and-run-id",
        "response_policy": "normalized-token-free-model-response",
        "task_environment_reachability": "denied",
        "workspace_access": "none",
    }
    if pilot.get("oauth_broker") != expected_oauth_broker:
        diagnostics.append(
            Diagnostic(
                "FFB-PILOT-BROKER",
                str(pilot_path),
                "OAuth broker must own credentials without workspace or task reachability",
            )
        )

    expected_security_boundary = {
        "auth_owner": "trusted-host-broker",
        "broker_auth_file_permissions": "owner-read-write-only",
        "broker_workspace_access": "none",
        "controller_workspace_access": "harbor-base-environment-only",
        "controller_credentials": "absent",
        "controller_network": "broker-socket-only",
        "docker_secret_policy": "insufficient-as-sole-boundary",
        "log_policy": "redact-auth-and-provider-headers",
        "oauth_file_handling": "never-copy-or-mount-into-task-container",
        "task_container_credentials": "absent",
        "task_container_docker_socket": "absent",
        "task_container_host_mounts": "none",
        "task_container_network": "disabled",
        "task_container_oauth_broker_reachability": "denied",
        "task_container_trust": "untrusted",
        "trusted_agent_host_tools": "disabled-except-harbor-environment-bridge",
        "verifier_location": "outside-agent-workspace",
    }
    if pilot.get("security_boundary") != expected_security_boundary:
        diagnostics.append(
            Diagnostic(
                "FFB-PILOT-SECURITY",
                str(pilot_path),
                "OAuth must remain host-owned and absent from the isolated task container",
            )
        )

    expected_matrix = {
        "context_strategy": "single_session",
        "outer_workflow": "direct_single_agent",
        "planned_units": 4,
        "requested_model_aliases": ["luna", "terra"],
        "seeds": [0],
        "task_candidates": [
            "simple-001-diagnostic-bag",
            "simple-002-canonical-header-map",
        ],
    }
    if pilot.get("matrix") != expected_matrix:
        diagnostics.append(
            Diagnostic(
                "FFB-PILOT-MATRIX",
                str(pilot_path),
                "pilot matrix must remain the blocked four-unit simple-task design",
            )
        )

    expected_comparison_policy = {
        "canonical_task_contract_unchanged": True,
        "harness_change_is_separate_factor": True,
        "same_harness_for_model_comparison": True,
    }
    if pilot.get("comparison_policy") != expected_comparison_policy:
        diagnostics.append(
            Diagnostic(
                "FFB-PILOT-COMPARISON",
                str(pilot_path),
                "model comparisons must keep the harness fixed and canonical tasks unchanged",
            )
        )

    expected_allowed = ["offline-schema-validation", "static-document-review"]
    expected_forbidden = [
        "agent-invocation",
        "authentication-preflight",
        "container-start",
        "credential-read-or-mount",
        "evaluation",
        "model-catalog-query",
        "network-access",
    ]
    if (
        pilot.get("allowed_current_actions") != expected_allowed
        or pilot.get("forbidden_current_actions") != expected_forbidden
    ):
        diagnostics.append(
            Diagnostic(
                "FFB-PILOT-ACTIONS",
                str(pilot_path),
                "current actions must remain static-only with live operations forbidden",
            )
        )

    forbidden_keys = {
        "access_token",
        "api_key",
        "args",
        "command",
        "credential_path",
        "mounts",
        "password",
        "refresh_token",
        "secret",
    }

    def contains_forbidden_key(value: object) -> bool:
        if isinstance(value, dict):
            if forbidden_keys.intersection(value):
                return True
            return any(contains_forbidden_key(item) for item in value.values())
        if isinstance(value, list):
            return any(contains_forbidden_key(item) for item in value)
        return False

    if contains_forbidden_key(pilot):
        diagnostics.append(
            Diagnostic(
                "FFB-PILOT-EXECUTION-DESCRIPTOR",
                str(pilot_path),
                "pilot metadata cannot contain commands, mounts, credentials, or secrets",
            )
        )
    return diagnostics


def repository_root(path: Path) -> Path:
    current = path.resolve()
    if current.is_file():
        current = current.parent
    for candidate in (current, *current.parents):
        if (candidate / "pyproject.toml").is_file() and (
            candidate / "schemas"
        ).is_dir():
            return candidate
    raise DocumentError(f"could not locate CodeQualityBench root from {path}")


def validate_repository(path: Path) -> ValidationReport:
    try:
        root = repository_root(path)
    except DocumentError as exc:
        return report([Diagnostic("FFB-ROOT", str(path), str(exc))])
    readiness = validate_readiness(root)
    # The catalog intentionally has a pending, future site family and therefore
    # has no evidence identity yet.  Keep those planned placeholders out of the
    # ordinary repository contract report, while retaining every malformed
    # artifact and explicit failed check as a blocking diagnostic.
    pending_check_ids = {
        str(check.get("check_id"))
        for check in readiness.checks
        if check.get("status") == "pending"
    }
    pending_diagnostic_paths = {
        f"{root / 'readiness' / 'check-matrix.yaml'}#{check_id}"
        for check_id in pending_check_ids
    }
    readiness_diagnostics: list[Diagnostic] = []
    for diagnostic in readiness.diagnostics:
        is_pending_placeholder = (
            diagnostic.code == "FFB-READINESS-PENDING-EVIDENCE"
            and diagnostic.path in pending_diagnostic_paths
        )
        if not is_pending_placeholder:
            readiness_diagnostics.append(diagnostic)
    for check in readiness.checks:
        if check.get("status") == "fail":
            readiness_diagnostics.append(
                Diagnostic(
                    "FFB-READINESS-BLOCKED",
                    str(root / "readiness" / "check-matrix.yaml"),
                    f"{check.get('family', 'unknown')} readiness check failed",
                )
            )
    diagnostics = [
        *_validate_schema_registry(root),
        *validate_observability_repository(root),
        *_validate_mocks(root),
        *_validate_example_previews(root),
        *_validate_candidate_designs(root),
        *_validate_agent_profiles(root),
        *_validate_minimal_harness_pilot(root),
        *_validate_refocus_contracts(root),
        *validate_authority_eligibility_consistency(root),
        *validate_repository_task_drafts(root),
        *validate_pilot_study_packages(root),
        *validate_towncrier_evidence(root),
        *validate_private_pilot_repository(root),
        *validate_repository_policy(root),
        *readiness_diagnostics,
        *validate_research_policy(root),
        *validate_traceability(root),
    ]
    return report(diagnostics)
