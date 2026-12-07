from __future__ import annotations

"""Offline contract for the exact private OAuth pilot preparation.

This module is deliberately a validator and receipt builder only.  It does not
contact providers, read credentials, reserve attempts, start runtimes, or
execute task code.  Canonical task, lifecycle, experiment, outcome, evidence,
and result schemas remain the owners of those meanings.  The helpers here only
reconcile references and package-level declarations.
"""

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from codequalitybench.identity import (
    artifact_content_digest,
    make_identity,
    verify_identity,
)
from codequalitybench.validation.diagnostics import Diagnostic
from codequalitybench.validation.private_pilot_contract import (
    _DIGEST_RE,
    _ID_RE,
    EXPECTED_TASK_SLUGS,
    MATRIX_PATH,
    POLICY_PATH,
    POLICY_REVIEW_PATH,
    PREPARATION_POLICY_PATH,
    PRIVATE_PACKAGE_IDENTITY,
    PRIVATE_PACKAGE_PATH,
    PRIVATE_PILOT_ID,
    REQUIREMENTS_PATH,
    AuthorizedCell,
    PrivatePilotError,
    _load_json,
    canonical_digest,
    load_yaml_mapping,
    policy_digest,
    validate_isolation,
    validate_matrix,
    validate_policy_review,
    validate_requirement_mapping,
)
from codequalitybench.validation.private_pilot_ec2 import (
    validate_inactive_smoke_proposal_repository,
    validate_oauth_ec2_harbor_fixtures,
    validate_smoke_admission_repository,
    validate_smoke_terminal_evidence_repository,
)
from codequalitybench.validation.schema_contracts import (
    SchemaContractError,
    validate_schema_instance,
)
from codequalitybench.validation.study_packages import load_study_package

READINESS_CHECK_PATHS = (
    PRIVATE_PACKAGE_PATH,
    POLICY_REVIEW_PATH,
    MATRIX_PATH,
    REQUIREMENTS_PATH,
    Path("specs/006-prepare-oauth-pilot/evidence/admission-cases.yaml"),
    Path("specs/006-prepare-oauth-pilot/evidence/observability-matrix.yaml"),
    Path("specs/006-prepare-oauth-pilot/evidence/synthetic-outcomes.yaml"),
    Path("specs/006-prepare-oauth-pilot/evidence/approval-boundary.yaml"),
)


@dataclass(frozen=True)
class OfflineReadinessReceipt:
    """Non-authorizing receipt for one immutable prepared source revision."""

    schema_version: str
    status: Literal["ready"]
    repository_revision: str
    package_identity: str
    policy_version: str
    policy_digest: str
    dependent_identities: tuple[str, ...]
    check_digests: dict[str, str]
    attempt_reservations: int
    execution_trajectories: int
    non_authorizing: bool
    receipt_digest: str

    @classmethod
    def create(
        cls,
        *,
        repository_revision: str,
        package_identity: str,
        policy_version: str,
        policy_digest_value: str,
        dependent_identities: Sequence[str],
        check_digests: Mapping[str, str],
    ) -> OfflineReadinessReceipt:
        if not re.fullmatch(r"[0-9a-f]{40}", repository_revision):
            raise PrivatePilotError(
                "readiness requires an exact lowercase 40-character revision"
            )
        if package_identity != PRIVATE_PACKAGE_IDENTITY:
            raise PrivatePilotError("readiness requires the exact study package")
        if policy_version != PRIVATE_PILOT_ID or not _DIGEST_RE.fullmatch(
            policy_digest_value
        ):
            raise PrivatePilotError(
                "readiness requires the exact private-pilot-v1 digest"
            )
        ids = tuple(sorted(set(dependent_identities)))
        if len(ids) != len(tuple(dependent_identities)) or not all(
            _ID_RE.fullmatch(item) for item in ids
        ):
            raise PrivatePilotError(
                "readiness dependent identities must be unique immutable identities"
            )
        checks = dict(sorted(check_digests.items()))
        if not checks or not all(
            _DIGEST_RE.fullmatch(value) for value in checks.values()
        ):
            raise PrivatePilotError(
                "readiness requires non-empty immutable check digests"
            )
        body = {
            "schema_version": "1.0.0",
            "status": "ready",
            "repository_revision": repository_revision,
            "package_identity": package_identity,
            "policy_version": policy_version,
            "policy_digest": policy_digest_value,
            "dependent_identities": ids,
            "check_digests": checks,
            "attempt_reservations": 0,
            "execution_trajectories": 0,
            "non_authorizing": True,
        }
        return cls(
            schema_version="1.0.0",
            status="ready",
            repository_revision=repository_revision,
            package_identity=package_identity,
            policy_version=policy_version,
            policy_digest=policy_digest_value,
            dependent_identities=ids,
            check_digests=checks,
            attempt_reservations=0,
            execution_trajectories=0,
            non_authorizing=True,
            receipt_digest=canonical_digest(body),
        )

    def as_mapping(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "status": self.status,
            "repository_revision": self.repository_revision,
            "package_identity": self.package_identity,
            "policy_version": self.policy_version,
            "policy_digest": self.policy_digest,
            "dependent_identities": list(self.dependent_identities),
            "check_digests": self.check_digests,
            "attempt_reservations": self.attempt_reservations,
            "execution_trajectories": self.execution_trajectories,
            "non_authorizing": self.non_authorizing,
            "receipt_digest": self.receipt_digest,
        }

    def assert_matches(
        self,
        *,
        repository_revision: str,
        package_identity: str,
        policy_digest_value: str,
    ) -> None:
        if self.repository_revision != repository_revision:
            raise PrivatePilotError("readiness revision mismatch")
        if self.package_identity != package_identity:
            raise PrivatePilotError("readiness package mismatch")
        if self.policy_digest != policy_digest_value:
            raise PrivatePilotError("readiness policy digest mismatch")
        if self.attempt_reservations != 0 or self.execution_trajectories != 0:
            raise PrivatePilotError(
                "offline readiness cannot reserve attempts or create trajectories"
            )
        if self.non_authorizing is not True:
            raise PrivatePilotError("readiness is never an authorization")
        body = self.as_mapping()
        body.pop("receipt_digest")
        if self.receipt_digest != canonical_digest(body):
            raise PrivatePilotError("readiness receipt digest is invalid")


def _build_offline_readiness_receipt(
    root: Path, *, repository_revision: str
) -> OfflineReadinessReceipt:
    """Build a receipt after the private pilot layer verifies repository state."""

    diagnostics = validate_private_pilot_repository(root)
    if diagnostics:
        raise PrivatePilotError(
            f"private-pilot readiness failed: {diagnostics[0].message}"
        )
    package = load_study_package(root / PRIVATE_PACKAGE_PATH)
    matrix = load_yaml_mapping(root / MATRIX_PATH)
    dependent_ids: set[str] = {
        str(package["id"]),
        str(package["analysis_plan"]["id"]),
        *(str(item["id"]) for item in package["experiment_manifests"]),
        *(str(item["id"]) for item in matrix["task_lifecycles"]),
        *(str(item["treatment_id"]) for item in matrix["treatment_profiles"]),
        *(str(item["outcome_id"]) for item in matrix["expected_outcomes"]),
    }
    for slug in EXPECTED_TASK_SLUGS:
        metadata_root = root / "benchmarks" / "tasks" / slug / "metadata"
        for filename in (
            "task.json",
            "lifecycle.json",
            "snapshot.json",
            "provenance.json",
            "question.json",
            "verifier-visible.json",
            "verifier-hidden.json",
            "stage-initial.json",
            "stage-future.json",
        ):
            dependent_ids.add(str(_load_json(metadata_root / filename)["id"]))
    check_paths = set(READINESS_CHECK_PATHS)
    for slug in EXPECTED_TASK_SLUGS:
        task_root = Path("benchmarks") / "tasks" / slug
        check_paths.update(
            path.relative_to(root)
            for path in (root / task_root).rglob("*")
            if path.is_file() and not path.is_symlink()
        )
    check_digests = {
        path.as_posix(): artifact_content_digest((root / path).read_bytes())
        for path in sorted(check_paths)
    }
    return OfflineReadinessReceipt.create(
        repository_revision=repository_revision,
        package_identity=str(package["id"]),
        policy_version=PRIVATE_PILOT_ID,
        policy_digest_value=policy_digest(root / POLICY_PATH),
        dependent_identities=tuple(sorted(dependent_ids)),
        check_digests=check_digests,
    )


def _validate_canonical_artifact(
    root: Path, path: Path, schema: str, kind: str
) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise PrivatePilotError(f"artifact is missing or symlinked: {path}")
    value = _load_json(path)
    if not verify_identity(value, expected_kind=kind):
        raise PrivatePilotError(f"artifact identity mismatch: {path}")
    try:
        validate_schema_instance(root / "schemas", schema, value)
    except SchemaContractError as exc:
        raise PrivatePilotError(f"{path} violates {schema}: {exc}") from exc
    return value


def validate_private_pilot_repository(root: Path) -> list[Diagnostic]:
    """Run the complete offline private-pilot readiness contract."""

    diagnostics: list[Diagnostic] = []
    package_path = root / PRIVATE_PACKAGE_PATH
    try:
        package = load_study_package(package_path)
        validate_schema_instance(root / "schemas", "study-package.schema.json", package)
        if package.get("schema_version") != "1.0.0":
            raise PrivatePilotError(
                "private pilot package must use the thin study-package 1.0.0 contract"
            )
        if package.get("id") != make_identity("study-package", package):
            raise PrivatePilotError(
                "private pilot package identity is not content addressed"
            )
        matrix = load_yaml_mapping(root / MATRIX_PATH)
        expected_outcomes = validate_matrix(matrix)
        lifecycle_refs = matrix.get("task_lifecycles")
        if not isinstance(lifecycle_refs, list) or len(lifecycle_refs) != 2:
            raise PrivatePilotError(
                "package must retain exactly two lifecycle references"
            )
        for reference in lifecycle_refs:
            if not isinstance(reference, Mapping):
                raise PrivatePilotError("lifecycle references must be mappings")
            slug = reference.get("slug")
            if slug not in EXPECTED_TASK_SLUGS:
                raise PrivatePilotError(
                    "lifecycle reference names an unauthorized task"
                )
            task_root = root / "benchmarks" / "tasks" / str(slug)
            task = _validate_canonical_artifact(
                root, task_root / "metadata/task.json", "task.schema.json", "task"
            )
            lifecycle = _validate_canonical_artifact(
                root,
                task_root / "metadata/lifecycle.json",
                "task-lifecycle.schema.json",
                "task-lifecycle",
            )
            snapshot = _validate_canonical_artifact(
                root,
                task_root / "metadata/snapshot.json",
                "repository-snapshot.schema.json",
                "repository-snapshot",
            )
            provenance = _validate_canonical_artifact(
                root,
                task_root / "metadata/provenance.json",
                "corpus-provenance.schema.json",
                "corpus-provenance",
            )
            question = _validate_canonical_artifact(
                root,
                task_root / "metadata/question.json",
                "question.schema.json",
                "question",
            )
            visible = _validate_canonical_artifact(
                root,
                task_root / "metadata/verifier-visible.json",
                "verifier.schema.json",
                "verifier",
            )
            hidden = _validate_canonical_artifact(
                root,
                task_root / "metadata/verifier-hidden.json",
                "verifier.schema.json",
                "verifier",
            )
            stage_initial = _validate_canonical_artifact(
                root,
                task_root / "metadata/stage-initial.json",
                "lifecycle-stage.schema.json",
                "lifecycle-stage",
            )
            stage_future = _validate_canonical_artifact(
                root,
                task_root / "metadata/stage-future.json",
                "lifecycle-stage.schema.json",
                "lifecycle-stage",
            )
            stages = (stage_initial, stage_future)
            if lifecycle.get("stage_ids") != [stage["id"] for stage in stages]:
                raise PrivatePilotError(
                    f"{slug} lifecycle stage identities are not ordered"
                )
            if [stage.get("sequence") for stage in stages] != [1, 2]:
                raise PrivatePilotError(f"{slug} lifecycle stages must be ordered 1, 2")
            if (
                stage_initial.get("visibility") != "visible"
                or stage_future.get("visibility") != "sealed"
            ):
                raise PrivatePilotError(
                    f"{slug} lifecycle visibility is not visible then sealed"
                )
            if stage_initial.get("verifier_id") != visible.get(
                "id"
            ) or stage_future.get("verifier_id") != hidden.get("id"):
                raise PrivatePilotError(
                    f"{slug} stage verifier ownership is inconsistent"
                )
            if task.get("snapshot_id") != snapshot.get("id") or lifecycle.get(
                "repository_snapshot_id"
            ) != snapshot.get("id"):
                raise PrivatePilotError(f"{slug} snapshot identities disagree")
            if task.get("task_lifecycle_id") != lifecycle.get("id"):
                raise PrivatePilotError(
                    f"{slug} task and lifecycle identities disagree"
                )
            if task.get("provenance_id") != provenance.get("id") or provenance.get(
                "source_snapshot_id"
            ) != snapshot.get("id"):
                raise PrivatePilotError(
                    f"{slug} provenance and snapshot identities disagree"
                )
            if question.get("task_id") != task.get("id"):
                raise PrivatePilotError(f"{slug} question and task identities disagree")
            if task.get("verifier_id") != hidden.get("id"):
                raise PrivatePilotError(
                    f"{slug} task verifier must be the sealed verifier"
                )
            if reference.get("id") != lifecycle.get("id"):
                raise PrivatePilotError(f"{slug} matrix and task identities disagree")
            if (
                task.get("evaluation_eligible") is not True
                or task.get("non_executable") is not True
            ):
                raise PrivatePilotError(
                    f"{slug} is not an eligible but inert private fixture"
                )
            if hidden.get("id") == visible.get("id"):
                raise PrivatePilotError(
                    f"{slug} visible and sealed verifier identities overlap"
                )
            manifest = _load_json(task_root / "manifest.json")
            if (
                manifest.get("task_slug") != slug
                or manifest.get("task_id") != task.get("id")
                or manifest.get("snapshot_id") != snapshot.get("id")
                or manifest.get("provenance_id") != provenance.get("id")
                or manifest.get("question_id") != question.get("id")
                or manifest.get("visible_verifier_id") != visible.get("id")
                or manifest.get("sealed_verifier_id") != hidden.get("id")
                or manifest.get("lifecycle_id") != lifecycle.get("id")
                or manifest.get("non_executable") is not True
                or manifest.get("private_pilot_only") is not True
            ):
                raise PrivatePilotError(
                    f"{slug} manifest identities or scope are inconsistent"
                )
            visible_paths = set(manifest.get("visible_paths", ()))
            sealed_paths = set(manifest.get("sealed_paths", ()))
            reference_paths = set(manifest.get("reference_paths", ()))
            file_digests = manifest.get("file_digests")
            all_paths = visible_paths | sealed_paths | reference_paths
            if (
                not visible_paths
                or not sealed_paths
                or not reference_paths
                or visible_paths & sealed_paths
                or visible_paths & reference_paths
                or sealed_paths & reference_paths
                or not isinstance(file_digests, Mapping)
                or set(file_digests) != all_paths
            ):
                raise PrivatePilotError(
                    f"{slug} asset inventories are incomplete or overlap"
                )
            for relative_path in sorted(all_paths):
                asset_path = task_root / relative_path
                if (
                    relative_path.startswith("/")
                    or ".." in Path(relative_path).parts
                    or asset_path.is_symlink()
                    or not asset_path.is_file()
                    or file_digests[relative_path]
                    != artifact_content_digest(asset_path.read_bytes())
                ):
                    raise PrivatePilotError(
                        f"{slug} asset digest or path is invalid: {relative_path}"
                    )
            starter_digests = {
                path: file_digests[path]
                for path in sorted(visible_paths)
                if path.startswith("visible/repository/")
            }
            expected_snapshot_digest = artifact_content_digest(
                json.dumps(
                    starter_digests, sort_keys=True, separators=(",", ":")
                ).encode()
            )
            if snapshot.get("content_digest") != expected_snapshot_digest:
                raise PrivatePilotError(
                    f"{slug} snapshot digest does not bind the visible repository"
                )
        declared_outcomes = matrix.get("expected_outcomes")
        if not isinstance(declared_outcomes, list):
            raise PrivatePilotError("matrix expected_outcomes must be a list")
        outcome_paths: list[dict[str, str]] = []
        for outcome in declared_outcomes:
            if not isinstance(outcome, Mapping):
                raise PrivatePilotError("matrix outcomes must be mappings")
            directories = outcome.get("directories")
            if not isinstance(directories, Mapping):
                raise PrivatePilotError(
                    "every outcome must declare isolated directories"
                )
            outcome_paths.append(
                {
                    key: value
                    for key in ("controller", "container", "trial")
                    if isinstance(value := directories.get(key), str)
                }
            )
        validate_isolation(outcome_paths)
        manifest_refs = package.get("experiment_manifests")
        if not isinstance(manifest_refs, list) or len(manifest_refs) != 4:
            raise PrivatePilotError("package must reference exactly four experiments")
        experiments = [
            _validate_canonical_artifact(
                root,
                root / str(reference["path"]),
                "experiment.schema.json",
                "experiment",
            )
            for reference in manifest_refs
            if isinstance(reference, Mapping)
        ]
        if len(experiments) != 4:
            raise PrivatePilotError("package experiment references must be mappings")
        if {item.get("analysis_plan_id") for item in experiments} != {
            package["analysis_plan"]["id"]
        }:
            raise PrivatePilotError(
                "experiments must reference the package analysis plan"
            )
        if {item.get("treatment_outcome_id") for item in experiments} != {
            item["outcome_id"] for item in expected_outcomes
        }:
            raise PrivatePilotError(
                "experiment outcomes must equal the exact four-cell matrix"
            )
        binding = package.get("governance", {}).get("safety_policy")
        if not isinstance(binding, Mapping):
            raise PrivatePilotError("package safety-policy binding is required")
        if binding.get("path") != PREPARATION_POLICY_PATH.as_posix():
            raise PrivatePilotError(
                "package must bind the current policy by exact path"
            )
        if binding.get("sha256") != policy_digest(root / PREPARATION_POLICY_PATH):
            raise PrivatePilotError(
                "package policy digest does not match exact policy bytes"
            )
        review = load_yaml_mapping(root / POLICY_REVIEW_PATH)
        validate_policy_review(
            review, expected_digest=policy_digest(root / PREPARATION_POLICY_PATH)
        )
        requirements = load_yaml_mapping(root / REQUIREMENTS_PATH)
        validate_requirement_mapping(requirements)
        validate_oauth_ec2_harbor_fixtures(root)
    except (OSError, PrivatePilotError, SchemaContractError) as exc:
        diagnostics.append(Diagnostic("FFB-PRIVATE-PILOT", str(package_path), str(exc)))
    diagnostics.extend(validate_inactive_smoke_proposal_repository(root))
    diagnostics.extend(validate_smoke_admission_repository(root))
    diagnostics.extend(validate_smoke_terminal_evidence_repository(root))
    return diagnostics


# ``AuthorizedCell`` stays importable here because the digest-pinned historical
# ``pilot/live_policy.py`` imports it from this module.
__all__ = [
    "READINESS_CHECK_PATHS",
    "AuthorizedCell",
    "OfflineReadinessReceipt",
    "validate_private_pilot_repository",
]
