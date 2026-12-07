from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, cast

from codequalitybench.validation.diagnostics import Diagnostic

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - exercised only in a minimal install
    yaml = None  # type: ignore[assignment]


ReadinessStatus = Literal["pending", "blocked", "ready"]

EXPECTED_FAMILIES = (
    "install",
    "tests",
    "lint",
    "types",
    "build",
    "changelog",
    "schema",
    "policy",
    "static-site-build",
)
EXPECTED_REQUIREMENTS = frozenset(
    {
        *(f"FR-{number:03d}" for number in range(1, 21)),
        *(f"NFR-{number:03d}" for number in range(1, 5)),
    }
)
IMMUTABLE_ID_RE = re.compile(r"^ffb:[a-z0-9-]+:sha256:[0-9a-f]{64}$")
EVIDENCE_ID_RE = re.compile(r"^ffb:evidence:sha256:[0-9a-f]{64}$")
COMMAND_DENY_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:eval(?:uate)?|benchmark|model|agent|provider|credential|"
    r"secret|publish|deploy|release|submit|execute|oauth|token)(?![A-Za-z0-9_])",
    re.IGNORECASE,
)
PUBLICATION_ACTIONS = frozenset(
    {
        "public_repository_creation",
        "public_push",
        "release",
        "deployment",
        "remote_configuration",
    }
)
PUBLICATION_REVISION_RE = re.compile(r"^[0-9a-f]{40,64}$")
PUBLICATION_ID_RE = re.compile(r"^ffb:publication-authorization:sha256:[0-9a-f]{64}$")
WILDCARD_SCOPE_RE = re.compile(r"(?:\*|\b(?:all|any|wildcard)\b)", re.IGNORECASE)


def _canonical(value: object) -> object:
    if isinstance(value, Mapping):
        return {
            str(key): _canonical(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    if isinstance(value, Sequence) and not isinstance(value, str | bytes | bytearray):
        return [_canonical(item) for item in value]
    return value


def _identity(value: object) -> str:
    payload = json.dumps(
        _canonical(value),
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return f"ffb:evidence:sha256:{hashlib.sha256(payload).hexdigest()}"


def _diagnostic(code: str, path: Path, message: str) -> Diagnostic:
    return Diagnostic(code, str(path), message)


def _read_yaml(path: Path) -> tuple[dict[str, Any] | None, Diagnostic | None]:
    if yaml is None:
        return None, _diagnostic(
            "FFB-READINESS-PARSER",
            path,
            "PyYAML is required to parse readiness YAML artifacts",
        )
    try:
        value = yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as exc:
        return None, _diagnostic("FFB-READINESS-PARSE", path, str(exc))
    if not isinstance(value, dict):
        return None, _diagnostic(
            "FFB-READINESS-PARSE",
            path,
            "top-level readiness artifact must be a mapping",
        )
    return value, None


def _read_schema(path: Path) -> list[Diagnostic]:
    try:
        value = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return [_diagnostic("FFB-READINESS-SCHEMA", path, str(exc))]
    if not isinstance(value, dict):
        return [_diagnostic("FFB-READINESS-SCHEMA", path, "schema must be an object")]
    diagnostics: list[Diagnostic] = []
    if value.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        diagnostics.append(
            _diagnostic(
                "FFB-READINESS-SCHEMA",
                path,
                "schema must declare JSON Schema Draft 2020-12",
            )
        )
    if not isinstance(value.get("$defs"), dict) or not value["$defs"]:
        diagnostics.append(
            _diagnostic(
                "FFB-READINESS-SCHEMA",
                path,
                "schema must define the public-readiness contract definitions",
            )
        )
    return diagnostics


def _as_strings(value: object) -> list[str] | None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        return None
    return value


def _parse_timestamp(value: object) -> datetime | None:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(UTC)


def _is_wildcard_scope(value: str) -> bool:
    return bool(WILDCARD_SCOPE_RE.search(value))


@dataclass(frozen=True)
class PublicationAuthorizationResult:
    """A decision-only publication authorization result.

    Authorization validation never performs publication.  Even an authorized
    result only says that a proposed action matches a reviewed record.
    """

    authorized: bool
    diagnostics: tuple[Diagnostic, ...]
    publication_performed: bool
    side_effects_performed: tuple[str, ...]
    evidence_identity: str

    @property
    def ok(self) -> bool:
        return self.authorized and not self.diagnostics

    def as_dict(self) -> dict[str, Any]:
        return {
            "authorized": self.authorized,
            "diagnostics": [asdict(item) for item in self.diagnostics],
            "publication_performed": False,
            "side_effects_performed": [],
            "evidence_identity": self.evidence_identity,
        }


def _publication_result(
    *,
    authorized: bool,
    diagnostics: Sequence[Diagnostic],
    record: Mapping[str, Any] | None = None,
) -> PublicationAuthorizationResult:
    ordered_diagnostics = tuple(sorted(set(diagnostics)))
    evidence_payload = {
        "authorized": authorized,
        "diagnostics": [asdict(item) for item in ordered_diagnostics],
        "record": _canonical(record) if record is not None else None,
        "publication_performed": False,
        "side_effects_performed": (),
    }
    return PublicationAuthorizationResult(
        authorized=authorized,
        diagnostics=ordered_diagnostics,
        publication_performed=False,
        side_effects_performed=(),
        evidence_identity=_identity(evidence_payload),
    )


def _publication_diagnostic(code: str, path: Path, message: str) -> Diagnostic:
    return _diagnostic(f"FFB-PUBLICATION-AUTH-{code}", path, message)


def _publication_authorization_identity(record: Mapping[str, Any]) -> str:
    content = {key: value for key, value in record.items() if key != "authorization_id"}
    payload = json.dumps(
        _canonical(content),
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return "ffb:publication-authorization:sha256:" + hashlib.sha256(payload).hexdigest()


def validate_publication_authorization(
    root: Path,
    *,
    action: str,
    destination: str,
    repository_revision: str,
    now: datetime | None = None,
) -> PublicationAuthorizationResult:
    """Validate one proposed publication action without performing it.

    The checked-in authorization artifact is denied by default.  A positive
    decision requires an explicit Ariel record whose action, destination,
    immutable revision, freshness, and revocation state all match the request.
    This function only reads static YAML and never invokes Git, a subprocess,
    a network client, a provider, or any publication mechanism.
    """

    root = root.resolve()
    if root.is_file():
        root = root.parent
    path = root / "readiness" / "publication-authorization.yaml"
    diagnostics: list[Diagnostic] = []
    if not path.is_file():
        return _publication_result(
            authorized=False,
            diagnostics=[
                _publication_diagnostic(
                    "MISSING", path, "publication authorization record is missing"
                )
            ],
        )
    if yaml is None:
        return _publication_result(
            authorized=False,
            diagnostics=[
                _publication_diagnostic(
                    "PARSER", path, "PyYAML is required to parse authorization records"
                )
            ],
        )
    try:
        record = yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as exc:
        return _publication_result(
            authorized=False,
            diagnostics=[_publication_diagnostic("PARSE", path, str(exc))],
        )
    if not isinstance(record, dict):
        return _publication_result(
            authorized=False,
            diagnostics=[
                _publication_diagnostic(
                    "AMBIGUOUS", path, "publication authorization must be a mapping"
                )
            ],
        )

    if record.get("status") == "unapproved":
        return _publication_result(
            authorized=False,
            diagnostics=[
                _publication_diagnostic(
                    "DENIED", path, "publication authorization is explicitly unapproved"
                )
            ],
            record=record,
        )

    required = (
        "artifact_type",
        "schema_version",
        "authorization_id",
        "authorizer",
        "approved_actions",
        "destinations",
        "repository_revision",
        "approved_at",
        "expires_at_or_no_expiry_reason",
        "revoked",
    )
    missing = [field for field in required if field not in record]
    if missing:
        diagnostics.append(
            _publication_diagnostic(
                "AMBIGUOUS",
                path,
                "authorization is missing required fields: " + ", ".join(missing),
            )
        )
    unknown = [key for key in record if not isinstance(key, str) or key not in required]
    if unknown:
        diagnostics.append(
            _publication_diagnostic(
                "AMBIGUOUS",
                path,
                "authorization contains unknown fields: "
                + ", ".join(str(key) for key in sorted(unknown, key=str)),
            )
        )

    if record.get("artifact_type") != "publication-authorization":
        diagnostics.append(
            _publication_diagnostic(
                "AMBIGUOUS", path, "artifact_type must be publication-authorization"
            )
        )
    if record.get("schema_version") != "1.0.0":
        diagnostics.append(
            _publication_diagnostic(
                "AMBIGUOUS", path, "schema_version must be the reviewed 1.0.0 contract"
            )
        )
    authorization_id = record.get("authorization_id")
    if not isinstance(authorization_id, str) or not PUBLICATION_ID_RE.fullmatch(
        authorization_id
    ):
        diagnostics.append(
            _publication_diagnostic(
                "IDENTITY", path, "authorization_id must be immutable content identity"
            )
        )
    elif authorization_id != _publication_authorization_identity(record):
        diagnostics.append(
            _publication_diagnostic(
                "IDENTITY",
                path,
                "authorization_id does not match canonical record content identity",
            )
        )
    if record.get("authorizer") != "Ariel":
        diagnostics.append(
            _publication_diagnostic(
                "IDENTITY", path, "authorization must identify Ariel as authorizer"
            )
        )

    approved_actions = _as_strings(record.get("approved_actions"))
    if not approved_actions:
        diagnostics.append(
            _publication_diagnostic(
                "SCOPE", path, "approved_actions must contain explicit actions"
            )
        )
    else:
        if len(approved_actions) != len(set(approved_actions)):
            diagnostics.append(
                _publication_diagnostic(
                    "SCOPE", path, "approved_actions must not contain duplicates"
                )
            )
        invalid_actions = [
            item
            for item in approved_actions
            if item not in PUBLICATION_ACTIONS or _is_wildcard_scope(item)
        ]
        if invalid_actions:
            diagnostics.append(
                _publication_diagnostic(
                    "SCOPE",
                    path,
                    "approved_actions contain invalid or wildcard scope: "
                    + ", ".join(invalid_actions),
                )
            )
        if not isinstance(action, str) or action not in approved_actions:
            diagnostics.append(
                _publication_diagnostic("SCOPE", path, "requested action mismatch")
            )

    destinations = _as_strings(record.get("destinations"))
    if not destinations:
        diagnostics.append(
            _publication_diagnostic(
                "SCOPE", path, "destinations must contain explicit destinations"
            )
        )
    else:
        if len(destinations) != len(set(destinations)):
            diagnostics.append(
                _publication_diagnostic(
                    "SCOPE", path, "destinations must not contain duplicates"
                )
            )
        invalid_destinations = [
            item
            for item in destinations
            if not item.strip() or item != item.strip() or _is_wildcard_scope(item)
        ]
        if invalid_destinations:
            diagnostics.append(
                _publication_diagnostic(
                    "SCOPE",
                    path,
                    "destinations contain invalid or wildcard scope: "
                    + ", ".join(invalid_destinations),
                )
            )
        if not isinstance(destination, str) or destination not in destinations:
            diagnostics.append(
                _publication_diagnostic("SCOPE", path, "requested destination mismatch")
            )

    authorized_revision = record.get("repository_revision")
    if not isinstance(
        authorized_revision, str
    ) or not PUBLICATION_REVISION_RE.fullmatch(authorized_revision):
        diagnostics.append(
            _publication_diagnostic(
                "REVISION",
                path,
                "repository_revision must be an immutable git revision",
            )
        )
    if (
        not isinstance(repository_revision, str)
        or authorized_revision != repository_revision
    ):
        diagnostics.append(
            _publication_diagnostic("REVISION", path, "requested revision mismatch")
        )

    approved_at = _parse_timestamp(record.get("approved_at"))
    if approved_at is None:
        diagnostics.append(
            _publication_diagnostic(
                "FRESHNESS", path, "approved_at must be a timezone-aware timestamp"
            )
        )
    if now is None:
        current_time = datetime.now(UTC)
    elif now.tzinfo is None:
        diagnostics.append(
            _publication_diagnostic(
                "FRESHNESS", path, "validation time must be timezone-aware"
            )
        )
        current_time = now.replace(tzinfo=UTC)
    else:
        current_time = now.astimezone(UTC)
    if approved_at is not None and approved_at > current_time:
        diagnostics.append(
            _publication_diagnostic(
                "FRESHNESS", path, "approval date is later than the validation time"
            )
        )
    expiry = record.get("expires_at_or_no_expiry_reason")
    if isinstance(expiry, str) and expiry.startswith("no-expiry: "):
        if not expiry.removeprefix("no-expiry: ").strip():
            diagnostics.append(
                _publication_diagnostic(
                    "FRESHNESS", path, "no-expiry authorization requires a reason"
                )
            )
    else:
        expires_at = _parse_timestamp(expiry)
        if expires_at is None:
            diagnostics.append(
                _publication_diagnostic(
                    "FRESHNESS",
                    path,
                    "expiration must be a timestamp or reviewed reason",
                )
            )
        else:
            if approved_at is not None and expires_at <= approved_at:
                diagnostics.append(
                    _publication_diagnostic(
                        "FRESHNESS", path, "expiration must be later than approval"
                    )
                )
            if expires_at <= current_time:
                diagnostics.append(
                    _publication_diagnostic(
                        "FRESHNESS", path, "authorization is expired"
                    )
                )

    if record.get("revoked") is not False:
        diagnostics.append(
            _publication_diagnostic("REVOKED", path, "authorization is revoked")
        )

    return _publication_result(
        authorized=not diagnostics,
        diagnostics=diagnostics,
        record=record,
    )


@dataclass(frozen=True)
class ReadinessResult:
    """Normalized multidimensional readiness evidence.

    ``ready`` is a validation result only.  ``publication_authorized`` is a
    permanent false value so this result cannot be reused as publication
    authority.
    """

    status: ReadinessStatus
    checks: tuple[dict[str, Any], ...]
    blocking_findings: tuple[str, ...]
    diagnostics: tuple[Diagnostic, ...]
    missing_requirements: tuple[str, ...]
    orphan_requirements: tuple[str, ...]
    publication_authorized: bool
    evidence_identity: str

    @property
    def ok(self) -> bool:
        return self.status == "ready" and not self.diagnostics

    def as_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "checks": [dict(check) for check in self.checks],
            "blocking_findings": list(self.blocking_findings),
            "diagnostics": [asdict(item) for item in self.diagnostics],
            "missing_requirements": list(self.missing_requirements),
            "orphan_requirements": list(self.orphan_requirements),
            "publication_authorized": False,
            "evidence_identity": self.evidence_identity,
        }


def _result(
    *,
    status: ReadinessStatus,
    checks: Sequence[dict[str, Any]],
    blocking_findings: Sequence[str],
    diagnostics: Sequence[Diagnostic],
    missing_requirements: Sequence[str] = (),
    orphan_requirements: Sequence[str] = (),
) -> ReadinessResult:
    normalized_checks = [cast(dict[str, Any], _canonical(check)) for check in checks]
    ordered_checks = tuple(
        sorted(normalized_checks, key=lambda check: str(check.get("check_id", "")))
    )
    ordered_findings = tuple(sorted(set(blocking_findings)))
    ordered_diagnostics = tuple(sorted(set(diagnostics)))
    evidence_payload = {
        "status": status,
        "checks": ordered_checks,
        "blocking_findings": ordered_findings,
        "missing_requirements": tuple(sorted(set(missing_requirements))),
        "orphan_requirements": tuple(sorted(set(orphan_requirements))),
        "publication_authorized": False,
    }
    return ReadinessResult(
        status=status,
        checks=ordered_checks,
        blocking_findings=ordered_findings,
        diagnostics=ordered_diagnostics,
        missing_requirements=tuple(sorted(set(missing_requirements))),
        orphan_requirements=tuple(sorted(set(orphan_requirements))),
        publication_authorized=False,
        evidence_identity=_identity(evidence_payload),
    )


def validate_readiness(root: Path) -> ReadinessResult:
    """Validate the static readiness catalog without executing any artifact command.

    The validator reads JSON and YAML only.  It never invokes subprocesses,
    network clients, package managers, provider APIs, or commands supplied by
    a readiness artifact.
    """

    root = root.resolve()
    if root.is_file():
        root = root.parent
    readiness_dir = root / "readiness"
    matrix_path = readiness_dir / "check-matrix.yaml"
    schema_path = readiness_dir / "public-readiness.schema.json"
    diagnostics: list[Diagnostic] = []
    blocking_findings: list[str] = []

    if not schema_path.is_file():
        diagnostics.append(
            _diagnostic("FFB-READINESS-SCHEMA", schema_path, "schema is missing")
        )
    else:
        diagnostics.extend(_read_schema(schema_path))

    if not matrix_path.is_file():
        diagnostics.append(
            _diagnostic("FFB-READINESS-MATRIX", matrix_path, "check matrix is missing")
        )
        return _result(
            status="blocked",
            checks=(),
            blocking_findings=("check matrix is missing",),
            diagnostics=diagnostics,
            missing_requirements=tuple(EXPECTED_REQUIREMENTS),
        )

    matrix, parse_error = _read_yaml(matrix_path)
    if parse_error is not None or matrix is None:
        assert parse_error is not None
        return _result(
            status="blocked",
            checks=(),
            blocking_findings=("check matrix could not be parsed",),
            diagnostics=[*diagnostics, parse_error],
            missing_requirements=tuple(EXPECTED_REQUIREMENTS),
        )

    if matrix.get("artifact_type") != "readiness-check-matrix":
        diagnostics.append(
            _diagnostic(
                "FFB-READINESS-MATRIX",
                matrix_path,
                "artifact_type must be readiness-check-matrix",
            )
        )
    if (
        matrix.get("publication_authorized") is not None
        and matrix.get("publication_authorized") is not False
    ):
        diagnostics.append(
            _diagnostic(
                "FFB-READINESS-PUBLICATION",
                matrix_path,
                "readiness artifacts cannot grant publication authority",
            )
        )
        blocking_findings.append("publication authority is not permitted")

    declared_requirements = _as_strings(matrix.get("requirement_ids"))
    if declared_requirements is None:
        declared_requirements = []
        diagnostics.append(
            _diagnostic(
                "FFB-READINESS-REQUIREMENTS",
                matrix_path,
                "requirement_ids must be a list of strings",
            )
        )
    declared_requirement_set = set(declared_requirements)
    if declared_requirement_set != EXPECTED_REQUIREMENTS or len(
        declared_requirements
    ) != len(declared_requirement_set):
        diagnostics.append(
            _diagnostic(
                "FFB-READINESS-REQUIREMENTS",
                matrix_path,
                "requirement declarations must exactly cover FR-001..FR-020 and NFR-001..NFR-004",
            )
        )

    required_families = _as_strings(matrix.get("required_families"))
    if required_families is None:
        required_families = []
    if tuple(required_families) != EXPECTED_FAMILIES or len(
        set(required_families)
    ) != len(required_families):
        diagnostics.append(
            _diagnostic(
                "FFB-READINESS-FAMILIES",
                matrix_path,
                "required_families must list the nine readiness families exactly once",
            )
        )

    raw_checks = matrix.get("checks")
    if not isinstance(raw_checks, list):
        raw_checks = []
        diagnostics.append(
            _diagnostic("FFB-READINESS-CHECKS", matrix_path, "checks must be a list")
        )

    checks: list[dict[str, Any]] = []
    check_ids: set[str] = set()
    families: list[str] = []
    covered_requirements: set[str] = set()
    for index, raw_check in enumerate(raw_checks):
        path = matrix_path
        if not isinstance(raw_check, dict):
            diagnostics.append(
                _diagnostic(
                    "FFB-READINESS-CHECKS",
                    path,
                    f"check {index + 1} must be a mapping",
                )
            )
            continue
        check = dict(raw_check)
        checks.append(check)
        check_id = check.get("check_id")
        family = check.get("family")
        if not isinstance(check_id, str) or not check_id:
            diagnostics.append(
                _diagnostic(
                    "FFB-READINESS-CHECKS", path, f"check {index + 1} has no check_id"
                )
            )
        elif check_id in check_ids:
            diagnostics.append(
                _diagnostic(
                    "FFB-READINESS-CHECKS", path, f"duplicate check_id: {check_id}"
                )
            )
        else:
            check_ids.add(check_id)
        if not isinstance(family, str):
            diagnostics.append(
                _diagnostic(
                    "FFB-READINESS-FAMILIES", path, f"check {index + 1} has no family"
                )
            )
        else:
            families.append(family)
            if family not in EXPECTED_FAMILIES:
                diagnostics.append(
                    _diagnostic(
                        "FFB-READINESS-FAMILIES",
                        path,
                        f"unknown check family: {family}",
                    )
                )

        requirement_ids = _as_strings(check.get("requirement_ids"))
        if requirement_ids is None:
            diagnostics.append(
                _diagnostic(
                    "FFB-READINESS-REQUIREMENTS",
                    path,
                    f"{check_id or index + 1} requirement_ids must be a list",
                )
            )
        else:
            covered_requirements.update(requirement_ids)
            unknown = sorted(set(requirement_ids) - EXPECTED_REQUIREMENTS)
            if unknown:
                diagnostics.append(
                    _diagnostic(
                        "FFB-READINESS-REQUIREMENTS",
                        path,
                        f"{check_id or index + 1} has unknown requirements: {', '.join(unknown)}",
                    )
                )

        immutable_inputs = _as_strings(check.get("immutable_inputs"))
        if not immutable_inputs or any(
            not IMMUTABLE_ID_RE.fullmatch(item) for item in immutable_inputs
        ):
            diagnostics.append(
                _diagnostic(
                    "FFB-READINESS-IMMUTABLE",
                    path,
                    f"{check_id or index + 1} immutable_inputs must be content identities",
                )
            )

        command = check.get("reproduction_command")
        if not isinstance(command, str) or not command.strip():
            diagnostics.append(
                _diagnostic(
                    "FFB-READINESS-COMMAND",
                    path,
                    f"{check_id or index + 1} reproduction_command is missing",
                )
            )
        elif COMMAND_DENY_RE.search(command):
            diagnostics.append(
                _diagnostic(
                    "FFB-READINESS-COMMAND",
                    path,
                    f"{check_id or index + 1} command contains a prohibited capability",
                )
            )
            blocking_findings.append(
                f"{family or check_id or index + 1}: prohibited command"
            )

        expected_evidence = check.get("expected_evidence")
        if not isinstance(expected_evidence, str) or not expected_evidence.strip():
            diagnostics.append(
                _diagnostic(
                    "FFB-READINESS-EVIDENCE",
                    path,
                    f"{check_id or index + 1} expected_evidence is missing",
                )
            )
            blocking_findings.append(
                f"{family or check_id or index + 1}: missing evidence"
            )

        check_status = check.get("status")
        if check_status not in {"pass", "fail", "pending", "not-applicable"}:
            diagnostics.append(
                _diagnostic(
                    "FFB-READINESS-EVIDENCE",
                    path,
                    f"{check_id or index + 1} has an invalid status",
                )
            )
            blocking_findings.append(
                f"{family or check_id or index + 1}: invalid status"
            )
        elif check_status != "pass":
            blocking_findings.append(
                f"{family or check_id or index + 1}: status is {check_status}"
            )

        evidence_identity = check.get("evidence_identity")
        if not isinstance(evidence_identity, str) or not EVIDENCE_ID_RE.fullmatch(
            evidence_identity
        ):
            diagnostic_code = (
                "FFB-READINESS-PENDING-EVIDENCE"
                if check_status == "pending"
                else "FFB-READINESS-EVIDENCE"
            )
            diagnostic_path = (
                f"{path}#{check_id}" if isinstance(check_id, str) else str(path)
            )
            diagnostics.append(
                _diagnostic(
                    diagnostic_code,
                    Path(diagnostic_path),
                    f"{check_id or index + 1} evidence_identity is missing or mutable",
                )
            )
            blocking_findings.append(
                f"{family or check_id or index + 1}: missing evidence"
            )

    if len(checks) != len(EXPECTED_FAMILIES) or set(families) != set(EXPECTED_FAMILIES):
        diagnostics.append(
            _diagnostic(
                "FFB-READINESS-FAMILIES",
                matrix_path,
                "checks must contain each of the nine families exactly once",
            )
        )
    if len(families) != len(set(families)):
        diagnostics.append(
            _diagnostic(
                "FFB-READINESS-FAMILIES",
                matrix_path,
                "check families must be unique",
            )
        )

    missing_requirements = sorted(EXPECTED_REQUIREMENTS - covered_requirements)
    orphan_requirements = sorted(covered_requirements - EXPECTED_REQUIREMENTS)
    if missing_requirements or orphan_requirements:
        diagnostics.append(
            _diagnostic(
                "FFB-READINESS-REQUIREMENTS",
                matrix_path,
                "checks must have complete, non-orphaned requirement coverage",
            )
        )
        if missing_requirements:
            blocking_findings.append(
                f"missing requirements: {', '.join(missing_requirements)}"
            )
        if orphan_requirements:
            blocking_findings.append(
                f"orphan requirements: {', '.join(orphan_requirements)}"
            )

    if diagnostics:
        result_status: ReadinessStatus = "blocked"
    elif blocking_findings:
        result_status = "blocked"
    else:
        result_status = "ready"
    return _result(
        status=result_status,
        checks=checks,
        blocking_findings=blocking_findings,
        diagnostics=diagnostics,
        missing_requirements=missing_requirements,
        orphan_requirements=orphan_requirements,
    )


validate_public_readiness = validate_readiness
validate_publication_gate = validate_publication_authorization
