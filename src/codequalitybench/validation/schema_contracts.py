from __future__ import annotations

import json
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError
from referencing import Registry, Resource


class SchemaDiagnosticCode(StrEnum):
    INVALID_SCHEMA = "FFB-SCHEMA-INVALID"
    UNKNOWN_SCHEMA = "FFB-SCHEMA-UNKNOWN"
    REQUIRED_PROPERTY = "FFB-SCHEMA-REQUIRED"
    CLOSED_OBJECT = "FFB-SCHEMA-CLOSED"
    INVALID_TYPE = "FFB-SCHEMA-TYPE"
    INVALID_ENUM = "FFB-SCHEMA-ENUM"
    INVALID_PATTERN = "FFB-SCHEMA-PATTERN"
    INVALID_CONSTRAINT = "FFB-SCHEMA-CONSTRAINT"


@dataclass(frozen=True, slots=True)
class SchemaDiagnostic:
    """Stable non-echoing diagnostic for one canonical contract failure."""

    code: SchemaDiagnosticCode
    schema_name: str
    location: str
    keyword: str


class SchemaContractError(ValueError):
    """Raised when a canonical schema or instance violates its contract."""

    def __init__(
        self, message: str, *, diagnostic: SchemaDiagnostic | None = None
    ) -> None:
        super().__init__(message)
        self.diagnostic = diagnostic


_EVIDENCE_SCHEMA_NAMES = frozenset(
    {
        "artifact-descriptor.schema.json",
        "cleanup-receipt.schema.json",
        "evidence-manifest.schema.json",
        "git-evidence-bundle.schema.json",
        "missing-evidence.schema.json",
        "reconstruction-receipt.schema.json",
        "redaction-receipt.schema.json",
        "regrade-receipt.schema.json",
        "retention-receipt.schema.json",
    }
)


def _instance_diagnostic(
    schema_name: str, error: ValidationError
) -> tuple[SchemaDiagnostic, str]:
    location = ".".join(str(part) for part in error.absolute_path) or "<root>"
    keyword = str(error.validator or "constraint")
    code_by_keyword = {
        "additionalProperties": SchemaDiagnosticCode.CLOSED_OBJECT,
        "required": SchemaDiagnosticCode.REQUIRED_PROPERTY,
        "type": SchemaDiagnosticCode.INVALID_TYPE,
        "enum": SchemaDiagnosticCode.INVALID_ENUM,
        "const": SchemaDiagnosticCode.INVALID_ENUM,
        "pattern": SchemaDiagnosticCode.INVALID_PATTERN,
    }
    code = code_by_keyword.get(keyword, SchemaDiagnosticCode.INVALID_CONSTRAINT)
    diagnostic = SchemaDiagnostic(code, schema_name, location, keyword)
    if keyword == "additionalProperties":
        detail = "Additional properties are not allowed"
    elif keyword == "required":
        required = error.validator_value
        missing = "required property"
        if isinstance(required, list) and isinstance(error.instance, dict):
            missing = next(
                (name for name in required if name not in error.instance), missing
            )
        detail = f"required property is missing: {missing}"
    elif keyword in {"enum", "const"}:
        detail = "value is not in the closed enumeration"
    elif keyword == "pattern":
        detail = "value does not match the required pattern"
    elif keyword == "type":
        detail = "value has an invalid type"
    else:
        detail = "value violates a canonical schema constraint"
    return diagnostic, f"{schema_name} at {location}: {detail}"


def _load_schemas(schema_root: Path) -> dict[str, dict[str, Any]]:
    schemas: dict[str, dict[str, Any]] = {}
    schema_ids: dict[str, str] = {}
    for path in sorted(schema_root.glob("*.schema.json")):
        try:
            document = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            raise SchemaContractError(f"{path.name}: {exc}") from exc
        if not isinstance(document, dict):
            raise SchemaContractError(f"{path.name}: schema must be an object")
        schema_id = document.get("$id")
        if not isinstance(schema_id, str) or not schema_id:
            raise SchemaContractError(
                f"{path.name}: schema must declare a nonempty $id"
            )
        if previous_name := schema_ids.get(schema_id):
            raise SchemaContractError(
                f"{path.name}: duplicate schema $id also declared by {previous_name}: "
                f"{schema_id}"
            )
        schema_ids[schema_id] = path.name
        schemas[path.name] = document
    if not schemas:
        raise SchemaContractError("no canonical schemas found")
    return schemas


def _load_registry(schema_root: Path) -> dict[str, Any] | None:
    """Load the optional local schema registry without permitting remote lookup."""

    registry_path = schema_root / "registry.json"
    if not registry_path.exists():
        return None
    try:
        registry = json.loads(registry_path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        raise SchemaContractError(f"registry.json: {exc}") from exc
    if not isinstance(registry, dict):
        raise SchemaContractError("registry.json: registry must be an object")
    return registry


def _validate_registry(
    schema_root: Path, schemas: dict[str, dict[str, Any]], registry: dict[str, Any]
) -> None:
    entries = registry.get("schemas")
    if not isinstance(entries, list):
        raise SchemaContractError("registry.json: schemas must be a list")

    registered: dict[str, dict[str, Any]] = {}
    for entry in entries:
        if not isinstance(entry, dict):
            raise SchemaContractError("registry.json: schema entries must be objects")
        path = entry.get("path")
        name = entry.get("name")
        version = entry.get("version")
        if not isinstance(path, str) or not isinstance(name, str):
            raise SchemaContractError(
                "registry.json: schema entries require string name and path"
            )
        if path in registered:
            raise SchemaContractError(f"registry.json: duplicate schema path: {path}")
        registered[path] = entry
        if path not in schemas:
            raise SchemaContractError(
                f"registry.json: unlisted or missing schema: {path}"
            )
        if not isinstance(version, str) or not version:
            raise SchemaContractError(f"registry.json: invalid version for {path}")
        schema_version = schemas[path].get("properties", {}).get("schema_version", {})
        if (
            isinstance(schema_version, dict)
            and "const" in schema_version
            and version != schema_version["const"]
        ):
            raise SchemaContractError(
                f"registry.json: version mismatch for {path}: {version}"
            )

    unregistered = sorted(set(schemas) - set(registered))
    if unregistered:
        raise SchemaContractError(
            "registry.json: schemas missing registry entries: "
            + ", ".join(unregistered)
        )

    for key in ("schema_version", "observability_version"):
        value = registry.get(key)
        if value is not None and (
            not isinstance(value, str)
            or not value.count(".") == 2
            or any(not part.isdigit() for part in value.split("."))
        ):
            raise SchemaContractError(f"registry.json: {key} must be semantic version")


def _registry(schemas: dict[str, dict[str, Any]]) -> Registry:
    resources = [
        (document["$id"], Resource.from_contents(document))
        for document in schemas.values()
    ]
    return Registry().with_resources(resources)


def _iter_references(value: object) -> list[str]:
    references: list[str] = []
    if isinstance(value, dict):
        reference = value.get("$ref")
        if isinstance(reference, str):
            references.append(reference)
        for item in value.values():
            references.extend(_iter_references(item))
    elif isinstance(value, list):
        for item in value:
            references.extend(_iter_references(item))
    return references


def _resolve_json_pointer(document: object, fragment: str) -> None:
    if not fragment:
        return
    pointer = unquote(fragment)
    if not pointer.startswith("/"):
        raise SchemaContractError(f"unsupported non-pointer fragment: #{fragment}")
    current = document
    for raw_part in pointer[1:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        try:
            if isinstance(current, dict):
                current = current[part]
            elif isinstance(current, list):
                current = current[int(part)]
            else:
                raise KeyError(part)
        except (KeyError, IndexError, ValueError) as exc:
            raise SchemaContractError(f"dangling JSON Pointer: #{fragment}") from exc


def _validate_reference_closure(
    schemas: dict[str, dict[str, Any]], source_name: str, document: dict[str, Any]
) -> None:
    for reference in _iter_references(document):
        parsed = urlsplit(reference)
        if (
            parsed.scheme
            or parsed.netloc
            or parsed.query
            or parsed.path.startswith("/")
            or "/" in parsed.path
        ):
            raise SchemaContractError(
                f"{source_name}: nonlocal schema reference is forbidden: {reference}"
            )
        target_name = parsed.path or source_name
        try:
            target = schemas[target_name]
        except KeyError as exc:
            raise SchemaContractError(
                f"{source_name}: dangling schema reference: {reference}"
            ) from exc
        try:
            _resolve_json_pointer(target, parsed.fragment)
        except SchemaContractError as exc:
            raise SchemaContractError(f"{source_name}: {exc}") from exc


def validate_schema_set(schema_root: Path) -> None:
    """Compile every local Draft 2020-12 schema without remote resolution."""

    schemas = _load_schemas(schema_root)
    registry = _load_registry(schema_root)
    if registry is not None:
        _validate_registry(schema_root, schemas, registry)
    for name, document in schemas.items():
        try:
            Draft202012Validator.check_schema(document)
        except SchemaError as exc:
            raise SchemaContractError(f"{name}: {exc.message}") from exc
        _validate_reference_closure(schemas, name, document)


def validate_schema_instance(
    schema_root: Path, schema_name: str, instance: object
) -> None:
    """Validate one instance against the canonical local schema registry."""

    schemas = _load_schemas(schema_root)
    local_registry = _load_registry(schema_root)
    if local_registry is not None:
        _validate_registry(schema_root, schemas, local_registry)
    try:
        schema = schemas[schema_name]
    except KeyError as exc:
        diagnostic = SchemaDiagnostic(
            SchemaDiagnosticCode.UNKNOWN_SCHEMA,
            schema_name,
            "<root>",
            "schema",
        )
        raise SchemaContractError(
            f"unknown canonical schema: {schema_name}", diagnostic=diagnostic
        ) from exc
    try:
        Draft202012Validator.check_schema(schema)
        _validate_reference_closure(schemas, schema_name, schema)
        Draft202012Validator(schema, registry=_registry(schemas)).validate(instance)
    except SchemaError as exc:
        diagnostic = SchemaDiagnostic(
            SchemaDiagnosticCode.INVALID_SCHEMA,
            schema_name,
            "<root>",
            "schema",
        )
        raise SchemaContractError(
            f"{schema_name}: invalid canonical schema", diagnostic=diagnostic
        ) from exc
    except ValidationError as exc:
        location = ".".join(str(part) for part in exc.absolute_path) or "<root>"
        if schema_name in _EVIDENCE_SCHEMA_NAMES:
            diagnostic, message = _instance_diagnostic(schema_name, exc)
            raise SchemaContractError(message, diagnostic=diagnostic) from exc
        raise SchemaContractError(
            f"{schema_name} at {location}: {exc.message}"
        ) from exc
