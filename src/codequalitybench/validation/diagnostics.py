from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True, order=True)
class Diagnostic:
    code: str
    path: str
    message: str


@dataclass(frozen=True)
class ValidationReport:
    diagnostics: tuple[Diagnostic, ...]

    @property
    def ok(self) -> bool:
        return not self.diagnostics

    def as_dict(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "diagnostics": [asdict(item) for item in self.diagnostics],
        }


def report(diagnostics: list[Diagnostic]) -> ValidationReport:
    return ValidationReport(tuple(sorted(diagnostics)))
