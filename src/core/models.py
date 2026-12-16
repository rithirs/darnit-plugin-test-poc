"""Standard-neutral data models and plugin protocol for compliance checks."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Protocol, runtime_checkable


class CheckStatus(str, Enum):
    """Outcome status of a compliance check."""

    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"
    ERROR = "ERROR"


@dataclass(frozen=True)
class Evidence:
    """Verifiable artifact or observation supporting a check outcome."""

    source: str
    confidence: float
    artifact_path: str | None = None
    details: str = ""

    def __post_init__(self) -> None:
        if not self.source or not self.source.strip():
            raise ValueError("Evidence 'source' must be a non-empty string.")
        if not (0.0 <= self.confidence <= 1.0):
            raise ValueError(
                f"Evidence 'confidence' must be between 0.0 and 1.0, got {self.confidence}."
            )


@dataclass(frozen=True)
class CheckResult:
    """Result produced by executing a single control check against a target."""

    check_id: str
    status: CheckStatus
    message: str
    evidence: tuple[Evidence, ...] = field(default_factory=tuple)
    metadata: dict[str, str] = field(default_factory=dict)

    def has_evidence(self) -> bool:
        """Return True if at least one Evidence item is attached."""
        return len(self.evidence) > 0


@runtime_checkable
class CompliancePlugin(Protocol):
    """Protocol implemented by standard-specific or domain-specific check plugins."""

    @property
    def plugin_id(self) -> str:
        """Unique identifier for the plugin."""
        ...

    @property
    def plugin_version(self) -> str:
        """Version string for the plugin."""
        ...

    def evaluate(self, target_dir: Path) -> list[CheckResult]:
        """Evaluate target_dir and return a list of CheckResult items."""
        ...