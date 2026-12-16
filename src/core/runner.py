"""Core execution engine enforcing evidence invariants and deterministic output."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from src.core.models import CheckResult, CheckStatus, CompliancePlugin, Evidence

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AttestationReport:
    """Deterministic attestation summary for a plugin run against a target."""

    plugin_id: str
    plugin_version: str
    target_path: str
    generated_at: str
    results: tuple[CheckResult, ...]

    def to_dict(self) -> dict[str, object]:
        """Serialize report into a deterministic dictionary."""
        counts = {status.value: 0 for status in CheckStatus}
        for item in self.results:
            counts[item.status.value] += 1

        return {
            "plugin_id": self.plugin_id,
            "plugin_version": self.plugin_version,
            "target_path": self.target_path,
            "generated_at": self.generated_at,
            "summary": counts,
            "checks": [
                {
                    "check_id": r.check_id,
                    "status": r.status.value,
                    "message": r.message,
                    "evidence": [
                        {
                            "source": ev.source,
                            "confidence": ev.confidence,
                            "artifact_path": ev.artifact_path,
                            "details": ev.details,
                        }
                        for ev in r.evidence
                    ],
                    "metadata": dict(sorted(r.metadata.items())),
                }
                for r in sorted(self.results, key=lambda x: x.check_id)
            ],
        }

    def to_json(self, indent: int = 2) -> str:
        """Render deterministic JSON attestation summary."""
        return json.dumps(self.to_dict(), indent=indent, sort_keys=False)


class ComplianceRunner:
    """Executes a CompliancePlugin and enforces evidence requirements on PASS."""

    def __init__(self, timestamp_iso: str | None = None) -> None:
        self._timestamp_iso = timestamp_iso

    def _enforce_evidence_invariant(self, result: CheckResult) -> CheckResult:
        """Downgrade PASS verdicts that lack sufficiently confident evidence."""
        if result.status == CheckStatus.PASS:
            reasons = []
            if not result.evidence:
                reasons.append("no evidence items were provided")
            if any(evidence.confidence < 0.8 for evidence in result.evidence):
                reasons.append("evidence confidence is below the required 0.8")

            if not reasons:
                return result

            reason = "; ".join(reasons)
            logger.warning(
                "Downgraded PASS for check '%s' to INCONCLUSIVE: %s.",
                result.check_id,
                reason,
            )
            return CheckResult(
                check_id=result.check_id,
                status=CheckStatus.INCONCLUSIVE,
                message=(
                    f"PASS for '{result.check_id}' was downgraded to INCONCLUSIVE: "
                    f"{reason}."
                ),
                evidence=result.evidence,
                metadata={**result.metadata, "evidence_enforced": "true"},
            )
        return result

    def run(self, plugin: CompliancePlugin, target_dir: Path) -> AttestationReport:
        """Run all checks from a plugin against target_dir."""
        resolved_target = target_dir.resolve()
        if not resolved_target.exists() or not resolved_target.is_dir():
            raise FileNotFoundError(f"Target directory does not exist: {resolved_target}")

        raw_results = plugin.evaluate(resolved_target)
        enforced = tuple(self._enforce_evidence_invariant(r) for r in raw_results)

        timestamp = (
            self._timestamp_iso
            if self._timestamp_iso is not None
            else datetime.now(timezone.utc).isoformat()
        )

        return AttestationReport(
            plugin_id=plugin.plugin_id,
            plugin_version=plugin.plugin_version,
            target_path=str(resolved_target),
            generated_at=timestamp,
            results=enforced,
        )