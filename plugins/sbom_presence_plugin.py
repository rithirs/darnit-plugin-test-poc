"""Minimal plugin checking for the presence of a repository SBOM."""

from __future__ import annotations

from pathlib import Path

from src.core.models import CheckResult, CheckStatus, Evidence
from src.toolkit.harness import FixtureScenario


class SBOMPresencePlugin:
    """Checks whether a non-empty sbom.json file is present."""

    @property
    def plugin_id(self) -> str:
        return "example-sbom-presence"

    @property
    def plugin_version(self) -> str:
        return "0.1.0"

    def evaluate(self, target_dir: Path) -> list[CheckResult]:
        sbom_path = target_dir / "sbom.json"
        relative_path = "sbom.json"

        if not sbom_path.is_file():
            return [
                CheckResult(
                    check_id="SBOM-01-PRESENT",
                    status=CheckStatus.FAIL,
                    message="Missing sbom.json.",
                    evidence=(
                        Evidence(
                            source="filesystem_check",
                            confidence=0.9,
                            artifact_path=relative_path,
                            details="No sbom.json file found.",
                        ),
                    ),
                )
            ]

        if sbom_path.stat().st_size == 0:
            return [
                CheckResult(
                    check_id="SBOM-01-PRESENT",
                    status=CheckStatus.INCONCLUSIVE,
                    message="sbom.json exists but is empty.",
                    evidence=(
                        Evidence(
                            source="filesystem_check",
                            confidence=0.5,
                            artifact_path=relative_path,
                            details="An empty file does not establish SBOM presence.",
                        ),
                    ),
                )
            ]

        return [
            CheckResult(
                check_id="SBOM-01-PRESENT",
                status=CheckStatus.PASS,
                message="A non-empty sbom.json is present.",
                evidence=(
                    Evidence(
                        source="filesystem_check",
                        confidence=0.95,
                        artifact_path=relative_path,
                        details="Found a non-empty sbom.json file.",
                    ),
                ),
            )
        ]

    @staticmethod
    def default_fixtures() -> list[FixtureScenario]:
        """Return standard fixture scenarios for the shared plugin harness."""
        return [
            FixtureScenario(
                name="sbom_present",
                scenario_type="compliant",
                files={
                    "sbom.json": (
                        '{"bomFormat":"CycloneDX","specVersion":"1.5",'
                        '"components":[]}\n'
                    ),
                },
                expected_statuses={"SBOM-01-PRESENT": (CheckStatus.PASS,)},
            ),
            FixtureScenario(
                name="sbom_missing",
                scenario_type="non_compliant",
                expected_statuses={"SBOM-01-PRESENT": (CheckStatus.FAIL,)},
            ),
            FixtureScenario(
                name="sbom_empty",
                scenario_type="ambiguous_missing_evidence",
                files={"sbom.json": ""},
                expected_statuses={"SBOM-01-PRESENT": (CheckStatus.INCONCLUSIVE,)},
            ),
        ]
