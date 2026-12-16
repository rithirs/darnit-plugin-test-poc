"""Tests for the shared plugin testing toolkit, core runner invariants, and sample plugin."""

from __future__ import annotations

import json
from pathlib import Path

from plugins.example_hygiene_plugin import HygienePlugin
from plugins.sbom_presence_plugin import SBOMPresencePlugin
from src.core.models import CheckResult, CheckStatus, Evidence
from src.core.runner import ComplianceRunner
from src.toolkit.harness import FixtureScenario, PluginTestHarness, format_report_table, main


class _BuggyEmptyEvidencePlugin:
    """Intentionally buggy plugin that claims PASS with an empty evidence tuple."""

    @property
    def plugin_id(self) -> str:
        return "buggy-no-evidence"

    @property
    def plugin_version(self) -> str:
        return "0.0.1-buggy"

    def evaluate(self, target_dir: Path) -> list[CheckResult]:
        return [
            CheckResult(
                check_id="BUG-01-UNVERIFIED-PASS",
                status=CheckStatus.PASS,
                message="Claiming pass without providing evidence.",
                evidence=(),
            )
        ]


def test_plugins_via_shared_standard_neutral_harness() -> None:
    harness = PluginTestHarness()
    plugins_and_fixtures = (
        (HygienePlugin(), HygienePlugin.default_fixtures()),
        (SBOMPresencePlugin(), SBOMPresencePlugin.default_fixtures()),
    )

    for plugin, fixtures in plugins_and_fixtures:
        report = harness.run_scenarios(plugin, fixtures)

        assert report.total_scenarios == 3
        assert report.passed_scenarios == 3
        assert report.false_positive_count == 0
        assert report.precision == 1.0
        for outcome in report.outcomes:
            assert outcome.passed, f"Scenario failed: {outcome.violations}"


def test_runner_downgrades_pass_without_evidence(tmp_path: Path, caplog) -> None:
    runner = ComplianceRunner(timestamp_iso="2026-06-01T12:00:00+00:00")
    plugin = _BuggyEmptyEvidencePlugin()

    attestation = runner.run(plugin, tmp_path)

    assert len(attestation.results) == 1
    result = attestation.results[0]
    assert result.check_id == "BUG-01-UNVERIFIED-PASS"
    assert result.status == CheckStatus.INCONCLUSIVE
    assert not result.has_evidence()
    assert "no evidence items were provided" in result.message
    assert "no evidence items were provided" in caplog.text

    parsed_json = json.loads(attestation.to_json())
    assert parsed_json["summary"]["PASS"] == 0
    assert parsed_json["summary"]["INCONCLUSIVE"] == 1


def test_runner_downgrades_pass_with_low_confidence_evidence(tmp_path: Path, caplog) -> None:
    class _LowConfidencePlugin:
        plugin_id = "low-confidence"
        plugin_version = "1.0.0"

        def evaluate(self, target_dir: Path) -> list[CheckResult]:
            return [
                CheckResult(
                    check_id="CHK-LOW-CONFIDENCE",
                    status=CheckStatus.PASS,
                    message="Claiming pass with low-confidence evidence.",
                    evidence=(Evidence(source="test", confidence=0.79),),
                )
            ]

    attestation = ComplianceRunner().run(_LowConfidencePlugin(), tmp_path)
    result = attestation.results[0]

    assert result.status == CheckStatus.INCONCLUSIVE
    assert result.evidence[0].confidence == 0.79
    assert "evidence confidence is below the required 0.8" in result.message
    assert "evidence confidence is below the required 0.8" in caplog.text


def test_runner_preserves_pass_at_confidence_threshold(tmp_path: Path) -> None:
    class _ThresholdConfidencePlugin:
        plugin_id = "threshold-confidence"
        plugin_version = "1.0.0"

        def evaluate(self, target_dir: Path) -> list[CheckResult]:
            return [
                CheckResult(
                    check_id="CHK-THRESHOLD-CONFIDENCE",
                    status=CheckStatus.PASS,
                    message="Evidence meets the confidence threshold.",
                    evidence=(Evidence(source="test", confidence=0.8),),
                )
            ]

    attestation = ComplianceRunner().run(_ThresholdConfidencePlugin(), tmp_path)

    assert attestation.results[0].status == CheckStatus.PASS


def test_harness_detects_false_positive_in_non_compliant_scenario() -> None:
    class _OverlyOptimisticPlugin:
        plugin_id = "optimistic"
        plugin_version = "1.0.0"

        def evaluate(self, target_dir: Path) -> list[CheckResult]:
            return [
                CheckResult(
                    check_id="CHK-1",
                    status=CheckStatus.PASS,
                    message="Always passes even when missing.",
                    evidence=(Evidence(source="stub", confidence=0.9),),
                )
            ]

    harness = PluginTestHarness()
    scenarios = [
        FixtureScenario(
            name="should_not_pass",
            scenario_type="non_compliant",
            files={},
            expected_statuses={"CHK-1": (CheckStatus.FAIL,)},
        )
    ]

    report = harness.run_scenarios(_OverlyOptimisticPlugin(), scenarios)
    assert report.passed_scenarios == 0
    assert report.false_positive_count == 1
    assert report.precision == 0.0
    table = format_report_table(report)
    assert "False Positives: 1" in table


def test_cli_harness_entrypoint_exits_zero(capsys) -> None:
    plugin_specs = (
        ("plugins.example_hygiene_plugin:HygienePlugin", "example-repo-hygiene"),
        ("plugins.sbom_presence_plugin:SBOMPresencePlugin", "example-sbom-presence"),
    )

    for plugin_spec, plugin_id in plugin_specs:
        exit_code = main(["--plugin", plugin_spec])
        captured = capsys.readouterr()

        assert exit_code == 0
        assert plugin_id in captured.out
        assert "False Positives: 0" in captured.out