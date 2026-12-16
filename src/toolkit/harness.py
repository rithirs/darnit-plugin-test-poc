"""Shared plugin testing toolkit, fixture scenarios, and CLI reliability runner."""

from __future__ import annotations

import argparse
import importlib
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from src.core.models import CheckResult, CheckStatus, CompliancePlugin
from src.core.runner import ComplianceRunner


@dataclass(frozen=True)
class FixtureScenario:
    """Declares a fixture repository setup and expected check outcomes."""

    name: str
    scenario_type: str  # "compliant" | "non_compliant" | "ambiguous_missing_evidence"
    files: dict[str, str] = field(default_factory=dict)
    expected_statuses: dict[str, tuple[CheckStatus, ...]] = field(default_factory=dict)


@dataclass(frozen=True)
class ScenarioOutcome:
    """Evaluation result for a single fixture scenario."""

    scenario_name: str
    scenario_type: str
    passed: bool
    violations: tuple[str, ...]
    observed_statuses: dict[str, CheckStatus]


@dataclass(frozen=True)
class HarnessReport:
    """Aggregated reliability metrics across all fixture scenarios."""

    plugin_id: str
    plugin_version: str
    outcomes: tuple[ScenarioOutcome, ...]

    @property
    def total_scenarios(self) -> int:
        return len(self.outcomes)

    @property
    def passed_scenarios(self) -> int:
        return sum(1 for o in self.outcomes if o.passed)

    @property
    def false_positive_count(self) -> int:
        """Count PASS statuses emitted in non-compliant or ambiguous scenarios."""
        fp = 0
        for outcome in self.outcomes:
            if outcome.scenario_type in {"non_compliant", "ambiguous_missing_evidence"}:
                for status in outcome.observed_statuses.values():
                    if status == CheckStatus.PASS:
                        fp += 1
        return fp

    @property
    def expected_pass_total(self) -> int:
        """Total check expectations in compliant scenarios."""
        total = 0
        for outcome in self.outcomes:
            if outcome.scenario_type == "compliant":
                total += len(outcome.observed_statuses)
        return total

    @property
    def true_positive_count(self) -> int:
        """Count PASS statuses emitted in compliant scenarios."""
        tp = 0
        for outcome in self.outcomes:
            if outcome.scenario_type == "compliant":
                for status in outcome.observed_statuses.values():
                    if status == CheckStatus.PASS:
                        tp += 1
        return tp

    @property
    def precision(self) -> float:
        """Precision across evaluated checks: TP / (TP + FP), or 1.0 if denominator is 0."""
        denom = self.true_positive_count + self.false_positive_count
        if denom == 0:
            return 1.0
        return self.true_positive_count / denom


class PluginTestHarness:
    """Shared harness for validating compliance plugins against synthetic fixtures."""

    def __init__(self, runner: ComplianceRunner | None = None) -> None:
        self._runner = runner or ComplianceRunner(timestamp_iso="2026-01-01T00:00:00+00:00")

    def run_scenarios(
        self,
        plugin: CompliancePlugin,
        scenarios: list[FixtureScenario],
    ) -> HarnessReport:
        outcomes: list[ScenarioOutcome] = []

        with tempfile.TemporaryDirectory(prefix="plugin_harness_") as tmp_root:
            root_path = Path(tmp_root)

            for idx, scenario in enumerate(scenarios):
                repo_dir = root_path / f"scenario_{idx}_{scenario.name}"
                repo_dir.mkdir(parents=True, exist_ok=True)

                for rel_path, content in scenario.files.items():
                    file_path = repo_dir / rel_path
                    file_path.parent.mkdir(parents=True, exist_ok=True)
                    file_path.write_text(content, encoding="utf-8")

                report = self._runner.run(plugin, repo_dir)
                by_id: dict[str, CheckResult] = {r.check_id: r for r in report.results}
                observed_statuses: dict[str, CheckStatus] = {
                    cid: res.status for cid, res in by_id.items()
                }

                violations: list[str] = []

                for check_id, allowed in scenario.expected_statuses.items():
                    actual_res = by_id.get(check_id)
                    if actual_res is None:
                        violations.append(f"Missing expected check '{check_id}'")
                        continue

                    if actual_res.status not in allowed:
                        allowed_str = ", ".join(s.value for s in allowed)
                        violations.append(
                            f"Check '{check_id}' returned {actual_res.status.value}, "
                            f"expected one of [{allowed_str}]"
                        )

                    if actual_res.status == CheckStatus.PASS and not actual_res.has_evidence():
                        violations.append(
                            f"Check '{check_id}' returned PASS without evidence"
                        )

                if scenario.scenario_type in {"non_compliant", "ambiguous_missing_evidence"}:
                    for res in report.results:
                        if res.status == CheckStatus.PASS:
                            violations.append(
                                f"False-positive PASS in '{scenario.scenario_type}' "
                                f"scenario for check '{res.check_id}'"
                            )

                outcomes.append(
                    ScenarioOutcome(
                        scenario_name=scenario.name,
                        scenario_type=scenario.scenario_type,
                        passed=len(violations) == 0,
                        violations=tuple(violations),
                        observed_statuses=observed_statuses,
                    )
                )

        return HarnessReport(
            plugin_id=plugin.plugin_id,
            plugin_version=plugin.plugin_version,
            outcomes=tuple(outcomes),
        )


def load_plugin_from_spec(spec: str) -> CompliancePlugin:
    """Load a plugin instance from 'module.path:ClassName'."""
    if ":" not in spec:
        raise ValueError(f"Invalid plugin spec '{spec}'. Expected 'module.path:ClassName'.")
    module_name, class_name = spec.split(":", 1)
    module = importlib.import_module(module_name)
    cls: Callable[[], CompliancePlugin] = getattr(module, class_name)
    instance = cls()
    if not isinstance(instance, CompliancePlugin):
        raise TypeError(f"Object '{spec}' does not implement CompliancePlugin.")
    return instance


def format_report_table(report: HarnessReport) -> str:
    """Format a HarnessReport into a readable ASCII reliability table."""
    lines = [
        f"Plugin: {report.plugin_id} (v{report.plugin_version})",
        f"Scenarios Passed: {report.passed_scenarios}/{report.total_scenarios} | "
        f"False Positives: {report.false_positive_count} | "
        f"Precision: {report.precision:.2f}",
        "-" * 78,
        f"{'Scenario':<32} {'Type':<26} {'Result':<8} {'Details'}",
        "-" * 78,
    ]
    for outcome in report.outcomes:
        status_label = "PASS" if outcome.passed else "FAIL"
        details = "; ".join(outcome.violations) if outcome.violations else "OK"
        lines.append(
            f"{outcome.scenario_name:<32} {outcome.scenario_type:<26} "
            f"{status_label:<8} {details}"
        )
    lines.append("-" * 78)
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run shared plugin fixture validation suite."
    )
    parser.add_argument(
        "--plugin",
        default="plugins.example_hygiene_plugin:HygienePlugin",
        help="Plugin import path in 'module.path:ClassName' format.",
    )
    args = parser.parse_args(argv)

    plugin = load_plugin_from_spec(args.plugin)
    scenarios_fn = getattr(plugin, "default_fixtures", None)
    if callable(scenarios_fn):
        scenarios = scenarios_fn()
    else:
        raise RuntimeError(f"Plugin '{args.plugin}' does not expose default_fixtures().")

    harness = PluginTestHarness()
    report = harness.run_scenarios(plugin, scenarios)
    print(format_report_table(report))
    return 0 if report.passed_scenarios == report.total_scenarios else 1


if __name__ == "__main__":
    sys.exit(main())