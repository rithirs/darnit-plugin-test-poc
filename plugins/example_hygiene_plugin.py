"""Standalone sample compliance plugin checking basic repository hygiene controls."""

from __future__ import annotations

import re
from pathlib import Path

from src.core.models import CheckResult, CheckStatus, Evidence
from src.toolkit.harness import FixtureScenario

_SHA_PIN_RE = re.compile(r"uses:\s*[^@\s]+@[0-9a-fA-F]{40}\b")
_USES_LINE_RE = re.compile(r"^\s*-\s*uses:\s*(.+)$", re.MULTILINE)


class HygienePlugin:
    """Checks repository hygiene artifacts without depending on other plugins."""

    @property
    def plugin_id(self) -> str:
        return "example-repo-hygiene"

    @property
    def plugin_version(self) -> str:
        return "0.1.0"

    def _check_security_policy(self, target_dir: Path) -> CheckResult:
        candidates = [target_dir / "SECURITY.md", target_dir / ".github" / "SECURITY.md"]
        for path in candidates:
            if path.is_file():
                content = path.read_text(encoding="utf-8", errors="replace").strip()
                if len(content) >= 20:
                    rel = str(path.relative_to(target_dir))
                    return CheckResult(
                        check_id="HYG-01-SECURITY-POLICY",
                        status=CheckStatus.PASS,
                        message="Security policy file present with reporting instructions.",
                        evidence=(
                            Evidence(
                                source="filesystem_check",
                                confidence=0.95,
                                artifact_path=rel,
                                details=f"Found non-empty policy ({len(content)} chars).",
                            ),
                        ),
                    )
                rel = str(path.relative_to(target_dir))
                return CheckResult(
                    check_id="HYG-01-SECURITY-POLICY",
                    status=CheckStatus.INCONCLUSIVE,
                    message="Security policy file is too short to verify reporting details.",
                    evidence=(
                        Evidence(
                            source="filesystem_check",
                            confidence=0.6,
                            artifact_path=rel,
                            details=f"File length {len(content)} chars below 20-char minimum.",
                        ),
                    ),
                )

        return CheckResult(
            check_id="HYG-01-SECURITY-POLICY",
            status=CheckStatus.FAIL,
            message="Missing SECURITY.md in repository root or .github/.",
            evidence=(
                Evidence(
                    source="filesystem_check",
                    confidence=0.9,
                    artifact_path="SECURITY.md",
                    details="No security policy file found.",
                ),
            ),
        )

    def _check_pinned_workflows(self, target_dir: Path) -> CheckResult:
        workflows_dir = target_dir / ".github" / "workflows"
        if not workflows_dir.is_dir():
            return CheckResult(
                check_id="HYG-02-PINNED-WORKFLOWS",
                status=CheckStatus.INCONCLUSIVE,
                message="No .github/workflows directory found; workflow pinning cannot be verified.",
                evidence=(
                    Evidence(
                        source="filesystem_check",
                        confidence=0.5,
                        artifact_path=".github/workflows",
                        details="Workflows directory absent.",
                    ),
                ),
            )

        workflow_files = sorted(
            list(workflows_dir.glob("*.yml")) + list(workflows_dir.glob("*.yaml"))
        )
        if not workflow_files:
            return CheckResult(
                check_id="HYG-02-PINNED-WORKFLOWS",
                status=CheckStatus.INCONCLUSIVE,
                message="Workflow directory exists but contains no YAML workflow files.",
                evidence=(
                    Evidence(
                        source="filesystem_check",
                        confidence=0.5,
                        artifact_path=".github/workflows",
                        details="Zero workflow YAML files found.",
                    ),
                ),
            )

        unpinned: list[str] = []
        pinned_evidence: list[Evidence] = []

        for wf in workflow_files:
            rel = str(wf.relative_to(target_dir))
            text = wf.read_text(encoding="utf-8", errors="replace")
            uses_matches = _USES_LINE_RE.findall(text)
            for raw_ref in uses_matches:
                ref = raw_ref.strip().strip("'\"")
                if ref.startswith("./"):
                    continue
                if not _SHA_PIN_RE.search(f"uses: {ref}"):
                    unpinned.append(f"{rel}:{ref}")
                else:
                    pinned_evidence.append(
                        Evidence(
                            source="workflow_parser",
                            confidence=0.9,
                            artifact_path=rel,
                            details=f"SHA-pinned action: {ref}",
                        )
                    )

        if unpinned:
            return CheckResult(
                check_id="HYG-02-PINNED-WORKFLOWS",
                status=CheckStatus.FAIL,
                message=f"Found unpinned workflow actions: {', '.join(unpinned)}",
                evidence=(
                    Evidence(
                        source="workflow_parser",
                        confidence=0.9,
                        artifact_path=".github/workflows",
                        details=f"Unpinned references: {unpinned}",
                    ),
                ),
            )

        if not pinned_evidence:
            return CheckResult(
                check_id="HYG-02-PINNED-WORKFLOWS",
                status=CheckStatus.INCONCLUSIVE,
                message="Workflow files contain no external action references to verify.",
                evidence=(
                    Evidence(
                        source="workflow_parser",
                        confidence=0.5,
                        artifact_path=".github/workflows",
                        details="No external 'uses:' entries found.",
                    ),
                ),
            )

        return CheckResult(
            check_id="HYG-02-PINNED-WORKFLOWS",
            status=CheckStatus.PASS,
            message="All external workflow actions are pinned to full commit SHAs.",
            evidence=tuple(pinned_evidence),
        )

    def _check_ci_config(self, target_dir: Path) -> CheckResult:
        ci_config = target_dir / ".ci-policy.json"
        if not ci_config.is_file():
            return CheckResult(
                check_id="HYG-03-CI-GUARD",
                status=CheckStatus.INCONCLUSIVE,
                message="Missing .ci-policy.json; CI verification status is ambiguous.",
                evidence=(
                    Evidence(
                        source="filesystem_check",
                        confidence=0.5,
                        artifact_path=".ci-policy.json",
                        details="CI policy configuration file not found.",
                    ),
                ),
            )

        content = ci_config.read_text(encoding="utf-8", errors="replace")
        if '"require_status_checks": true' in content.lower():
            return CheckResult(
                check_id="HYG-03-CI-GUARD",
                status=CheckStatus.PASS,
                message="CI policy requires status checks prior to merge.",
                evidence=(
                    Evidence(
                        source="config_reader",
                        confidence=0.9,
                        artifact_path=".ci-policy.json",
                        details="require_status_checks is enabled.",
                    ),
                ),
            )

        return CheckResult(
            check_id="HYG-03-CI-GUARD",
            status=CheckStatus.FAIL,
            message="CI policy does not require status checks.",
            evidence=(
                Evidence(
                    source="config_reader",
                    confidence=0.9,
                    artifact_path=".ci-policy.json",
                    details="require_status_checks is not enabled.",
                ),
            ),
        )

    def evaluate(self, target_dir: Path) -> list[CheckResult]:
        return [
            self._check_security_policy(target_dir),
            self._check_pinned_workflows(target_dir),
            self._check_ci_config(target_dir),
        ]

    @staticmethod
    def default_fixtures() -> list[FixtureScenario]:
        """Standard fixture scenarios for testing HygienePlugin in the shared harness."""
        sha = "a" * 40
        return [
            FixtureScenario(
                name="repo_compliant",
                scenario_type="compliant",
                files={
                    "SECURITY.md": "# Security Policy\nPlease report vulnerabilities privately.\n",
                    ".github/workflows/ci.yml": (
                        "jobs:\n"
                        "  test:\n"
                        "    steps:\n"
                        f"      - uses: actions/checkout@{sha}\n"
                    ),
                    ".ci-policy.json": '{"require_status_checks": true}\n',
                },
                expected_statuses={
                    "HYG-01-SECURITY-POLICY": (CheckStatus.PASS,),
                    "HYG-02-PINNED-WORKFLOWS": (CheckStatus.PASS,),
                    "HYG-03-CI-GUARD": (CheckStatus.PASS,),
                },
            ),
            FixtureScenario(
                name="repo_non_compliant",
                scenario_type="non_compliant",
                files={
                    ".github/workflows/ci.yml": (
                        "jobs:\n"
                        "  test:\n"
                        "    steps:\n"
                        "      - uses: actions/checkout@v4\n"
                    ),
                    ".ci-policy.json": '{"require_status_checks": false}\n',
                },
                expected_statuses={
                    "HYG-01-SECURITY-POLICY": (CheckStatus.FAIL,),
                    "HYG-02-PINNED-WORKFLOWS": (CheckStatus.FAIL,),
                    "HYG-03-CI-GUARD": (CheckStatus.FAIL,),
                },
            ),
            FixtureScenario(
                name="repo_missing_evidence",
                scenario_type="ambiguous_missing_evidence",
                files={
                    "SECURITY.md": "Short\n",
                },
                expected_statuses={
                    "HYG-01-SECURITY-POLICY": (CheckStatus.INCONCLUSIVE,),
                    "HYG-02-PINNED-WORKFLOWS": (CheckStatus.INCONCLUSIVE,),
                    "HYG-03-CI-GUARD": (CheckStatus.INCONCLUSIVE,),
                },
            ),
        ]