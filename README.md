# `darnit-plugin-test-poc`

A self-contained Python 3.11+ proof of concept demonstrating a **standard-independent compliance check engine** and a **shared plugin testing toolkit**, inspired by OpenSSF Darnit and RFC-0001 plugin architecture.

## Why Compliance Plugins Need a Shared Testing Toolkit and Standard-Neutral Core

1. **Standard-Neutral Core (`src/core`)**: Compliance standards and frameworks evolve over time (e.g., security hygiene, release integrity, governance rules). Keeping the execution engine and result models free of hardcoded standard names or framework-specific assumptions lets plugins model arbitrary controls while preserving consistent evaluation semantics and deterministic attestation output.
2. **Evidence Integrity & Preventing False Positives**: A `PASS` verdict without verifiable evidence (`Evidence`) is a common source of false-positive compliance claims—for example, when a check skips parsing due to a missing or unreadable file and defaults to "pass." The runner enforces that `CheckStatus.PASS` requires non-empty `Evidence`; otherwise, the result is downgraded or marked as `CheckStatus.ERROR` / `CheckStatus.INCONCLUSIVE` rather than falsely claiming compliance.
3. **Shared Plugin Testing Toolkit (`src/toolkit/harness.py`)**: Every plugin author otherwise reinvents ad-hoc fixture directories and assertions. A shared harness standardizes three fixture scenarios for every check:
   - `compliant`: Controls are satisfied and verifiable artifacts exist → expects `PASS` with non-empty `Evidence`.
   - `non_compliant`: Controls are violated → expects `FAIL`.
   - `ambiguous_missing_evidence`: Artifacts are absent, partial, or ambiguous → expects `INCONCLUSIVE` or `ERROR` (never `PASS`).

The example hygiene and SBOM-presence plugins both implement the same `CompliancePlugin` interface and run through this shared harness, demonstrating that the core remains independent of any specific compliance standard.

## Setup

Requires Python 3.11+ and `pytest` (uses Python standard library modules such as `dataclasses`, `enum`, `json`, `pathlib`, `re`, `argparse`, and `typing`).

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt