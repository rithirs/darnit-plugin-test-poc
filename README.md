# `darnit-plugin-test-poc`

[![Terminal Demo 2](assets/demo2.gif)](https://asciinema.org/a/lBc78cYaHM0AVYjf)

A self-contained Python 3.11+ proof of concept demonstrating a **standard-independent compliance check engine** and a **shared plugin testing toolkit**, inspired by OpenSSF Darnit and RFC-0001 plugin architecture.

## Why Compliance Plugins Need a Shared Testing Toolkit and Standard-Neutral Core

1. **Standard-Neutral Core (`src/core`)**: Compliance standards and frameworks evolve over time (e.g., security hygiene, release integrity, governance rules). Keeping the execution engine and result models free of hardcoded standard names or framework-specific assumptions lets plugins model arbitrary controls while preserving consistent evaluation semantics and deterministic attestation output.
2. **Evidence Integrity & Preventing False Positives**: A `PASS` verdict without verifiable evidence (`Evidence`) or with low-confidence evidence is a common source of false-positive compliance claims—for example, when a check skips parsing due to a missing or unreadable file and defaults to "pass." The runner enforces that `CheckStatus.PASS` requires non-empty `Evidence` with confidence `>= 0.8`; results with missing evidence or confidence below `0.8` are downgraded to `CheckStatus.INCONCLUSIVE` with a logged diagnostic reason rather than falsely claiming compliance.
3. **Shared Plugin Testing Toolkit (`src/toolkit/harness.py`)**: Every plugin author otherwise reinvents ad-hoc fixture directories and assertions. A shared harness standardizes three fixture scenarios for every check:
   - `compliant`: Controls are satisfied and verifiable artifacts exist → expects `PASS` with non-empty `Evidence` (`confidence >= 0.8`).
   - `non_compliant`: Controls are violated → expects `FAIL`.
   - `ambiguous_missing_evidence`: Artifacts are absent, partial, or ambiguous → expects `INCONCLUSIVE` or `ERROR` (never `PASS`).

Both `plugins/example_hygiene_plugin.py` (`HygienePlugin`) and `plugins/sbom_presence_plugin.py` (`SBOMPresencePlugin`) implement the same `CompliancePlugin` interface independently and run through the shared harness without hardcoding standard names into `src/core`.

## Repository Structure

```text
darnit-plugin-test-poc/
├── README.md
├── requirements.txt
├── .gitignore
├── src/
│   ├── __init__.py
│   ├── core/
│   │   ├── __init__.py
│   │   ├── models.py
│   │   └── runner.py
│   └── toolkit/
│       ├── __init__.py
│       └── harness.py
├── plugins/
│   ├── __init__.py
│   ├── example_hygiene_plugin.py
│   └── sbom_presence_plugin.py
└── tests/
    ├── __init__.py
    └── test_shared_toolkit.py
```

## Setup

Requires Python 3.11+ and `pytest` (uses Python standard library modules such as `dataclasses`, `enum`, `json`, `pathlib`, `re`, `argparse`, `logging`, and `typing`).

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Running the Harness and `pytest` Suite

Run the fixture validation harness against each plugin:

```bash
python3 -m src.toolkit.harness --plugin plugins.example_hygiene_plugin:HygienePlugin
python3 -m src.toolkit.harness --plugin plugins.sbom_presence_plugin:SBOMPresencePlugin
```

Run the unit and multi-plugin integration test suite:

```bash
pytest -v
```

## Verification Output

### 1. Activate Virtual Environment & Run Plugin Harness

```text
❯ python3 -m src.toolkit.harness --plugin plugins.example_hygiene_plugin:HygienePlugin

Plugin: example-repo-hygiene (v0.1.0)
Scenarios Passed: 3/3 | False Positives: 0 | Precision: 1.00
------------------------------------------------------------------------------
Scenario                         Type                       Result   Details
------------------------------------------------------------------------------
repo_compliant                   compliant                  PASS     OK
repo_non_compliant               non_compliant              PASS     OK
repo_missing_evidence            ambiguous_missing_evidence PASS     OK
------------------------------------------------------------------------------
❯ python3 -m src.toolkit.harness --plugin plugins.sbom_presence_plugin:SBOMPresencePlugin

Plugin: example-sbom-presence (v0.1.0)
Scenarios Passed: 3/3 | False Positives: 0 | Precision: 1.00
------------------------------------------------------------------------------
Scenario                         Type                       Result   Details
------------------------------------------------------------------------------
sbom_present                     compliant                  PASS     OK
sbom_missing                     non_compliant              PASS     OK
sbom_empty                       ambiguous_missing_evidence PASS     OK
------------------------------------------------------------------------------
```

### 2. Run `pytest` Suite

```text
❯ pytest -v

================================================================== test session starts ===================================================================
platform darwin -- Python 3.14.7, pytest-9.2.0, pluggy-1.7.0 -- /Users/rrsharon/projects/darnit-plugin-test-poc/.venv/bin/python3.14
cachedir: .pytest_cache
rootdir: /Users/rrsharon/projects/darnit-plugin-test-poc
collected 6 items                                                                                                                                        

tests/test_shared_toolkit.py::test_plugins_via_shared_standard_neutral_harness PASSED                                                              [ 16%]
tests/test_shared_toolkit.py::test_runner_downgrades_pass_without_evidence PASSED                                                                  [ 33%]
tests/test_shared_toolkit.py::test_runner_downgrades_pass_with_low_confidence_evidence PASSED                                                      [ 50%]
tests/test_shared_toolkit.py::test_runner_preserves_pass_at_confidence_threshold PASSED                                                            [ 66%]
tests/test_shared_toolkit.py::test_harness_detects_false_positive_in_non_compliant_scenario PASSED                                                 [ 83%]
tests/test_shared_toolkit.py::test_cli_harness_entrypoint_exits_zero PASSED                                                                        [100%]

=================================================================== 6 passed in 0.02s ====================================================================
```
---
Disclosure: Partly vibe-coded using Gemini.