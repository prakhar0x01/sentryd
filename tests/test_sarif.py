"""SARIF output is valid 2.1.0 and carries GitHub code-scanning hardening."""

from __future__ import annotations

import json

from sentryd.core.models import (
    Confidence,
    Ecosystem,
    Finding,
    Package,
    ScanResult,
    Severity,
)
from sentryd.output.sarif import SarifOutput


def _result(severity: Severity = Severity.HIGH) -> ScanResult:
    finding = Finding(
        rule_id="typosquat-popular",
        name="Typosquat of a popular package",
        severity=severity,
        confidence=Confidence.MEDIUM,
        package=Package(name="loadsh", version="1.0.0", ecosystem=Ecosystem.NPM),
        evidence="loadsh ~ lodash",
        explanation="Name is one edit from 'lodash'.",
        remediation="Use lodash.",
        mitre_techniques=["T1195.002"],
    )
    return ScanResult(
        scanned_path="x",
        ecosystem=[Ecosystem.NPM],
        packages_scanned=1,
        findings=[finding],
        llm_tier_used=False,
        duration_seconds=0.0,
        sentryd_version="0.1.0",
    )


def test_sarif_is_valid_2_1_0() -> None:
    doc = json.loads(SarifOutput().render(_result()))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "Sentryd"
    assert run["results"][0]["ruleId"] == "typosquat-popular"


def test_sarif_security_severity_is_numeric() -> None:
    doc = json.loads(SarifOutput().render(_result(Severity.HIGH)))
    rule = doc["runs"][0]["tool"]["driver"]["rules"][0]
    assert float(rule["properties"]["security-severity"]) == 8.0  # GitHub reads a number


def test_sarif_result_has_level_and_fingerprint() -> None:
    doc = json.loads(SarifOutput().render(_result(Severity.CRITICAL)))
    res = doc["runs"][0]["results"][0]
    assert res["level"] == "error"
    assert res["partialFingerprints"]["sentryd/v1"]  # stable, for alert dedup


def test_sarif_empty_is_wellformed(empty_scan_result: ScanResult) -> None:
    doc = json.loads(SarifOutput().render(empty_scan_result))
    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["rules"] == []
