"""Correlation promotes static findings and the CI gate logic is real."""

from __future__ import annotations

from sentryd.analysis.correlate import correlate, findings_at_or_above, should_fail
from sentryd.core.models import (
    Confidence,
    Ecosystem,
    Finding,
    Package,
    ScanResult,
    Severity,
    StaticFinding,
)

_PKG = Package(name="p", version="1.0.0", ecosystem=Ecosystem.NPM)


def _static(rule_id: str, severity: Severity) -> StaticFinding:
    return StaticFinding(
        rule_id=rule_id,
        name=f"detector {rule_id}",
        severity=severity,
        confidence=Confidence.MEDIUM,
        package=_PKG,
        evidence="evidence",
        escalate_to_llm=False,
        remediation="fix it",
    )


def _finding(severity: Severity) -> Finding:
    return Finding(
        rule_id="r",
        name="n",
        severity=severity,
        confidence=Confidence.HIGH,
        package=_PKG,
        evidence="e",
        explanation="why",
        remediation="fix",
    )


def test_correlate_promotes_static_to_finding() -> None:
    findings = correlate([_static("r1", Severity.HIGH)], {})
    assert len(findings) == 1
    assert findings[0].rule_id == "r1"
    assert findings[0].explanation  # never a bare score


def test_correlate_dedupes_same_rule_and_package() -> None:
    findings = correlate([_static("r1", Severity.LOW), _static("r1", Severity.HIGH)], {})
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH  # most severe kept


def test_gate_fails_at_threshold() -> None:
    result = ScanResult(
        scanned_path="x",
        ecosystem=[Ecosystem.NPM],
        packages_scanned=1,
        findings=[_finding(Severity.HIGH)],
        llm_tier_used=False,
        duration_seconds=0.0,
        sentryd_version="0.1.0",
    )
    assert should_fail(result, Severity.HIGH) is True
    assert should_fail(result, Severity.CRITICAL) is False
    assert len(findings_at_or_above(result, Severity.MEDIUM)) == 1


def test_gate_passes_with_no_findings(empty_scan_result: ScanResult) -> None:
    assert should_fail(empty_scan_result, Severity.INFO) is False
