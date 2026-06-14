"""Policy-as-code: allow suppresses, deny fails, warn never fails, order matters."""

from __future__ import annotations

from sentryd.analysis.policy import classify, filter_allowed, policy_should_fail
from sentryd.core.models import (
    Confidence,
    Ecosystem,
    Finding,
    Package,
    Policy,
    PolicyRule,
    Severity,
)

_PKG = Package(name="left-pad", version="1.0.0", ecosystem=Ecosystem.NPM)


def _finding(rule_id: str = "typosquat-popular", severity: Severity = Severity.HIGH) -> Finding:
    return Finding(
        rule_id=rule_id,
        name=rule_id,
        severity=severity,
        confidence=Confidence.MEDIUM,
        package=_PKG,
        evidence="e",
        explanation="x",
        remediation="y",
    )


def test_classify_first_matching_rule_wins() -> None:
    policy = Policy(
        version="1",
        rules=[
            PolicyRule(action="allow", package_name="left-pad", reason="approved"),
            PolicyRule(action="deny", rule_id="typosquat-popular", reason="no typosquats"),
        ],
    )
    assert classify(_finding(), policy) == "allow"  # earlier rule wins


def test_filter_allowed_suppresses() -> None:
    policy = Policy(
        version="1", rules=[PolicyRule(action="allow", package_name="left-pad", reason="ok")]
    )
    kept, suppressed = filter_allowed([_finding(), _finding()], policy)
    assert kept == []
    assert suppressed == 2


def test_deny_fails_regardless_of_severity() -> None:
    policy = Policy(
        version="1", rules=[PolicyRule(action="deny", rule_id="typosquat-popular", reason="x")]
    )
    findings = [_finding(severity=Severity.LOW)]
    assert policy_should_fail(findings, Severity.CRITICAL, policy) is True


def test_warn_never_fails() -> None:
    policy = Policy(
        version="1", rules=[PolicyRule(action="warn", severity_min=Severity.LOW, reason="review")]
    )
    findings = [_finding(severity=Severity.CRITICAL)]
    assert policy_should_fail(findings, Severity.HIGH, policy) is False


def test_unmatched_uses_severity_gate() -> None:
    policy = Policy(
        version="1", rules=[PolicyRule(action="allow", package_name="other", reason="x")]
    )
    assert policy_should_fail([_finding(severity=Severity.HIGH)], Severity.HIGH, policy) is True
    assert policy_should_fail([_finding(severity=Severity.LOW)], Severity.HIGH, policy) is False
