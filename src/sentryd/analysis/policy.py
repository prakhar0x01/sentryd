"""Policy-as-code evaluation.

A :class:`Policy` is an ordered list of rules; the first rule that matches a
finding decides its fate:

* ``allow`` — suppress the finding (an approved exception); it does not display or gate.
* ``deny``  — fail the build on this finding regardless of its severity.
* ``warn``  — keep and display the finding, but never fail the build on it.
* (no match) — normal severity gating applies.

A rule matches when every criterion it sets matches (unset criteria are
wildcards): ``package_name``, ``rule_id``, and ``severity_min``.
"""

from __future__ import annotations

from typing import Literal

from sentryd.core.logging import get_logger
from sentryd.core.models import (
    SEVERITY_RANK,
    Finding,
    Policy,
    PolicyRule,
    Severity,
    severity_meets_threshold,
)

log = get_logger(__name__)

Action = Literal["allow", "deny", "warn", "none"]


def _matches(rule: PolicyRule, finding: Finding) -> bool:
    if rule.package_name is not None and rule.package_name != finding.package.name:
        return False
    if rule.rule_id is not None and rule.rule_id != finding.rule_id:
        return False
    return not (
        rule.severity_min is not None
        and SEVERITY_RANK[finding.severity] < SEVERITY_RANK[rule.severity_min]
    )


def classify(finding: Finding, policy: Policy) -> Action:
    """Return the action the policy assigns to ``finding`` (first match wins)."""

    for rule in policy.rules:
        if _matches(rule, finding):
            return rule.action
    return "none"


def filter_allowed(findings: list[Finding], policy: Policy) -> tuple[list[Finding], int]:
    """Drop policy-allowed findings; return (kept, suppressed_count)."""

    kept = [f for f in findings if classify(f, policy) != "allow"]
    suppressed = len(findings) - len(kept)
    if suppressed:
        log.info("policy.suppressed", count=suppressed)
    return kept, suppressed


def policy_should_fail(findings: list[Finding], threshold: Severity, policy: Policy) -> bool:
    """CI gate under a policy: any ``deny``, or any unmatched finding >= threshold.

    ``warn`` findings never fail; ``allow`` findings are assumed already filtered.
    """

    for finding in findings:
        action = classify(finding, policy)
        if action == "deny":
            return True
        if action == "warn":
            continue
        if action == "none" and severity_meets_threshold(finding.severity, threshold):
            return True
    return False
