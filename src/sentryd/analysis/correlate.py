"""Correlation: merge static + LLM signals into unified findings, then score.

Responsibilities:

* Promote :class:`StaticFinding` records into user-facing :class:`Finding`
  records, attaching the matching :class:`LLMVerdict` when the LLM tier ran.
* Deduplicate findings that describe the same issue on the same package,
  keeping the most severe.
* Provide the CI-gate predicate (does any finding meet the fail-on threshold?).

Determinism: ordering is stable so identical input yields identical output.
"""

from __future__ import annotations

from sentryd.core.logging import get_logger
from sentryd.core.models import (
    SEVERITY_RANK,
    Confidence,
    Finding,
    LLMVerdict,
    Package,
    ScanResult,
    Severity,
    StaticFinding,
    Verdict,
    severity_meets_threshold,
)

log = get_logger(__name__)

# Confidence above which a malicious LLM verdict may raise a finding's severity
# (see the confidence-calibration table in the LLM-tier design).
_HIGH_CONFIDENCE = 0.85


def _confidence_band(confidence: float) -> Confidence:
    if confidence >= _HIGH_CONFIDENCE:
        return Confidence.HIGH
    if confidence >= 0.5:
        return Confidence.MEDIUM
    return Confidence.LOW


def _severity_for_verdict(verdict: LLMVerdict) -> Severity:
    if verdict.verdict is Verdict.MALICIOUS:
        if verdict.self_propagation or verdict.confidence >= _HIGH_CONFIDENCE:
            return Severity.CRITICAL
        return Severity.HIGH
    if verdict.verdict is Verdict.SUSPICIOUS:
        return Severity.MEDIUM
    return Severity.INFO


def _explanation_for(finding: StaticFinding, verdict: LLMVerdict | None) -> str:
    if verdict is not None:
        return verdict.explanation
    return f"Static detector '{finding.name}' fired. Evidence: {finding.evidence}"


def _escalated_severity(static: StaticFinding, verdict: LLMVerdict | None) -> Severity:
    """Raise severity when a confident malicious verdict confirms a static hit."""

    if verdict is None or verdict.verdict is not Verdict.MALICIOUS:
        return static.severity
    if verdict.confidence < _HIGH_CONFIDENCE:
        return static.severity
    verdict_severity = _severity_for_verdict(verdict)
    if SEVERITY_RANK[verdict_severity] > SEVERITY_RANK[static.severity]:
        return verdict_severity
    return static.severity


def _to_finding(static: StaticFinding, verdict: LLMVerdict | None) -> Finding:
    return Finding(
        rule_id=static.rule_id,
        name=static.name,
        severity=_escalated_severity(static, verdict),
        confidence=static.confidence,
        package=static.package,
        evidence=static.evidence,
        explanation=_explanation_for(static, verdict),
        remediation=static.remediation,
        llm_verdict=verdict,
        references=list(static.references),
        mitre_techniques=[],
    )


def finding_from_verdict(package: Package, verdict: LLMVerdict) -> Finding:
    """Build a standalone :class:`Finding` from an LLM verdict (no static hit).

    Used when the LLM tier runs without a corresponding static finding (e.g.
    ``scan-package --deep``)."""

    evidence = verdict.behaviors[0].evidence if verdict.behaviors else verdict.explanation
    return Finding(
        rule_id="llm-behavioral",
        name=f"LLM behavioral verdict: {verdict.verdict.value}",
        severity=_severity_for_verdict(verdict),
        confidence=_confidence_band(verdict.confidence),
        package=package,
        evidence=evidence,
        explanation=verdict.explanation,
        remediation=verdict.remediation,
        llm_verdict=verdict,
        references=[],
        mitre_techniques=[],
    )


def _dedupe_key(finding: Finding) -> tuple[str, str, str, str]:
    pkg = finding.package
    return (finding.rule_id, pkg.name, pkg.version, pkg.ecosystem.value)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    """Keep the most severe finding per (rule_id, package). Stable order."""

    best: dict[tuple[str, str, str, str], Finding] = {}
    order: list[tuple[str, str, str, str]] = []
    for finding in findings:
        key = _dedupe_key(finding)
        existing = best.get(key)
        if existing is None:
            best[key] = finding
            order.append(key)
        elif SEVERITY_RANK[finding.severity] > SEVERITY_RANK[existing.severity]:
            best[key] = finding
    return [best[key] for key in order]


def correlate(
    static_findings: list[StaticFinding],
    llm_verdicts: dict[str, LLMVerdict],
) -> list[Finding]:
    """Merge static findings with LLM verdicts (keyed by ``name@version``)."""

    findings: list[Finding] = []
    for static in static_findings:
        key = f"{static.package.name}@{static.package.version}"
        findings.append(_to_finding(static, llm_verdicts.get(key)))
    deduped = _dedupe(findings)
    log.debug("correlate.done", raw=len(findings), deduped=len(deduped))
    return deduped


def findings_at_or_above(result: ScanResult, threshold: Severity) -> list[Finding]:
    """Return findings whose severity is at or above ``threshold``."""

    return [f for f in result.findings if severity_meets_threshold(f.severity, threshold)]


def should_fail(result: ScanResult, threshold: Severity) -> bool:
    """CI gate: True if any finding meets or exceeds ``threshold``."""

    return len(findings_at_or_above(result, threshold)) > 0
