"""HTML report renders findings, severity styling, and LLM verdict details."""

from __future__ import annotations

from sentryd.core.models import (
    Confidence,
    Ecosystem,
    Finding,
    LLMBehavior,
    LLMVerdict,
    Package,
    ScanResult,
    Severity,
    Verdict,
)
from sentryd.output.html_report import HtmlOutput


def _result_with_verdict() -> ScanResult:
    verdict = LLMVerdict(
        verdict=Verdict.MALICIOUS,
        confidence=0.92,
        behaviors=[
            LLMBehavior(
                behavior="credential-exfiltration", evidence="reads ~/.npmrc", location="x.js:3"
            )
        ],
        self_propagation=True,
        explanation="Steals the token.",
        remediation="Remove it.",
        rule_hints=[],
        model_used="claude-opus-4-8",
        tokens_used=10,
    )
    finding = Finding(
        rule_id="llm-behavioral",
        name="LLM verdict",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        package=Package(name="evil", version="1.0.0", ecosystem=Ecosystem.NPM),
        evidence="reads ~/.npmrc",
        explanation="Steals the token.",
        remediation="Remove it.",
        llm_verdict=verdict,
        mitre_techniques=["T1552.001"],
    )
    return ScanResult(
        scanned_path="/repo",
        ecosystem=[Ecosystem.NPM],
        packages_scanned=1,
        findings=[finding],
        llm_tier_used=True,
        duration_seconds=0.1,
        sentryd_version="0.1.0",
    )


def test_html_includes_finding_and_verdict() -> None:
    html = HtmlOutput().render(_result_with_verdict())
    assert "<!DOCTYPE html>" in html
    assert "card critical" in html  # severity-styled card
    assert "credential-exfiltration" in html  # behavior listed
    assert "self-propagating" in html  # worm flag surfaced
    assert "T1552.001" in html  # MITRE shown


def test_html_escapes_content() -> None:
    result = _result_with_verdict()
    result.findings[0].explanation = "<script>alert(1)</script>"
    html = HtmlOutput().render(result)
    assert "<script>alert(1)</script>" not in html  # escaped
    assert "&lt;script&gt;" in html
