"""Rule generation from behaviors: valid (pySigma), MITRE-tagged, FP-stated."""

from __future__ import annotations

import yaml

from sentryd.core.models import (
    Confidence,
    Ecosystem,
    Finding,
    LLMBehavior,
    LLMVerdict,
    Package,
    Severity,
    Verdict,
)
from sentryd.rules.generate import generate_for_finding
from sentryd.rules.validate import validate_falco, validate_kql, validate_sigma, validate_yara

_PKG = Package(name="evil", version="1.0.0", ecosystem=Ecosystem.NPM)


def _finding_with_behavior(behavior: str) -> Finding:
    verdict = LLMVerdict(
        verdict=Verdict.MALICIOUS,
        confidence=0.9,
        behaviors=[LLMBehavior(behavior=behavior, evidence="reads ~/.npmrc", location="x.js:1")],
        self_propagation=False,
        explanation="Steals the npm token at install time.",
        remediation="Remove the package.",
        rule_hints=["credential-access"],
        model_used="claude-opus-4-8",
        tokens_used=10,
    )
    return Finding(
        rule_id="llm-behavioral",
        name="LLM verdict",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        package=_PKG,
        evidence="reads ~/.npmrc",
        explanation="Steals the npm token at install time.",
        remediation="Remove the package.",
        llm_verdict=verdict,
    )


def _static_finding(rule_id: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        name=rule_id,
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        package=_PKG,
        evidence="evidence",
        explanation="A static finding.",
        remediation="review",
    )


def test_sigma_from_behavior_is_valid_and_tagged() -> None:
    rules = generate_for_finding(_finding_with_behavior("credential-exfiltration"), ["sigma"])
    assert len(rules) == 1
    rule = rules[0]
    ok, error = validate_sigma(rule.content)
    assert ok, error  # parses under pySigma

    doc = yaml.safe_load(rule.content)
    assert any(t.startswith("attack.t1552") for t in doc["tags"])  # MITRE technique tagged
    assert doc["falsepositives"]  # honest false positives stated
    assert "T1552.001" in rule.mitre


def test_credential_behavior_maps_to_three_formats() -> None:
    rules = generate_for_finding(
        _finding_with_behavior("credential-exfiltration"), ["sigma", "kql", "falco", "yara"]
    )
    assert {r.format for r in rules} == {"sigma", "kql", "falco"}  # not yara
    kql_rule = next(r for r in rules if r.format == "kql")
    assert "DeviceProcessEvents" in kql_rule.content


def test_obfuscation_behavior_maps_to_yara() -> None:
    rules = generate_for_finding(_finding_with_behavior("obfuscated-payload"), ["sigma", "yara"])
    assert {r.format for r in rules} == {"yara"}


def test_static_install_hook_generates_sigma_and_falco() -> None:
    rules = generate_for_finding(
        _static_finding("npm-install-hook"), ["sigma", "kql", "falco", "yara"]
    )
    assert {r.format for r in rules} == {"sigma", "falco"}


def test_unmapped_static_finding_yields_no_rules() -> None:
    assert generate_for_finding(_static_finding("unpinned-dependency"), ["sigma", "kql"]) == []


def test_validators_reject_malformed_rules() -> None:
    assert not validate_sigma("title: only-a-title")[0]  # no logsource/detection
    assert not validate_falco("{}")[0]
    assert not validate_kql("SELECT * FROM events")[0]
    assert not validate_yara("rule broken {")[0]
