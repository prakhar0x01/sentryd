"""Generate validated detection rules from a finding's behaviors.

For each behavior on a finding (LLM verdict behaviors, or a mapped static rule),
this picks the behavior's :class:`BehaviorProfile`, fills the per-format template,
**validates** the result, and only emits rules that parse. Every rule is MITRE
ATT&CK-tagged and carries an honest false-positives section (both come from the
profile + template).
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from sentryd.core.logging import get_logger
from sentryd.core.models import Finding, GeneratedRule
from sentryd.rules import falco, kql, sigma, yara_gen
from sentryd.rules.behaviors import STATIC_RULE_BEHAVIORS, BehaviorProfile, profile_for
from sentryd.rules.validate import VALIDATORS

log = get_logger(__name__)

ALL_FORMATS = ["sigma", "kql", "falco", "yara"]

_FALCO_PRIORITY = {
    "critical": "CRITICAL",
    "high": "WARNING",
    "medium": "NOTICE",
    "low": "INFORMATIONAL",
    "info": "INFORMATIONAL",
}


def _attack_tags(mitre: list[str]) -> list[str]:
    return [f"attack.{t.lower()}" for t in mitre]


def _quoted_join(values: Iterable[str]) -> str:
    return ",".join(f'"{v}"' for v in values)


def _sanitize(value: str) -> str:
    return "".join(c if c.isalnum() else "_" for c in value)


def _sigma_context(finding: Finding, profile: BehaviorProfile) -> dict[str, Any]:
    return {
        "title": profile.title,
        "id": finding.id,
        "description": finding.explanation,
        "logsource_category": profile.logsource_category,
        "logsource_product": profile.logsource_product,
        "parent_images": profile.parent_images,
        "command_line_contains": profile.indicators,
        "level": profile.level,
        "tags": _attack_tags(profile.mitre),
        "falsepositives": profile.falsepositives,
        "references": finding.references or ["https://github.com/prakhar0x01/sentryd"],
    }


def _kql_context(finding: Finding, profile: BehaviorProfile) -> dict[str, Any]:
    return {
        "title": profile.title,
        "attack_technique": profile.mitre[0] if profile.mitre else "T1195.002",
        "description": finding.explanation,
        "parent_processes": _quoted_join(img.lstrip("/") for img in profile.parent_images),
        "command_line_contains": _quoted_join(profile.indicators),
    }


def _falco_context(finding: Finding, profile: BehaviorProfile) -> dict[str, Any]:
    return {
        "rule": profile.title,
        "desc": finding.explanation,
        "condition": profile.falco_condition,
        "output": (
            f"Suspicious package activity: {profile.label} "
            "(command=%proc.cmdline file=%fd.name container=%container.id)"
        ),
        "priority": _FALCO_PRIORITY.get(profile.level, "WARNING"),
        "tags": ", ".join([*profile.mitre, profile.label.replace("-", "_")]),
    }


def _yara_context(finding: Finding, profile: BehaviorProfile) -> dict[str, Any]:
    return {
        "rule_name": "Sentryd_" + _sanitize(f"{finding.rule_id}_{profile.label}"),
        "description": finding.explanation,
        "author": "Sentryd",
        "date": datetime.now(UTC).date().isoformat(),
        "reference": finding.references[0]
        if finding.references
        else "https://github.com/prakhar0x01/sentryd",
        "hash": finding.package.resolved_hash or ("0" * 64),
        "strings": profile.yara_strings,
        "condition": "any of them",
    }


def _render(fmt: str, finding: Finding, profile: BehaviorProfile) -> str:
    if fmt == "sigma":
        return sigma.render(_sigma_context(finding, profile))
    if fmt == "kql":
        return kql.render(_kql_context(finding, profile))
    if fmt == "falco":
        return falco.render(_falco_context(finding, profile))
    return yara_gen.render(_yara_context(finding, profile))


def _behavior_labels(finding: Finding) -> list[str]:
    if finding.llm_verdict and finding.llm_verdict.behaviors:
        return [b.behavior for b in finding.llm_verdict.behaviors]
    mapped = STATIC_RULE_BEHAVIORS.get(finding.rule_id)
    return [mapped] if mapped else []


def generate_for_finding(finding: Finding, formats: list[str]) -> list[GeneratedRule]:
    """Generate validated rules for ``finding`` in the requested ``formats``."""

    rules: list[GeneratedRule] = []
    seen_profiles: set[str] = set()
    for label in _behavior_labels(finding):
        profile = profile_for(label)
        if profile.label in seen_profiles:
            continue
        seen_profiles.add(profile.label)
        for fmt in formats:
            if fmt not in profile.formats:
                continue
            content = _render(fmt, finding, profile)
            ok, error = VALIDATORS[fmt](content)
            if not ok:
                log.warning("rules.invalid", format=fmt, behavior=profile.label, error=error)
                continue
            rules.append(
                GeneratedRule(
                    format=fmt,
                    rule_id=finding.rule_id,
                    behavior=profile.label,
                    content=content,
                    mitre=profile.mitre,
                    valid=True,
                )
            )
    return rules
