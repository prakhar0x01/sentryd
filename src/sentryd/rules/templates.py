"""Shared Jinja rendering for detection-rule generation.

Rule shapes live in ``rule_templates/`` as Jinja templates (one per format).
Generating a rule = pick the template, fill it from a behavior/finding, validate
it. We never hand-write rule YAML in Python string literals (see the
detection-rule guide) — that drifts and breaks parsers.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

from sentryd.core.models import Finding, Severity

# rule_templates/ lives at the repository root: src/sentryd/rules/templates.py
# -> parents[3] is the repo root.
RULE_TEMPLATES_DIR = Path(__file__).resolve().parents[3] / "rule_templates"

# Sentryd severity -> Sigma level.
_SIGMA_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "high",
    Severity.MEDIUM: "medium",
    Severity.LOW: "low",
    Severity.INFO: "informational",
}


def render_template(
    filename: str,
    context: dict[str, Any] | None = None,
    *,
    templates_dir: Path | None = None,
) -> str:
    """Render ``filename`` from the rule-templates directory with ``context``.

    Autoescape is off: these are YAML/text detection rules, not HTML.
    """

    directory = templates_dir or RULE_TEMPLATES_DIR
    env = Environment(
        loader=FileSystemLoader(str(directory)),
        autoescape=False,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    return env.get_template(filename).render(**(context or {}))


def finding_context(finding: Finding) -> dict[str, Any]:
    """Build the common template context shared across rule formats."""

    sigma_tags = [f"attack.{t.lower()}" for t in finding.mitre_techniques]
    primary_attack = finding.mitre_techniques[0] if finding.mitre_techniques else "T1195.002"
    context: dict[str, Any] = {
        "title": finding.name,
        "id": finding.id,
        "description": finding.explanation,
        "level": _SIGMA_LEVEL[finding.severity],
        "tags": sigma_tags or None,
        "attack_technique": primary_attack,
        "references": list(finding.references) or None,
        "rule_name": "Sentryd_" + "".join(c if c.isalnum() else "_" for c in finding.rule_id),
    }
    # Omit None values so Jinja's `| default(...)` (which triggers on *undefined*,
    # not on None) supplies sensible fallbacks for unset fields.
    return {k: v for k, v in context.items() if v is not None}
