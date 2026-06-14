"""KQL (Microsoft Defender / Sentinel) query generation.

Speaks directly to the Defender crowd. Targets real table schemas
(``DeviceProcessEvents``, ``DeviceNetworkEvents``…) — column names must match the
real schema, not invented ones.
"""

from __future__ import annotations

from pathlib import Path

from sentryd.core.models import Finding
from sentryd.rules.templates import finding_context, render_template

TEMPLATE = "kql.j2"


def render(context: dict[str, object] | None = None, *, templates_dir: Path | None = None) -> str:
    """Render the KQL template with an explicit context (defaults fill gaps)."""

    return render_template(TEMPLATE, context, templates_dir=templates_dir)


def generate(finding: Finding, *, templates_dir: Path | None = None) -> str:
    """Generate a KQL query for ``finding``."""

    return render_template(TEMPLATE, finding_context(finding), templates_dir=templates_dir)
