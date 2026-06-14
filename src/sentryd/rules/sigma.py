"""Sigma rule generation — the portable, vendor-neutral default.

Always produce a Sigma rule first (it converts to many SIEMs). Built from a
template, filled from a finding/behavior, and validated before emission.
"""

from __future__ import annotations

from pathlib import Path

from sentryd.core.models import Finding
from sentryd.rules.templates import finding_context, render_template

TEMPLATE = "sigma.yaml.j2"


def render(context: dict[str, object] | None = None, *, templates_dir: Path | None = None) -> str:
    """Render the Sigma template with an explicit context (defaults fill gaps)."""

    return render_template(TEMPLATE, context, templates_dir=templates_dir)


def generate(finding: Finding, *, templates_dir: Path | None = None) -> str:
    """Generate a Sigma rule for ``finding``."""

    return render_template(TEMPLATE, finding_context(finding), templates_dir=templates_dir)
