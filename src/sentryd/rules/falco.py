"""Falco runtime-detection rule generation.

Generated when a behavior maps to runtime syscalls (process spawn, file access,
network) observable by Falco in containers/hosts.
"""

from __future__ import annotations

from pathlib import Path

from sentryd.core.models import Finding
from sentryd.rules.templates import finding_context, render_template

TEMPLATE = "falco.yaml.j2"


def render(context: dict[str, object] | None = None, *, templates_dir: Path | None = None) -> str:
    """Render the Falco template with an explicit context (defaults fill gaps)."""

    return render_template(TEMPLATE, context, templates_dir=templates_dir)


def generate(finding: Finding, *, templates_dir: Path | None = None) -> str:
    """Generate a Falco rule for ``finding``."""

    return render_template(TEMPLATE, finding_context(finding), templates_dir=templates_dir)
