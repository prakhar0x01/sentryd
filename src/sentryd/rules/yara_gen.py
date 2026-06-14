"""YARA signature generation — best for obfuscated payloads.

Fingerprints the malicious package bytes themselves. Generated when the behavior
maps to a static byte signature of the payload.
"""

from __future__ import annotations

from pathlib import Path

from sentryd.core.models import Finding
from sentryd.rules.templates import finding_context, render_template

TEMPLATE = "yara.yar.j2"


def render(context: dict[str, object] | None = None, *, templates_dir: Path | None = None) -> str:
    """Render the YARA template with an explicit context (defaults fill gaps)."""

    return render_template(TEMPLATE, context, templates_dir=templates_dir)


def generate(finding: Finding, *, templates_dir: Path | None = None) -> str:
    """Generate a YARA rule for ``finding``."""

    return render_template(TEMPLATE, finding_context(finding), templates_dir=templates_dir)
