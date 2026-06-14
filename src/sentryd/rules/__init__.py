"""Rules layer: turn findings/behaviors into blue-team detection artifacts.

Sentryd's signature feature (see the detection-rule guide): emit
Sigma (always), KQL, Falco, and YARA from a finding's behaviors. Sigma is the
portable default; the others are produced when the behavior maps to their
telemetry. Every rule is built from a template in ``rule_templates/``.
"""

from __future__ import annotations

from collections.abc import Callable

from sentryd.core.models import Finding
from sentryd.rules import falco, kql, sigma, yara_gen

# Maps a --format value to the function that generates that rule from a finding.
GENERATORS: dict[str, Callable[[Finding], str]] = {
    "sigma": sigma.generate,
    "kql": kql.generate,
    "falco": falco.generate,
    "yara": yara_gen.generate,
}

__all__ = ["GENERATORS", "falco", "kql", "sigma", "yara_gen"]
