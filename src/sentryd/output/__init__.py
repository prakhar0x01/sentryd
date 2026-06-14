"""Output layer: render scan results and SBOMs.

Importing this package registers the built-in output plugins (json, sarif, html)
via their ``@register_output`` decorators.
"""

from __future__ import annotations

from sentryd.output import html_report, json_output, sarif  # noqa: F401  (registration)

__all__ = ["html_report", "json_output", "sarif"]
