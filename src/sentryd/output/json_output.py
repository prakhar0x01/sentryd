"""JSON output plugin: the canonical machine-readable scan result."""

from __future__ import annotations

from sentryd.core.models import ScanResult
from sentryd.core.plugins import OutputPlugin, register_output


@register_output("json")
class JsonOutput(OutputPlugin):
    """Renders a :class:`ScanResult` as indented JSON (the model is the schema)."""

    def render(self, result: ScanResult) -> str:
        return result.model_dump_json(indent=2)
