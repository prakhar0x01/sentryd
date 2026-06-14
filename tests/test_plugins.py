"""Plugin registry discovery works end-to-end (even with stub plugins)."""

from __future__ import annotations

from pathlib import Path

import sentryd.ingest  # noqa: F401  (import triggers ingest plugin registration)
import sentryd.output  # noqa: F401  (import triggers output plugin registration)
from sentryd.core.plugins import INGEST_REGISTRY, OUTPUT_REGISTRY, detect_ingest_plugin


def test_ingest_plugins_registered() -> None:
    assert "npm" in INGEST_REGISTRY
    assert "pypi" in INGEST_REGISTRY


def test_output_plugins_registered() -> None:
    assert {"json", "sarif", "html"} <= set(OUTPUT_REGISTRY)


def test_detect_ingest_plugin_picks_npm(fixtures_dir: Path) -> None:
    plugin_cls = detect_ingest_plugin(fixtures_dir / "npm-clean")
    assert plugin_cls is not None
    assert plugin_cls.ecosystem == "npm"
