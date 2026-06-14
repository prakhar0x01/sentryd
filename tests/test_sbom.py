"""SBOM generation produces well-formed CycloneDX and SPDX documents."""

from __future__ import annotations

import json

from sentryd.core.models import DependencyGraph
from sentryd.output.sbom import render_cyclonedx, render_spdx


def test_cyclonedx_is_wellformed(npm_graph: DependencyGraph) -> None:
    doc = json.loads(render_cyclonedx(npm_graph))
    assert doc["bomFormat"] == "CycloneDX"
    assert doc["specVersion"] == "1.5"
    assert any(c["name"] == "left-pad" for c in doc["components"])
    assert doc["components"][0]["purl"].startswith("pkg:npm/")


def test_spdx_is_wellformed(npm_graph: DependencyGraph) -> None:
    doc = json.loads(render_spdx(npm_graph))
    assert doc["spdxVersion"] == "SPDX-2.3"
    assert doc["SPDXID"] == "SPDXRef-DOCUMENT"
    assert doc["packages"][0]["name"] == "left-pad"
