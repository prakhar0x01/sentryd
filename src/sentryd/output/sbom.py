"""SBOM generation (CycloneDX / SPDX).

Produces a Software Bill of Materials from a resolved dependency graph. It
hand-builds minimal, well-formed CycloneDX 1.5 and SPDX 2.3 JSON documents with no
third-party SBOM library, which keeps the output stable and dependency-light.

This consumes a :class:`DependencyGraph` (not a ScanResult), so it is a module of
functions rather than an ``OutputPlugin``.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from sentryd import __version__
from sentryd.core.models import DependencyGraph, Ecosystem, Package

_PURL_TYPE: dict[Ecosystem, str] = {
    Ecosystem.NPM: "npm",
    Ecosystem.PYPI: "pypi",
    Ecosystem.CARGO: "cargo",
    Ecosystem.GO: "golang",
    Ecosystem.MAVEN: "maven",
    Ecosystem.RUBYGEMS: "gem",
}


def _purl(package: Package) -> str:
    ptype = _PURL_TYPE.get(package.ecosystem, package.ecosystem.value)
    return f"pkg:{ptype}/{package.name}@{package.version}"


def render_cyclonedx(graph: DependencyGraph) -> str:
    """Render a minimal, valid CycloneDX 1.5 JSON SBOM."""

    components: list[dict[str, Any]] = [
        {
            "type": "library",
            "name": dep.package.name,
            "version": dep.package.version,
            "purl": _purl(dep.package),
            "scope": "optional" if dep.is_dev else "required",
        }
        for dep in graph.packages
    ]
    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "tools": [{"vendor": "Sentryd", "name": "sentryd", "version": __version__}],
            "component": {
                "type": "application",
                "name": graph.root_package.name,
                "version": graph.root_package.version,
                "purl": _purl(graph.root_package),
            },
        },
        "components": components,
    }
    return json.dumps(bom, indent=2)


def _spdx_id(prefix: str, name: str) -> str:
    safe = "".join(c if c.isalnum() else "-" for c in name)
    return f"SPDXRef-{prefix}-{safe}"


def render_spdx(graph: DependencyGraph) -> str:
    """Render a minimal, valid SPDX 2.3 JSON SBOM."""

    packages: list[dict[str, Any]] = [
        {
            "name": dep.package.name,
            "SPDXID": _spdx_id("Package", f"{dep.package.name}-{dep.package.version}"),
            "versionInfo": dep.package.version,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
        }
        for dep in graph.packages
    ]
    doc: dict[str, Any] = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": graph.root_package.name,
        "documentNamespace": f"https://sentryd/spdx/{graph.root_package.name}",
        "creationInfo": {
            "created": datetime.now(UTC).isoformat(),
            "creators": [f"Tool: sentryd-{__version__}"],
        },
        "packages": packages,
    }
    return json.dumps(doc, indent=2)


def render_sbom(graph: DependencyGraph, fmt: str) -> str:
    """Render the SBOM in the requested format (``cyclonedx`` or ``spdx``)."""

    if fmt == "spdx":
        return render_spdx(graph)
    return render_cyclonedx(graph)
