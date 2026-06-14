"""OSV enrichment: client + finding construction, with mocked HTTP (no network)."""

from __future__ import annotations

from pathlib import Path

import httpx
from pytest_httpx import HTTPXMock

from sentryd.analysis.vulnerabilities import scan_vulnerabilities
from sentryd.core.models import Config, Dependency, DependencyGraph, Ecosystem, Package, Severity
from sentryd.enrich.osv import OSVClient

_OSV_URL = "https://api.osv.dev/v1/query"


def _one_package_graph(version: str = "1.3.0", *, lockfile: bool = True) -> DependencyGraph:
    pkg = Package(name="left-pad", version=version, ecosystem=Ecosystem.NPM)
    return DependencyGraph(
        root_package=Package(name="root", version="1.0.0", ecosystem=Ecosystem.NPM),
        packages=[Dependency(package=pkg, is_direct=True, is_dev=False, depth=1)],
        ecosystem=Ecosystem.NPM,
        lockfile_present=lockfile,
    )


async def test_osv_client_returns_vulns(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(url=_OSV_URL, json={"vulns": [{"id": "GHSA-xxxx"}]})
    async with httpx.AsyncClient() as http:
        vulns = await OSVClient(http).query(
            Package(name="left-pad", version="1.3.0", ecosystem=Ecosystem.NPM)
        )
    assert [v["id"] for v in vulns] == ["GHSA-xxxx"]


async def test_osv_client_degrades_on_network_error(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_exception(httpx.ConnectError("osv unreachable"))
    async with httpx.AsyncClient() as http:
        vulns = await OSVClient(http).query(
            Package(name="left-pad", version="1.3.0", ecosystem=Ecosystem.NPM)
        )
    assert vulns == []  # graceful degradation, no crash


async def test_scan_vulnerabilities_builds_findings(httpx_mock: HTTPXMock, tmp_path: Path) -> None:
    httpx_mock.add_response(
        url=_OSV_URL,
        json={
            "vulns": [
                {
                    "id": "GHSA-aaaa",
                    "summary": "Remote code execution in left-pad",
                    "aliases": ["CVE-2099-0001"],
                    "database_specific": {"severity": "HIGH"},
                    "references": [{"type": "WEB", "url": "https://example.invalid/advisory"}],
                }
            ]
        },
    )
    findings = await scan_vulnerabilities(_one_package_graph(), Config(cache_dir=tmp_path))

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "known-vulnerability"
    assert finding.severity is Severity.HIGH
    assert "GHSA-aaaa" in finding.evidence
    assert "CVE-2099-0001" in finding.evidence
    assert any("osv.dev/vulnerability/GHSA-aaaa" in ref for ref in finding.references)


async def test_scan_vulnerabilities_skips_floating_versions(
    httpx_mock: HTTPXMock, tmp_path: Path
) -> None:
    # A floating range has no single version to match, so OSV is never queried.
    findings = await scan_vulnerabilities(
        _one_package_graph(version="^1.3.0", lockfile=False), Config(cache_dir=tmp_path)
    )
    assert findings == []


async def test_scan_vulnerabilities_caches_results(httpx_mock: HTTPXMock, tmp_path: Path) -> None:
    httpx_mock.add_response(url=_OSV_URL, json={"vulns": []})
    config = Config(cache_dir=tmp_path)

    await scan_vulnerabilities(_one_package_graph(), config)
    # Second scan must hit the cache, not the network: only one HTTP request total.
    await scan_vulnerabilities(_one_package_graph(), config)

    assert len(httpx_mock.get_requests()) == 1
