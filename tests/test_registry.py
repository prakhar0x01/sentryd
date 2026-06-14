"""Registry/deps.dev enrichment: existence checks, dependency-confusion, and
transitive expansion — all with mocked HTTP (no network)."""

from __future__ import annotations

from pathlib import Path

import httpx
from pytest_httpx import HTTPXMock

from sentryd.analysis.dependency_confusion import scan_dependency_confusion
from sentryd.analysis.resolve import expand_transitive
from sentryd.core.models import Config, Dependency, DependencyGraph, Ecosystem, Package, Severity
from sentryd.enrich.deps_dev import DepsDevClient
from sentryd.enrich.registry import RegistryClient

_DEPS_DEV_URL = "https://api.deps.dev/v3/systems/npm/packages/a/versions/1.0.0:dependencies"


def _npm(name: str, version: str) -> Package:
    return Package(name=name, version=version, ecosystem=Ecosystem.NPM)


def _graph(*packages: Package, lockfile: bool = False) -> DependencyGraph:
    return DependencyGraph(
        root_package=_npm("root", "1.0.0"),
        packages=[Dependency(package=p, is_direct=True, is_dev=False, depth=1) for p in packages],
        ecosystem=Ecosystem.NPM,
        lockfile_present=lockfile,
    )


# ---------------------------------------------------------------------------
# RegistryClient.package_exists
# ---------------------------------------------------------------------------


async def test_registry_exists_true(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(url="https://registry.npmjs.org/express", json={"name": "express"})
    async with httpx.AsyncClient() as http:
        assert await RegistryClient(http).package_exists(_npm("express", "4.18.2")) is True


async def test_registry_exists_false_on_404(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(url="https://registry.npmjs.org/acme-internal-xyz", status_code=404)
    async with httpx.AsyncClient() as http:
        assert (
            await RegistryClient(http).package_exists(_npm("acme-internal-xyz", "1.0.0")) is False
        )


async def test_registry_unknown_on_network_error(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_exception(httpx.ConnectError("registry down"))
    async with httpx.AsyncClient() as http:
        assert await RegistryClient(http).package_exists(_npm("whatever", "1.0.0")) is None


# ---------------------------------------------------------------------------
# dependency-confusion
# ---------------------------------------------------------------------------


async def test_depconfusion_flags_unscoped_missing(httpx_mock: HTTPXMock, tmp_path: Path) -> None:
    httpx_mock.add_response(url="https://registry.npmjs.org/acme-internal-build", status_code=404)
    findings = await scan_dependency_confusion(
        _graph(_npm("acme-internal-build", "1.0.0")), Config(cache_dir=tmp_path)
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "dependency-confusion"
    assert findings[0].severity is Severity.HIGH


async def test_depconfusion_quiet_on_public_package(httpx_mock: HTTPXMock, tmp_path: Path) -> None:
    httpx_mock.add_response(url="https://registry.npmjs.org/express", json={"name": "express"})
    findings = await scan_dependency_confusion(
        _graph(_npm("express", "4.18.2")), Config(cache_dir=tmp_path)
    )
    assert findings == []


async def test_depconfusion_skips_scoped_names(tmp_path: Path) -> None:
    # Scoped names are namespace-protected: no candidate, no HTTP call, no finding.
    findings = await scan_dependency_confusion(
        _graph(_npm("@acme/internal", "1.0.0")), Config(cache_dir=tmp_path)
    )
    assert findings == []


# ---------------------------------------------------------------------------
# deps.dev transitive resolution
# ---------------------------------------------------------------------------


async def test_deps_dev_parses_dependency_nodes(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(
        url=_DEPS_DEV_URL,
        json={
            "nodes": [
                {"relation": "SELF", "versionKey": {"name": "a", "version": "1.0.0"}},
                {"relation": "DIRECT", "versionKey": {"name": "b", "version": "2.0.0"}},
            ]
        },
    )
    async with httpx.AsyncClient() as http:
        deps = await DepsDevClient(http).get_dependencies(_npm("a", "1.0.0"))
    assert [(p.name, p.version) for p in deps] == [("b", "2.0.0")]


async def test_expand_transitive_adds_resolved_deps(httpx_mock: HTTPXMock, tmp_path: Path) -> None:
    httpx_mock.add_response(
        url=_DEPS_DEV_URL,
        json={
            "nodes": [
                {"relation": "SELF", "versionKey": {"name": "a", "version": "1.0.0"}},
                {"relation": "DIRECT", "versionKey": {"name": "b", "version": "2.0.0"}},
            ]
        },
    )
    expanded = await expand_transitive(_graph(_npm("a", "1.0.0")), Config(cache_dir=tmp_path))

    assert {d.package.name for d in expanded.packages} == {"a", "b"}
    transitive = next(d for d in expanded.packages if d.package.name == "b")
    assert transitive.is_direct is False
    assert transitive.depth == 2


async def test_expand_transitive_noop_with_lockfile(tmp_path: Path) -> None:
    graph = _graph(_npm("a", "1.0.0"), lockfile=True)
    assert await expand_transitive(graph, Config(cache_dir=tmp_path)) is graph  # no network


async def test_expand_transitive_skips_floating_versions(tmp_path: Path) -> None:
    graph = _graph(_npm("a", "^1.0.0"), lockfile=False)
    expanded = await expand_transitive(graph, Config(cache_dir=tmp_path))
    assert {d.package.name for d in expanded.packages} == {"a"}  # no expansion
