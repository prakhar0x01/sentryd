"""Shared pytest fixtures and collection hooks.

Live tests (those that would hit the real Anthropic API) are marked
``@pytest.mark.live`` and skipped by default — set ``RUN_LIVE=1`` to run them.
This keeps ``pytest -q`` free and offline in CI.
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from pathlib import Path

import pytest

from sentryd.core.models import (
    Config,
    Dependency,
    DependencyGraph,
    Ecosystem,
    Package,
    ScanResult,
    Severity,
)

FIXTURES_DIR = Path(__file__).parent / "fixtures"
DETECTORS_DIR = Path(__file__).parent.parent / "detectors"


@pytest.fixture
def fixtures_dir() -> Path:
    """Absolute path to the test fixtures directory."""

    return FIXTURES_DIR


@pytest.fixture
def detectors_dir() -> Path:
    """Absolute path to the repo's detector definitions."""

    return DETECTORS_DIR


@pytest.fixture(autouse=True)
def _offline_by_default(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Make the suite deterministic and isolated: disable network enrichment and
    point the cache (incl. persisted last-scan) at a per-test temp dir so tests
    never touch the developer's real ~/.cache/sentryd."""

    monkeypatch.setenv("SENTRYD_ENRICH", "false")
    monkeypatch.setenv("SENTRYD_CACHE_DIR", str(tmp_path / "cache"))


@pytest.fixture
def minimal_config() -> Config:
    """A valid, static-only Config (no API key)."""

    return Config(
        anthropic_api_key=None,
        fail_on=Severity.HIGH,
        ecosystems=[Ecosystem.NPM],
        deep=False,
    )


@pytest.fixture
def npm_graph() -> DependencyGraph:
    """A minimal dependency graph with one npm package."""

    root = Package(name="demo-app", version="1.0.0", ecosystem=Ecosystem.NPM)
    dep = Package(name="left-pad", version="1.3.0", ecosystem=Ecosystem.NPM)
    return DependencyGraph(
        root_package=root,
        packages=[Dependency(package=dep, is_direct=True, is_dev=False, depth=1)],
        ecosystem=Ecosystem.NPM,
        lockfile_present=False,
    )


@pytest.fixture
def empty_scan_result() -> ScanResult:
    """A ScanResult with zero findings."""

    return ScanResult(
        scanned_path="/tmp/demo",
        ecosystem=[Ecosystem.NPM],
        packages_scanned=0,
        findings=[],
        llm_tier_used=False,
        duration_seconds=0.0,
        sentryd_version="0.1.0",
    )


def pytest_collection_modifyitems(config: pytest.Config, items: Iterable[pytest.Item]) -> None:
    """Skip ``live`` tests unless RUN_LIVE=1 is set in the environment."""

    if os.getenv("RUN_LIVE") == "1":
        return
    skip_live = pytest.mark.skip(reason="live API test; set RUN_LIVE=1 to run")
    for item in items:
        if "live" in item.keywords:
            item.add_marker(skip_live)
