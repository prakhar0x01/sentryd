"""Ingest reads declared deps; the static engine is deterministic and empty in M0."""

from __future__ import annotations

from pathlib import Path

from sentryd.analysis.static import StaticAnalysisEngine
from sentryd.core.models import Config
from sentryd.ingest.npm import NpmIngest


def test_npm_ingest_reads_declared_dependencies(fixtures_dir: Path) -> None:
    graph = NpmIngest().ingest(fixtures_dir / "npm-clean")

    names = {dep.package.name for dep in graph.packages}
    assert {"express", "lodash", "typescript"} <= names
    assert graph.lockfile_present is True
    assert any(dep.is_dev for dep in graph.packages)  # typescript is a devDependency


def test_static_engine_no_detectors_returns_empty(
    fixtures_dir: Path, minimal_config: Config, tmp_path: Path
) -> None:
    engine = StaticAnalysisEngine(tmp_path, minimal_config)  # empty detectors dir
    graph = NpmIngest().ingest(fixtures_dir / "npm-clean")

    # Deterministic: identical input yields identical (empty) output.
    assert engine.analyze(graph, fixtures_dir / "npm-clean") == []
    assert engine.analyze(graph, fixtures_dir / "npm-clean") == []
