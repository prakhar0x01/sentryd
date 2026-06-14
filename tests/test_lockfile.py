"""npm lockfile parsing: resolved transitive graph vs. manifest fallback."""

from __future__ import annotations

from pathlib import Path

from sentryd.ingest.npm import NpmIngest


def test_lockfile_resolves_exact_versions(fixtures_dir: Path) -> None:
    graph = NpmIngest().ingest(fixtures_dir / "npm-clean")

    versions = {d.package.name: d.package.version for d in graph.packages}
    assert versions["express"] == "4.18.2"
    assert versions["lodash"] == "4.17.21"
    assert versions["typescript"] == "5.4.5"
    assert graph.lockfile_present is True


def test_lockfile_carries_dev_flag_and_integrity(fixtures_dir: Path) -> None:
    graph = NpmIngest().ingest(fixtures_dir / "npm-clean")

    by_name = {d.package.name: d for d in graph.packages}
    assert by_name["typescript"].is_dev is True
    assert by_name["express"].is_dev is False
    assert by_name["express"].package.resolved_hash is not None  # integrity captured


def test_manifest_fallback_without_lockfile(fixtures_dir: Path) -> None:
    graph = NpmIngest().ingest(fixtures_dir / "npm-unpinned")

    versions = {d.package.name: d.package.version for d in graph.packages}
    assert versions["express"] == "^4.18.2"  # spec preserved when no lockfile
    assert graph.lockfile_present is False
