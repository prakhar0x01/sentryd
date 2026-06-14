"""Cargo ingest: resolved graph from Cargo.lock, with checksums and ecosystem."""

from __future__ import annotations

from pathlib import Path

from sentryd.core.models import Ecosystem
from sentryd.core.plugins import detect_ingest_plugin
from sentryd.ingest.cargo import CargoIngest


def test_cargo_detected_for_rust_project(fixtures_dir: Path) -> None:
    plugin = detect_ingest_plugin(fixtures_dir / "cargo-clean")
    assert plugin is not None
    assert plugin.ecosystem == "cargo"


def test_cargo_lockfile_resolves_dependencies(fixtures_dir: Path) -> None:
    graph = CargoIngest().ingest(fixtures_dir / "cargo-clean")

    assert graph.ecosystem is Ecosystem.CARGO
    assert graph.lockfile_present is True
    by_name = {d.package.name: d for d in graph.packages}
    assert "serde" in by_name  # the root crate is excluded
    serde = by_name["serde"]
    assert serde.package.version == "1.0.197"
    assert serde.package.ecosystem is Ecosystem.CARGO
    assert serde.package.resolved_hash  # checksum captured
    assert serde.is_direct is True
