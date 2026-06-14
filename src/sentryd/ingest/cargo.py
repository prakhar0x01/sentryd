"""Cargo (Rust) ingest plugin.

Resolves a Rust project into a :class:`DependencyGraph` — **static reads only**.
When a ``Cargo.lock`` is present, the resolved transitive graph is read from it
(exact versions + checksums); otherwise direct deps come from ``Cargo.toml``.

Adding this ecosystem is just a new plugin: ecosystem-agnostic tiers (OSV known-vuln
enrichment, SBOM) work for crates.io packages immediately.
"""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from sentryd.core.logging import get_logger
from sentryd.core.models import Dependency, DependencyGraph, Ecosystem, Package
from sentryd.ingest.base import IngestPlugin, register_ingest

log = get_logger(__name__)


@register_ingest("cargo")
class CargoIngest(IngestPlugin):
    """Ingests Cargo projects from Cargo.lock (preferred) or Cargo.toml."""

    def detect(self, path: Path) -> bool:
        return (path / "Cargo.toml").is_file()

    def ingest(self, path: Path) -> DependencyGraph:
        manifest = self._read_toml(path / "Cargo.toml")
        package = manifest.get("package", {})
        root = Package(
            name=str(package.get("name") or path.name),
            version=str(package.get("version") or "0.0.0"),
            ecosystem=Ecosystem.CARGO,
        )

        lockfile = path / "Cargo.lock"
        if lockfile.is_file():
            dependencies = self._from_lockfile(lockfile, manifest, root)
        else:
            dependencies = self._from_manifest(manifest)

        log.info(
            "ingest.cargo.done",
            root=root.name,
            deps=len(dependencies),
            source="lockfile" if lockfile.is_file() else "manifest",
        )
        return DependencyGraph(
            root_package=root,
            packages=dependencies,
            ecosystem=Ecosystem.CARGO,
            lockfile_present=lockfile.is_file(),
            lockfile_path="Cargo.lock" if lockfile.is_file() else None,
        )

    @staticmethod
    def _read_toml(path: Path) -> dict[str, Any]:
        if not path.is_file():
            return {}
        try:
            return tomllib.loads(path.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            log.warning("ingest.cargo.bad_toml", path=str(path), error=str(exc))
            return {}

    def _from_lockfile(
        self, lockfile: Path, manifest: dict[str, Any], root: Package
    ) -> list[Dependency]:
        data = self._read_toml(lockfile)
        packages = data.get("package", [])
        if not isinstance(packages, list):
            return []
        direct = set(self._section_keys(manifest.get("dependencies")))
        out: list[Dependency] = []
        for entry in packages:
            if not isinstance(entry, dict):
                continue
            name = str(entry.get("name", ""))
            if not name or name == root.name:
                continue
            checksum = entry.get("checksum")
            out.append(
                Dependency(
                    package=Package(
                        name=name,
                        version=str(entry.get("version", "0.0.0")),
                        ecosystem=Ecosystem.CARGO,
                        resolved_hash=str(checksum) if isinstance(checksum, str) else None,
                    ),
                    is_direct=name in direct,
                    is_dev=False,
                    depth=1 if name in direct else 2,
                    dependents=[],
                )
            )
        return out

    def _from_manifest(self, manifest: dict[str, Any]) -> list[Dependency]:
        section = manifest.get("dependencies")
        if not isinstance(section, dict):
            return []
        out: list[Dependency] = []
        for name, spec in section.items():
            version = spec if isinstance(spec, str) else spec.get("version", "*")
            out.append(
                Dependency(
                    package=Package(
                        name=str(name), version=str(version), ecosystem=Ecosystem.CARGO
                    ),
                    is_direct=True,
                    is_dev=False,
                    depth=1,
                    dependents=[],
                )
            )
        return out

    @staticmethod
    def _section_keys(section: object) -> list[str]:
        return list(section.keys()) if isinstance(section, dict) else []
