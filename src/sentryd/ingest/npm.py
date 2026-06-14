"""npm ingest plugin.

Resolves an npm project directory into a :class:`DependencyGraph` — **static
reads only**, never executing install hooks.

* When a ``package-lock.json`` / ``npm-shrinkwrap.json`` (lockfile v2/v3 with a
  ``packages`` map) is present, the **resolved, transitive** graph is read from it
  (exact versions, dev flags, integrity hashes). This is what enables accurate
  known-vulnerability lookups.
* Otherwise the declared direct dependencies are read from ``package.json`` with
  their version specs.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sentryd.core.logging import get_logger
from sentryd.core.models import Dependency, DependencyGraph, Ecosystem, Package
from sentryd.ingest.base import IngestPlugin, register_ingest

log = get_logger(__name__)

_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
# Lockfiles we can parse for a resolved graph (v2/v3 with a "packages" map).
_PARSEABLE_LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json")


@register_ingest("npm")
class NpmIngest(IngestPlugin):
    """Ingests npm projects from a lockfile when available, else package.json."""

    def detect(self, path: Path) -> bool:
        return (path / "package.json").is_file()

    def ingest(self, path: Path) -> DependencyGraph:
        manifest_path = path / "package.json"
        lockfile = next((path / name for name in _LOCKFILES if (path / name).is_file()), None)

        if not manifest_path.is_file():
            log.info("ingest.npm.no_manifest", path=str(path))
            return DependencyGraph(
                root_package=Package(name=path.name, version="0.0.0", ecosystem=Ecosystem.NPM),
                packages=[],
                ecosystem=Ecosystem.NPM,
                lockfile_present=False,
                lockfile_path=None,
            )

        manifest = self._read_json(manifest_path)
        root = Package(
            name=str(manifest.get("name") or path.name),
            version=str(manifest.get("version") or "0.0.0"),
            ecosystem=Ecosystem.NPM,
        )

        parseable = next(
            (path / name for name in _PARSEABLE_LOCKFILES if (path / name).is_file()), None
        )
        dependencies = self._from_lockfile(parseable, manifest) if parseable else None
        if dependencies is None:
            dependencies = self._deps_from(manifest.get("dependencies"), is_dev=False)
            dependencies += self._deps_from(manifest.get("devDependencies"), is_dev=True)

        log.info(
            "ingest.npm.done",
            root=root.name,
            deps=len(dependencies),
            lockfile=lockfile.name if lockfile else None,
            source="lockfile" if parseable else "manifest",
        )
        return DependencyGraph(
            root_package=root,
            packages=dependencies,
            ecosystem=Ecosystem.NPM,
            lockfile_present=lockfile is not None,
            lockfile_path=lockfile.name if lockfile else None,
        )

    @staticmethod
    def _read_json(path: Path) -> dict[str, Any]:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        return loaded if isinstance(loaded, dict) else {}

    def _from_lockfile(self, lockfile: Path, manifest: dict[str, Any]) -> list[Dependency] | None:
        """Parse a v2/v3 lockfile's resolved graph; ``None`` if not parseable."""

        data = self._read_json(lockfile)
        packages = data.get("packages")
        if not isinstance(packages, dict):
            return None

        direct = set(self._section_keys(manifest.get("dependencies")))
        direct |= set(self._section_keys(manifest.get("devDependencies")))

        out: list[Dependency] = []
        for key, entry in packages.items():
            if key == "" or not isinstance(entry, dict):
                continue  # "" is the root project itself
            name = key.split("node_modules/")[-1]
            if not name:
                continue
            depth = key.count("node_modules/")
            integrity = entry.get("integrity")
            out.append(
                Dependency(
                    package=Package(
                        name=name,
                        version=str(entry.get("version", "0.0.0")),
                        ecosystem=Ecosystem.NPM,
                        resolved_hash=str(integrity) if isinstance(integrity, str) else None,
                    ),
                    is_direct=depth == 1 and name in direct,
                    is_dev=bool(entry.get("dev", False)),
                    depth=depth,
                    dependents=[],
                )
            )
        return out

    @staticmethod
    def _section_keys(section: object) -> list[str]:
        return list(section.keys()) if isinstance(section, dict) else []

    @staticmethod
    def _deps_from(section: object, *, is_dev: bool) -> list[Dependency]:
        if not isinstance(section, dict):
            return []
        return [
            Dependency(
                package=Package(name=str(name), version=str(spec), ecosystem=Ecosystem.NPM),
                is_direct=True,
                is_dev=is_dev,
                depth=1,
                dependents=[],
            )
            for name, spec in section.items()
        ]
