"""PyPI ingest plugin.

Resolves a Python project directory into a :class:`DependencyGraph` by reading
``requirements.txt`` declarations — **static reads only**, never executing
``setup.py`` or any package code. Full ``pyproject.toml`` / lockfile resolution can be added later.
"""

from __future__ import annotations

import re
from pathlib import Path

from sentryd.core.logging import get_logger
from sentryd.core.models import Dependency, DependencyGraph, Ecosystem, Package
from sentryd.ingest.base import IngestPlugin, register_ingest

log = get_logger(__name__)

_MARKERS = ("requirements.txt", "pyproject.toml", "setup.py", "setup.cfg")
# name + optional version spec, e.g. "requests==2.31.0", "flask>=2,<3", "rich".
_REQ_RE = re.compile(r"^\s*([A-Za-z0-9._-]+)\s*(.*)$")


@register_ingest("pypi")
class PypiIngest(IngestPlugin):
    """Ingests Python projects (currently from ``requirements.txt``)."""

    def detect(self, path: Path) -> bool:
        return any((path / marker).is_file() for marker in _MARKERS)

    def ingest(self, path: Path) -> DependencyGraph:
        root = Package(name=path.name, version="0.0.0", ecosystem=Ecosystem.PYPI)
        req = path / "requirements.txt"
        dependencies = self._parse_requirements(req) if req.is_file() else []

        log.info("ingest.pypi.done", root=root.name, direct_deps=len(dependencies))
        return DependencyGraph(
            root_package=root,
            packages=dependencies,
            ecosystem=Ecosystem.PYPI,
            lockfile_present=req.is_file(),
            lockfile_path="requirements.txt" if req.is_file() else None,
        )

    @staticmethod
    def _parse_requirements(req: Path) -> list[Dependency]:
        out: list[Dependency] = []
        for raw in req.read_text(encoding="utf-8").splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            match = _REQ_RE.match(line)
            if not match:
                continue
            name, spec = match.group(1), match.group(2).strip()
            out.append(
                Dependency(
                    package=Package(
                        name=name,
                        version=spec or "*",
                        ecosystem=Ecosystem.PYPI,
                    ),
                    is_direct=True,
                    is_dev=False,
                    depth=1,
                    dependents=[],
                )
            )
        return out
