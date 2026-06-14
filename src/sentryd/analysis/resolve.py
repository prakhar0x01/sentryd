"""Transitive dependency resolution via deps.dev (no-lockfile fallback).

When a project has a lockfile, the resolved transitive graph is read from it
(accurate, offline). When it does not, we ask deps.dev to resolve the transitive
tree so downstream tiers can see transitive packages too.

Bounded scope: only **exact-versioned** direct dependencies are resolved — a
floating range (``^1.2.3``) has no single version for deps.dev to resolve, and
doing semver range resolution here is out of scope. Commit a lockfile for full
resolution. Degrades to the original graph on any error.
"""

from __future__ import annotations

import re

import httpx

from sentryd.core.logging import get_logger
from sentryd.core.models import Config, Dependency, DependencyGraph
from sentryd.enrich.deps_dev import DepsDevClient

log = get_logger(__name__)

_EXACT_VERSION_RE = re.compile(r"^v?=?=?\s*\d+(\.\d+)*([.\-+][0-9A-Za-z.\-+]+)?$")


def _is_exact_version(version: str) -> bool:
    return bool(_EXACT_VERSION_RE.match(version.strip()))


async def expand_transitive(graph: DependencyGraph, config: Config) -> DependencyGraph:
    """Return ``graph`` augmented with deps.dev-resolved transitive dependencies.

    A no-op when a lockfile is present (the graph is already resolved) or when no
    direct dependency has an exact version.
    """

    if graph.lockfile_present:
        return graph
    roots = [
        d.package for d in graph.packages if d.is_direct and _is_exact_version(d.package.version)
    ]
    if not roots:
        return graph

    seen: set[tuple[str, str]] = {(d.package.name, d.package.version) for d in graph.packages}
    added: list[Dependency] = []
    async with httpx.AsyncClient(timeout=10.0) as http:
        client = DepsDevClient(http)
        for package in roots:
            for dep in await client.get_dependencies(package):
                identity = (dep.name, dep.version)
                if identity in seen:
                    continue
                seen.add(identity)
                added.append(
                    Dependency(package=dep, is_direct=False, is_dev=False, depth=2, dependents=[])
                )

    if not added:
        return graph
    log.info("enrich.transitive.done", added=len(added))
    return graph.model_copy(update={"packages": [*graph.packages, *added]})
