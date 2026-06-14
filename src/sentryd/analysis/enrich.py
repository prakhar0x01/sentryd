"""Enrichment orchestrator.

Runs the network-backed enrichment steps in order and returns the (possibly
expanded) graph plus the findings they produced:

1. Transitive resolution (deps.dev) — expand the graph when there's no lockfile.
2. Known-vulnerability lookup (OSV) — over the resolved graph.
3. Dependency-confusion (registry existence) — over direct dependencies.

The static engine then runs over the expanded graph, so heuristics like typosquat
also see transitive packages. Each step degrades gracefully on network error.
"""

from __future__ import annotations

from sentryd.analysis.dependency_confusion import scan_dependency_confusion
from sentryd.analysis.resolve import expand_transitive
from sentryd.analysis.vulnerabilities import scan_vulnerabilities
from sentryd.core.models import Config, DependencyGraph, StaticFinding


async def run_enrichment(
    graph: DependencyGraph, config: Config
) -> tuple[DependencyGraph, list[StaticFinding]]:
    """Expand the graph and gather enrichment findings (vulns + confusion)."""

    graph = await expand_transitive(graph, config)
    findings: list[StaticFinding] = []
    findings += await scan_vulnerabilities(graph, config)
    findings += await scan_dependency_confusion(graph, config)
    return graph, findings
