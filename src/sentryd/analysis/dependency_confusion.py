"""Dependency-confusion detection (registry-backed).

A direct dependency whose name is **claimable on the public registry** is a
dependency-confusion risk: an attacker can publish that name publicly and a build
may silently prefer it over your private package (the classic vector that turns a
private name into RCE on your build).

This is enrichment-driven (it needs a registry lookup), so it lives in the
analysis layer rather than the offline static engine — like known-vulnerability
enrichment, it has no ``detectors/`` YAML.

Precision tuning:
* npm **scoped** names (``@org/pkg``) are namespace-protected and a normal private
  pattern, so they are skipped — only **unscoped** npm names are evaluated.
* PyPI has no scopes; all names are global, so every direct PyPI dep is checked.
* A finding is raised only on a definitive "does not exist" (HTTP 404). A network
  error returns *unknown* and is never reported, so flakiness can't create noise.
"""

from __future__ import annotations

import httpx

from sentryd.core.cache import Cache
from sentryd.core.logging import get_logger
from sentryd.core.models import (
    Confidence,
    Config,
    DependencyGraph,
    Ecosystem,
    Package,
    Severity,
    StaticFinding,
)
from sentryd.enrich.registry import RegistryClient

log = get_logger(__name__)


def _is_candidate(package: Package) -> bool:
    if package.ecosystem is Ecosystem.NPM:
        return not package.name.startswith("@")  # scoped names are namespace-protected
    return package.ecosystem is Ecosystem.PYPI


def _to_finding(package: Package) -> StaticFinding:
    return StaticFinding(
        rule_id="dependency-confusion",
        name="Dependency-confusion risk (claimable public name)",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        package=package,
        evidence=(
            f"Direct dependency '{package.name}' does not exist on the public "
            f"{package.ecosystem.value} registry, so the name is claimable by an attacker."
        ),
        location=None,
        escalate_to_llm=False,
        remediation=(
            "Publish/own the name (npm: use a scope you control), pin to a private "
            "registry, or confirm the name is correct."
        ),
        references=["https://owasp.org/www-community/attacks/Dependency_Confusion"],
    )


async def scan_dependency_confusion(graph: DependencyGraph, config: Config) -> list[StaticFinding]:
    """Flag direct dependencies whose names are claimable on the public registry."""

    candidates = [d.package for d in graph.packages if d.is_direct and _is_candidate(d.package)]
    if not candidates:
        return []

    cache = Cache(config.cache_dir)
    findings: list[StaticFinding] = []
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as http:
        client = RegistryClient(http)
        for package in candidates:
            key = Cache.key_for("registry-exists", package.ecosystem.value, package.name)
            cached = cache.get(key)
            if cached is not None:
                exists: bool | None = cached.get("exists")
            else:
                exists = await client.package_exists(package)
                if exists is not None:
                    cache.put(key, {"exists": exists})
            if exists is False:
                findings.append(_to_finding(package))

    log.info("enrich.dependency_confusion.done", checked=len(candidates), findings=len(findings))
    return findings
