"""Known-vulnerability enrichment (OSV.dev).

Turns OSV advisories into deterministic :class:`StaticFinding` records that flow
through correlation like any other finding. This is the analysis layer wiring on
top of the thin :class:`OSVClient`:

* Only **exact** versions are queried — a floating range has no single version to
  match, so querying it would produce inaccurate (over-broad) results. Exact
  versions come from a lockfile (npm) or ``==`` pins (PyPI).
* Results are cached content-addressed by ``osv + ecosystem + name + version`` so
  re-scanning the same artifact never re-hits the network.
* Any network failure degrades to "no vuln findings" (the client handles this),
  never a crash.
"""

from __future__ import annotations

import re
from typing import Any

import httpx

from sentryd.core.cache import Cache
from sentryd.core.logging import get_logger
from sentryd.core.models import (
    Confidence,
    Config,
    DependencyGraph,
    Package,
    Severity,
    StaticFinding,
)
from sentryd.enrich.osv import OSVClient

log = get_logger(__name__)

_EXACT_VERSION_RE = re.compile(r"^v?=?=?\s*\d+(\.\d+)*([.\-+][0-9A-Za-z.\-+]+)?$")

_OSV_SEVERITY: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


def _is_exact_version(version: str) -> bool:
    return bool(_EXACT_VERSION_RE.match(version.strip()))


def _severity_of(vuln: dict[str, Any]) -> Severity:
    database_specific = vuln.get("database_specific")
    if isinstance(database_specific, dict):
        label = str(database_specific.get("severity", "")).upper()
        if label in _OSV_SEVERITY:
            return _OSV_SEVERITY[label]
    return Severity.MEDIUM


def _to_finding(package: Package, vuln: dict[str, Any]) -> StaticFinding:
    osv_id = str(vuln.get("id", "UNKNOWN"))
    aliases = [str(a) for a in vuln.get("aliases", []) if isinstance(a, str)]
    summary = str(vuln.get("summary") or vuln.get("details") or "Known vulnerability").strip()
    alias_text = f" ({', '.join(aliases)})" if aliases else ""

    references = [f"https://osv.dev/vulnerability/{osv_id}"]
    for ref in vuln.get("references", []):
        if isinstance(ref, dict) and isinstance(ref.get("url"), str):
            references.append(ref["url"])

    return StaticFinding(
        rule_id="known-vulnerability",
        name=f"Known vulnerability {osv_id}",
        severity=_severity_of(vuln),
        confidence=Confidence.HIGH,
        package=package,
        evidence=f"{osv_id}{alias_text}: {summary[:280]}",
        location=None,
        escalate_to_llm=False,
        remediation="Upgrade to a version that is not affected by this advisory.",
        references=references[:6],
    )


async def scan_vulnerabilities(graph: DependencyGraph, config: Config) -> list[StaticFinding]:
    """Query OSV for every exact-versioned package and return vuln findings."""

    targets = [d.package for d in graph.packages if _is_exact_version(d.package.version)]
    if not targets:
        return []

    cache = Cache(config.cache_dir)
    findings: list[StaticFinding] = []
    async with httpx.AsyncClient(timeout=10.0) as http:
        client = OSVClient(http)
        for package in targets:
            key = Cache.key_for("osv", package.ecosystem.value, package.name, package.version)
            cached = cache.get(key)
            if cached is None:
                vulns = await client.query(package)
                cache.put(key, {"vulns": vulns})
            else:
                raw = cached.get("vulns", [])
                vulns = [v for v in raw if isinstance(v, dict)]
            findings.extend(_to_finding(package, vuln) for vuln in vulns)

    log.info("enrich.vulnerabilities.done", queried=len(targets), findings=len(findings))
    return findings
