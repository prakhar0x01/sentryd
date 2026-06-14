"""OSV.dev client — known-vulnerability lookups.

Queries the OSV vulnerability database for advisories affecting an exact
package@version. OSV is on the network-egress allow-list; this client
talks only to OSV and never to URLs found inside analyzed packages.

It returns raw advisory dicts; turning them into findings is the analysis layer's
job (``analysis/vulnerabilities.py``), keeping enrich a thin, dumb client.
"""

from __future__ import annotations

from typing import Any

import httpx

from sentryd.core.logging import get_logger
from sentryd.core.models import Ecosystem, Package

log = get_logger(__name__)

OSV_BASE_URL = "https://api.osv.dev"
_TIMEOUT = 10.0

# OSV ecosystem identifiers differ in casing from ours.
OSV_ECOSYSTEM: dict[Ecosystem, str] = {
    Ecosystem.NPM: "npm",
    Ecosystem.PYPI: "PyPI",
    Ecosystem.CARGO: "crates.io",
    Ecosystem.GO: "Go",
    Ecosystem.MAVEN: "Maven",
    Ecosystem.RUBYGEMS: "RubyGems",
}


class OSVClient:
    """Async client for OSV.dev advisory lookups."""

    def __init__(
        self, client: httpx.AsyncClient | None = None, base_url: str = OSV_BASE_URL
    ) -> None:
        self._client = client
        self.base_url = base_url

    async def query(self, package: Package) -> list[dict[str, Any]]:
        """Return advisories affecting ``package`` (empty list on miss or error).

        Degrades to an empty list on any network/HTTP error so a scan never
        crashes because OSV is unreachable.
        """

        ecosystem = OSV_ECOSYSTEM.get(package.ecosystem)
        if ecosystem is None:
            return []

        body = {
            "version": package.version,
            "package": {"name": package.name, "ecosystem": ecosystem},
        }
        client = self._client
        owns_client = client is None
        if client is None:
            client = httpx.AsyncClient(timeout=_TIMEOUT)
        try:
            response = await client.post(f"{self.base_url}/v1/query", json=body)
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            log.warning("enrich.osv.error", package=package.name, error=str(exc))
            return []
        finally:
            if owns_client:
                await client.aclose()

        vulns = payload.get("vulns", []) if isinstance(payload, dict) else []
        result = [v for v in vulns if isinstance(v, dict)]
        log.debug(
            "enrich.osv.query", package=package.name, version=package.version, hits=len(result)
        )
        return result
