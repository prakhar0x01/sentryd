"""deps.dev client — transitive dependency resolution.

Resolves the transitive dependency graph for an exact package@version via
Google's deps.dev API. Used as the no-lockfile fallback: when a project has no
lockfile, deps.dev supplies the resolved tree so downstream tiers (typosquat,
known-vuln) can see transitive packages too.

On the egress allow-list; talks only to deps.dev. Degrades to an empty list on
any error.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import quote

import httpx

from sentryd.core.logging import get_logger
from sentryd.core.models import Ecosystem, Package

log = get_logger(__name__)

DEPS_DEV_BASE_URL = "https://api.deps.dev"
_TIMEOUT = 10.0

# deps.dev v3 "system" identifiers.
_DEPS_DEV_SYSTEM: dict[Ecosystem, str] = {
    Ecosystem.NPM: "npm",
    Ecosystem.PYPI: "pypi",
    Ecosystem.CARGO: "cargo",
    Ecosystem.GO: "go",
    Ecosystem.MAVEN: "maven",
}


class DepsDevClient:
    """Async client for deps.dev dependency resolution."""

    def __init__(
        self, client: httpx.AsyncClient | None = None, base_url: str = DEPS_DEV_BASE_URL
    ) -> None:
        self._client = client
        self.base_url = base_url

    async def get_dependencies(self, package: Package) -> list[Package]:
        """Return the resolved transitive dependencies of ``package``.

        Excludes the package itself (the ``SELF`` node). Empty on error or for
        unsupported ecosystems.
        """

        system = _DEPS_DEV_SYSTEM.get(package.ecosystem)
        if system is None:
            return []

        name = quote(package.name, safe="@")
        version = quote(package.version)
        url = f"{self.base_url}/v3/systems/{system}/packages/{name}/versions/{version}:dependencies"
        client = self._client
        owns_client = client is None
        if client is None:
            client = httpx.AsyncClient(timeout=_TIMEOUT)
        try:
            response = await client.get(url)
            response.raise_for_status()
            payload = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            log.warning("enrich.deps_dev.error", package=package.name, error=str(exc))
            return []
        finally:
            if owns_client:
                await client.aclose()

        return self._parse_nodes(payload, package.ecosystem)

    @staticmethod
    def _parse_nodes(payload: Any, ecosystem: Ecosystem) -> list[Package]:
        nodes = payload.get("nodes", []) if isinstance(payload, dict) else []
        out: list[Package] = []
        for node in nodes:
            if not isinstance(node, dict) or node.get("relation") == "SELF":
                continue
            version_key = node.get("versionKey", {})
            if not isinstance(version_key, dict):
                continue
            name = version_key.get("name")
            version = version_key.get("version")
            if isinstance(name, str) and isinstance(version, str):
                out.append(Package(name=name, version=version, ecosystem=ecosystem))
        return out
