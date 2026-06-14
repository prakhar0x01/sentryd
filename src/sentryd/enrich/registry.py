"""Registry metadata client.

Checks package existence on the official ecosystem registries (npm registry,
PyPI JSON API) — the signal behind dependency-confusion detection: a dependency
name your build references that does **not** exist on the public registry is
claimable by an attacker.

Only the official registry endpoints are contacted (egress allow-list); the
client must never fetch URLs found inside an analyzed package. All calls degrade
to ``None`` (unknown) on error so a scan never crashes.
"""

from __future__ import annotations

from urllib.parse import quote

import httpx

from sentryd.core.logging import get_logger
from sentryd.core.models import Ecosystem, Package

log = get_logger(__name__)

_TIMEOUT = 10.0

# Allow-listed registry endpoints per ecosystem.
REGISTRY_BASE_URLS: dict[Ecosystem, str] = {
    Ecosystem.NPM: "https://registry.npmjs.org",
    Ecosystem.PYPI: "https://pypi.org/pypi",
}


def _existence_url(package: Package) -> str | None:
    base = REGISTRY_BASE_URLS.get(package.ecosystem)
    if base is None:
        return None
    if package.ecosystem is Ecosystem.NPM:
        return f"{base}/{quote(package.name, safe='@')}"
    return f"{base}/{quote(package.name)}/json"


class RegistryClient:
    """Async client for ecosystem registry lookups."""

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self._client = client

    async def package_exists(self, package: Package) -> bool | None:
        """Return True/False if the package exists on its public registry.

        Returns ``None`` when existence can't be determined (unsupported
        ecosystem or a network error) so callers can choose not to act on it.
        """

        url = _existence_url(package)
        if url is None:
            return None

        client = self._client
        owns_client = client is None
        if client is None:
            client = httpx.AsyncClient(timeout=_TIMEOUT, follow_redirects=True)
        try:
            response = await client.get(url)
            if response.status_code == 404:
                return False
            response.raise_for_status()
            return True
        except httpx.HTTPError as exc:
            log.warning("enrich.registry.error", package=package.name, error=str(exc))
            return None
        finally:
            if owns_client:
                await client.aclose()
