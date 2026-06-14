"""Package tarball fetch + safe extraction.

Resolves a package's tarball URL from **registry metadata** (trusted), validates
the download host against an allow-list, downloads it, and extracts it with the
hardened :func:`safe_extract` (no install hooks ever run). The URL comes from the
registry, never from inside an analyzed package — and the host allow-list ensures
we only ever fetch from the official registry CDNs.

All failures degrade to ``None`` so the caller can skip the LLM tier for that
package rather than crash.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from sentryd.core.logging import get_logger
from sentryd.core.models import Ecosystem, Package
from sentryd.sandbox import UnsafeArchiveError, safe_extract

log = get_logger(__name__)

_TIMEOUT = 30.0
_MAX_DOWNLOAD_BYTES = 100 * 1024 * 1024

_NPM_REGISTRY = "https://registry.npmjs.org"
_PYPI_JSON = "https://pypi.org/pypi"

# Hosts we are allowed to download package tarballs from.
_ALLOWED_TARBALL_HOSTS = ("registry.npmjs.org", "files.pythonhosted.org")
_ALLOWED_TARBALL_SUFFIXES = (".npmjs.org", ".pythonhosted.org")


def _host_allowed(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in _ALLOWED_TARBALL_HOSTS or host.endswith(_ALLOWED_TARBALL_SUFFIXES)


class PackageFetcher:
    """Fetches and safely extracts published package tarballs."""

    def __init__(self, client: httpx.AsyncClient | None = None) -> None:
        self._client = client

    async def _tarball_url(self, client: httpx.AsyncClient, package: Package) -> str | None:
        if package.ecosystem is Ecosystem.NPM:
            return await self._npm_tarball_url(client, package)
        if package.ecosystem is Ecosystem.PYPI:
            return await self._pypi_tarball_url(client, package)
        return None

    @staticmethod
    async def _npm_tarball_url(client: httpx.AsyncClient, package: Package) -> str | None:
        url = f"{_NPM_REGISTRY}/{quote(package.name, safe='@/')}"
        meta = await _get_json(client, url)
        if meta is None:
            return None
        versions = meta.get("versions", {})
        version = package.version
        if version not in versions:
            version = str(meta.get("dist-tags", {}).get("latest", ""))
        dist = versions.get(version, {}).get("dist", {}) if isinstance(versions, dict) else {}
        tarball = dist.get("tarball")
        return str(tarball) if isinstance(tarball, str) else None

    @staticmethod
    async def _pypi_tarball_url(client: httpx.AsyncClient, package: Package) -> str | None:
        meta = await _get_json(client, f"{_PYPI_JSON}/{quote(package.name)}/json")
        if meta is None:
            return None
        version = package.version
        releases = meta.get("releases", {})
        files = releases.get(version) if isinstance(releases, dict) else None
        if not files:
            files = meta.get("urls", [])
        if not isinstance(files, list) or not files:
            return None
        sdist = next((f for f in files if f.get("packagetype") == "sdist"), files[0])
        url = sdist.get("url") if isinstance(sdist, dict) else None
        return str(url) if isinstance(url, str) else None

    async def fetch_and_extract(self, package: Package, dest: Path) -> Path | None:
        """Download ``package`` into ``dest`` and return the extracted directory."""

        client = self._client or httpx.AsyncClient(timeout=_TIMEOUT, follow_redirects=True)
        owns_client = self._client is None
        try:
            url = await self._tarball_url(client, package)
            if url is None:
                log.warning("ingest.fetch.no_tarball", package=package.name)
                return None
            if not _host_allowed(url):
                log.warning("ingest.fetch.host_blocked", package=package.name, url=url)
                return None

            archive = dest / "package.archive"
            if not await _download(client, url, archive):
                return None

            extracted = dest / "src"
            try:
                files = safe_extract(archive, extracted)
            except UnsafeArchiveError as exc:
                log.warning("ingest.fetch.unsafe_archive", package=package.name, error=str(exc))
                return None
            log.info("ingest.fetch.done", package=package.name, files=len(files))
            return extracted
        except httpx.HTTPError as exc:
            log.warning("ingest.fetch.error", package=package.name, error=str(exc))
            return None
        finally:
            if owns_client:
                await client.aclose()


async def _get_json(client: httpx.AsyncClient, url: str) -> dict[str, Any] | None:
    response = await client.get(url)
    if response.status_code == 404:
        return None
    response.raise_for_status()
    payload = response.json()
    return payload if isinstance(payload, dict) else None


async def _download(client: httpx.AsyncClient, url: str, dest: Path) -> bool:
    total = 0
    with dest.open("wb") as out:
        async with client.stream("GET", url) as response:
            response.raise_for_status()
            async for chunk in response.aiter_bytes():
                total += len(chunk)
                if total > _MAX_DOWNLOAD_BYTES:
                    log.warning("ingest.fetch.too_large", url=url)
                    return False
                out.write(chunk)
    return True
