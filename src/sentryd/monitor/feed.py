"""Registry feed readers — the newest published packages.

PyPI publishes an RSS feed of the latest releases, which we parse into
:class:`Package` records for the monitor. npm has no comparable simple public
feed (its replication "firehose" is a stateful change stream that is out of scope
here), so only PyPI is supported today.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

import httpx

from sentryd.core.logging import get_logger
from sentryd.core.models import Ecosystem, Package

log = get_logger(__name__)

_TIMEOUT = 15.0
PYPI_UPDATES_FEED = "https://pypi.org/rss/updates.xml"

# Ecosystems with a supported newest-packages feed.
SUPPORTED: tuple[Ecosystem, ...] = (Ecosystem.PYPI,)


def _parse_pypi_rss(data: bytes, limit: int) -> list[Package]:
    """Parse the PyPI updates RSS into packages (item title is ``<name> <version>``)."""

    try:
        root = ET.fromstring(data)
    except ET.ParseError as exc:
        log.warning("monitor.bad_feed", error=str(exc))
        return []

    out: list[Package] = []
    for item in root.iter("item"):
        title = (item.findtext("title") or "").strip()
        name, _, version = title.rpartition(" ")
        if not name or not version:
            continue
        out.append(Package(name=name.strip(), version=version.strip(), ecosystem=Ecosystem.PYPI))
        if len(out) >= limit:
            break
    return out


async def recent_packages(
    ecosystem: Ecosystem, limit: int = 20, client: httpx.AsyncClient | None = None
) -> list[Package]:
    """Return the ``limit`` most recently published packages for ``ecosystem``.

    Empty list for unsupported ecosystems or on any network/parse error.
    """

    if ecosystem not in SUPPORTED:
        log.warning("monitor.unsupported_ecosystem", ecosystem=ecosystem.value)
        return []

    owns_client = client is None
    if client is None:
        client = httpx.AsyncClient(timeout=_TIMEOUT, follow_redirects=True)
    try:
        response = await client.get(PYPI_UPDATES_FEED)
        response.raise_for_status()
        packages = _parse_pypi_rss(response.content, limit)
    except httpx.HTTPError as exc:
        log.warning("monitor.feed_error", error=str(exc))
        return []
    finally:
        if owns_client:
            await client.aclose()

    log.debug("monitor.feed", ecosystem=ecosystem.value, packages=len(packages))
    return packages
