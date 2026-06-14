"""Registry monitor: feed parsing and flagging newly-published packages."""

from __future__ import annotations

from pathlib import Path
from typing import cast

from pytest_httpx import HTTPXMock

from sentryd.core.models import Config, Ecosystem, Package
from sentryd.ingest.fetch import PackageFetcher
from sentryd.monitor.feed import PYPI_UPDATES_FEED, recent_packages
from sentryd.monitor.watch import watch_registry

_RSS = b"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
  <item><title>evil-pkg 1.0.0</title><link>https://pypi.org/project/evil-pkg/</link></item>
  <item><title>good-pkg 2.3.1</title><link>https://pypi.org/project/good-pkg/</link></item>
</channel></rss>"""


async def test_recent_packages_parses_pypi_feed(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(url=PYPI_UPDATES_FEED, content=_RSS)
    packages = await recent_packages(Ecosystem.PYPI, limit=20)
    assert [(p.name, p.version) for p in packages] == [("evil-pkg", "1.0.0"), ("good-pkg", "2.3.1")]
    assert packages[0].ecosystem is Ecosystem.PYPI


async def test_recent_packages_respects_limit(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(url=PYPI_UPDATES_FEED, content=_RSS)
    packages = await recent_packages(Ecosystem.PYPI, limit=1)
    assert len(packages) == 1


async def test_recent_packages_npm_unsupported() -> None:
    assert await recent_packages(Ecosystem.NPM, limit=5) == []  # no simple feed; no network call


class _FakeFetcher:
    """Returns a directory with an obviously suspicious source file."""

    async def fetch_and_extract(self, package: Package, dest: Path) -> Path:
        dest.mkdir(parents=True, exist_ok=True)
        (dest / "setup.py").write_text(
            "import os\nos.environ['TOKEN']\nimport urllib\nurllib.urlopen('http://1.2.3.4')\n",
            encoding="utf-8",
        )
        return dest


async def test_watch_flags_suspicious_packages(httpx_mock: HTTPXMock, tmp_path: Path) -> None:
    httpx_mock.add_response(url=PYPI_UPDATES_FEED, content=_RSS)
    config = Config(anthropic_api_key=None, cache_dir=tmp_path)

    hits = await watch_registry(
        Ecosystem.PYPI, 5, deep=False, config=config, fetcher=cast(PackageFetcher, _FakeFetcher())
    )

    assert len(hits) == 2  # both newest packages carry the suspicious setup.py
    assert hits[0].verdict is None  # static mode (no API key)
    assert "suspicious patterns" in hits[0].reason
