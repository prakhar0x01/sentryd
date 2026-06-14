"""One-shot registry monitor.

Fetches the newest published packages from a registry feed, safely extracts each,
and flags the suspicious ones — using the LLM tier when ``--deep`` is enabled (and
an API key is present), otherwise the cheap static file-selection signal.

This is a single bounded poll, not a long-running daemon: it scans the latest
``limit`` packages and returns. Run it on a schedule (cron, CI) for continuous
monitoring.
"""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

import httpx
from pydantic import BaseModel, Field

from sentryd.analysis.llm.analyzer import PackageAnalyzer
from sentryd.analysis.llm.select import select_suspicious_files
from sentryd.core.cache import Cache
from sentryd.core.logging import get_logger
from sentryd.core.models import Config, Ecosystem, Package
from sentryd.ingest.fetch import PackageFetcher
from sentryd.monitor.feed import recent_packages

log = get_logger(__name__)


class WatchHit(BaseModel):
    """A newly-published package the monitor flagged for review."""

    package: Package = Field(description="The flagged package.")
    reason: str = Field(description="Why it was flagged (verdict explanation or matched patterns).")
    verdict: str | None = Field(
        default=None, description="LLM verdict if the deep tier ran, else None."
    )


async def watch_registry(
    ecosystem: Ecosystem,
    limit: int,
    deep: bool,
    config: Config,
    *,
    client: httpx.AsyncClient | None = None,
    fetcher: PackageFetcher | None = None,
) -> list[WatchHit]:
    """Scan the newest ``limit`` packages on ``ecosystem`` and return flagged ones."""

    packages = await recent_packages(ecosystem, limit, client)
    if not packages:
        return []

    fetcher = fetcher or PackageFetcher()
    analyzer = (
        PackageAnalyzer(config, Cache(config.cache_dir))
        if deep and config.anthropic_api_key
        else None
    )

    hits: list[WatchHit] = []
    work = Path(tempfile.mkdtemp(prefix="sentryd-watch-"))
    try:
        for package in packages:
            sub = work / f"{package.name}-{package.version}".replace("/", "_")
            extracted = await fetcher.fetch_and_extract(package, sub)
            if extracted is None:
                continue
            files = select_suspicious_files(extracted)
            if not files:
                continue
            if analyzer is not None:
                verdict = await analyzer.analyze(package, files)
                if verdict is not None and verdict.verdict.value in ("malicious", "suspicious"):
                    hits.append(
                        WatchHit(
                            package=package,
                            reason=verdict.explanation,
                            verdict=verdict.verdict.value,
                        )
                    )
            else:
                categories = sorted({c for f in files for c in f.reason.split(", ")})
                hits.append(
                    WatchHit(
                        package=package, reason="suspicious patterns: " + ", ".join(categories)
                    )
                )
    finally:
        shutil.rmtree(work, ignore_errors=True)

    log.info("monitor.done", ecosystem=ecosystem.value, scanned=len(packages), hits=len(hits))
    return hits
