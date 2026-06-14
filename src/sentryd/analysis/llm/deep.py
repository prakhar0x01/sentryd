"""Deep (LLM-tier) analysis orchestration.

Ties together the pieces of the golden pipeline:

    flagged package -> (fetch + safe extract | local dir) -> select suspicious
    files -> slice -> model -> structured verdict

* :func:`analyze_directory` runs over an already-available directory (the scanned
  project itself, or a previously extracted tarball).
* :func:`fetch_and_analyze` fetches + safely extracts a published package first.

Both return ``None`` when nothing suspicious was found or the LLM tier is
unavailable — the common, ~$0 case.
"""

from __future__ import annotations

from pathlib import Path

from sentryd.analysis.llm.analyzer import PackageAnalyzer
from sentryd.analysis.llm.select import select_suspicious_files
from sentryd.core.cache import Cache
from sentryd.core.logging import get_logger
from sentryd.core.models import Config, LLMVerdict, Package
from sentryd.ingest.fetch import PackageFetcher

log = get_logger(__name__)


async def analyze_directory(package: Package, directory: Path, config: Config) -> LLMVerdict | None:
    """Select suspicious files under ``directory`` and run the LLM analyzer."""

    files = select_suspicious_files(directory)
    if not files:
        log.debug("llm.deep.nothing_suspicious", package=package.name)
        return None
    analyzer = PackageAnalyzer(config, Cache(config.cache_dir))
    return await analyzer.analyze(package, files)


async def fetch_and_analyze(package: Package, config: Config, work_dir: Path) -> LLMVerdict | None:
    """Fetch + safely extract ``package`` into ``work_dir``, then analyze it."""

    extracted = await PackageFetcher().fetch_and_extract(package, work_dir)
    if extracted is None:
        return None
    return await analyze_directory(package, extracted, config)
