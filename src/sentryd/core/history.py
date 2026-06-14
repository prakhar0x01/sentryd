"""Persistence for the most recent scan result.

``sentryd rules --from last-scan`` needs the previous scan's findings. We write
the ``ScanResult`` to ``<cache_dir>/last-scan.json`` after every scan and read it
back here. This is deliberately a single rolling file, not history — rule
generation only ever needs the latest scan.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import ValidationError

from sentryd.core.logging import get_logger
from sentryd.core.models import ScanResult

log = get_logger(__name__)

_FILENAME = "last-scan.json"


def last_scan_path(cache_dir: Path) -> Path:
    return cache_dir / _FILENAME


def save_last_scan(result: ScanResult, cache_dir: Path) -> None:
    """Persist ``result`` as the last scan under ``cache_dir``."""

    cache_dir.mkdir(parents=True, exist_ok=True)
    last_scan_path(cache_dir).write_text(result.model_dump_json(indent=2), encoding="utf-8")
    log.debug("history.saved", scan_id=result.scan_id)


def load_last_scan(cache_dir: Path) -> ScanResult | None:
    """Load the last scan from ``cache_dir``, or ``None`` if absent/corrupt."""

    path = last_scan_path(cache_dir)
    if not path.is_file():
        return None
    try:
        return ScanResult.model_validate_json(path.read_text(encoding="utf-8"))
    except (ValidationError, ValueError, OSError) as exc:
        log.warning("history.load_failed", error=str(exc))
        return None
