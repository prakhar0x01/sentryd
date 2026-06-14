"""Last-scan persistence round-trips, and degrades on missing/corrupt files."""

from __future__ import annotations

from pathlib import Path

from sentryd.core.history import last_scan_path, load_last_scan, save_last_scan
from sentryd.core.models import Ecosystem, ScanResult


def _result() -> ScanResult:
    return ScanResult(
        scanned_path="x",
        ecosystem=[Ecosystem.NPM],
        packages_scanned=1,
        findings=[],
        llm_tier_used=False,
        duration_seconds=0.0,
        sentryd_version="0.1.0",
    )


def test_save_and_load_roundtrip(tmp_path: Path) -> None:
    result = _result()
    save_last_scan(result, tmp_path)
    loaded = load_last_scan(tmp_path)
    assert loaded is not None
    assert loaded.scan_id == result.scan_id


def test_load_missing_returns_none(tmp_path: Path) -> None:
    assert load_last_scan(tmp_path) is None


def test_load_corrupt_returns_none(tmp_path: Path) -> None:
    last_scan_path(tmp_path).write_text("{ not valid json", encoding="utf-8")
    assert load_last_scan(tmp_path) is None
