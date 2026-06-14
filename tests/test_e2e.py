"""End-to-end test: scanning the clean npm fixture succeeds with zero findings."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from sentryd.cli import app

runner = CliRunner()


def test_scan_clean_fixture(fixtures_dir: Path) -> None:
    result = runner.invoke(app, ["scan", str(fixtures_dir / "npm-clean")])

    assert result.exit_code == 0, result.output
    assert "Scanning" in result.output
    assert "0 findings" in result.output
