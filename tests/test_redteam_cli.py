"""`sentryd redteam` runs the benchmark and evasion suite."""

from __future__ import annotations

from typer.testing import CliRunner

from sentryd.cli import app

runner = CliRunner()


def test_redteam_benchmark_runs() -> None:
    result = runner.invoke(app, ["redteam", "--suite", "benchmark"])
    assert result.exit_code == 0, result.output
    assert "precision" in result.output.lower()


def test_redteam_evasion_runs() -> None:
    result = runner.invoke(app, ["redteam", "--suite", "evasion"])
    assert result.exit_code == 0, result.output
    assert "bypass" in result.output.lower()
