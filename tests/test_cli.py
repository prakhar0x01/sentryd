"""CLI smoke tests: machine output stays byte-clean and the CI gate exits right.

These guard a real bug class: status/UI text must never land on stdout when a
machine artifact (JSON/SARIF/SBOM) is requested, or piping into a parser breaks.
"""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from sentryd.cli import app

runner = CliRunner()


def test_scan_json_output_is_pure_json(fixtures_dir: Path) -> None:
    result = runner.invoke(app, ["scan", str(fixtures_dir / "npm-clean"), "--output", "json"])
    assert result.exit_code == 0, result.output
    doc = json.loads(result.stdout)  # would raise if UI polluted stdout
    assert doc["packages_scanned"] == 3
    assert doc["findings"] == []


def test_ci_emits_valid_sarif_and_exits_zero(fixtures_dir: Path) -> None:
    result = runner.invoke(app, ["ci", str(fixtures_dir / "npm-clean")])
    assert result.exit_code == 0, result.output
    sarif = json.loads(result.stdout)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"] == []


def test_sbom_cyclonedx_is_pure_json(fixtures_dir: Path) -> None:
    result = runner.invoke(app, ["sbom", str(fixtures_dir / "npm-clean")])
    assert result.exit_code == 0, result.output
    doc = json.loads(result.stdout)
    assert doc["bomFormat"] == "CycloneDX"
    assert len(doc["components"]) == 3
