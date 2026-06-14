"""`sentryd rules` reads the last scan and emits validated detection rules."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from sentryd.cli import app
from sentryd.core.history import save_last_scan
from sentryd.core.models import (
    Confidence,
    Ecosystem,
    Finding,
    LLMBehavior,
    LLMVerdict,
    Package,
    ScanResult,
    Severity,
    Verdict,
)

runner = CliRunner()


def _scan_with_verdict() -> ScanResult:
    verdict = LLMVerdict(
        verdict=Verdict.MALICIOUS,
        confidence=0.9,
        behaviors=[
            LLMBehavior(
                behavior="credential-exfiltration", evidence="reads ~/.npmrc", location="x.js:1"
            )
        ],
        self_propagation=False,
        explanation="Steals the npm token.",
        remediation="Remove it.",
        rule_hints=[],
        model_used="claude-opus-4-8",
        tokens_used=1,
    )
    finding = Finding(
        rule_id="llm-behavioral",
        name="LLM verdict",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        package=Package(name="evil", version="1.0.0", ecosystem=Ecosystem.NPM),
        evidence="reads ~/.npmrc",
        explanation="Steals the npm token.",
        remediation="Remove it.",
        llm_verdict=verdict,
    )
    return ScanResult(
        scanned_path="x",
        ecosystem=[Ecosystem.NPM],
        packages_scanned=1,
        findings=[finding],
        llm_tier_used=True,
        duration_seconds=0.0,
        sentryd_version="0.1.0",
    )


def test_rules_emits_sigma_from_last_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTRYD_CACHE_DIR", str(tmp_path))
    save_last_scan(_scan_with_verdict(), tmp_path)

    result = runner.invoke(app, ["rules", "--format", "sigma"])

    assert result.exit_code == 0, result.output
    assert "title:" in result.output  # Sigma rule rendered to stdout
    assert "attack.t1552" in result.output.lower()  # MITRE tag present


def test_rules_writes_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTRYD_CACHE_DIR", str(tmp_path))
    save_last_scan(_scan_with_verdict(), tmp_path)
    out_dir = tmp_path / "rules-out"

    result = runner.invoke(app, ["rules", "--format", "all", "--output", str(out_dir)])

    assert result.exit_code == 0, result.output
    written = list(out_dir.glob("*"))
    assert written  # at least one rule file
    assert any(p.suffix == ".yml" for p in written)  # sigma/falco


def test_rules_no_last_scan_exits_zero(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SENTRYD_CACHE_DIR", str(tmp_path))
    result = runner.invoke(app, ["rules"])
    assert result.exit_code == 0
