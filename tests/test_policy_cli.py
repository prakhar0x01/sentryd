"""End-to-end policy gating through the `scan` command."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from sentryd.cli import app

runner = CliRunner()


def _policy(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "sentryd.policy.yaml"
    path.write_text(body, encoding="utf-8")
    return path


def test_deny_rule_fails_even_below_threshold(fixtures_dir: Path, tmp_path: Path) -> None:
    # npm-suspicious has only a medium install-hook (+ low unpinned); --fail-on critical
    # alone would pass, but a deny rule on it must fail the build.
    policy = _policy(
        tmp_path,
        "version: '1'\n"
        "rules:\n"
        "  - action: deny\n"
        "    rule_id: npm-install-hook\n"
        "    reason: no hooks\n",
    )
    result = runner.invoke(
        app,
        [
            "scan",
            str(fixtures_dir / "npm-suspicious"),
            "--no-enrich",
            "--fail-on",
            "critical",
            "--policy",
            str(policy),
        ],
    )
    assert result.exit_code == 1, result.output


def test_allow_rule_suppresses_finding(fixtures_dir: Path, tmp_path: Path) -> None:
    # typosquat is high; --fail-on high would normally fail, but allow suppresses it.
    policy = _policy(
        tmp_path,
        "version: '1'\nrules:\n  - action: allow\n    rule_id: typosquat-popular\n    reason: ok\n",
    )
    result = runner.invoke(
        app,
        [
            "scan",
            str(fixtures_dir / "npm-typosquat"),
            "--no-enrich",
            "--fail-on",
            "high",
            "--policy",
            str(policy),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "0 findings" in result.output  # the allowed finding is suppressed
