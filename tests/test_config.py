"""Config layering and graceful degradation without an API key."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentryd.core.config import load_config


def test_missing_api_key_disables_deep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("SENTRYD_API_KEY", raising=False)

    config = load_config(overrides={"deep": True})

    assert config.anthropic_api_key is None
    assert config.deep is False  # degraded, not crashed


def test_api_key_from_env_enables_deep(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test-placeholder")

    config = load_config(overrides={"deep": True})

    assert config.anthropic_api_key == "sk-test-placeholder"
    assert config.deep is True


def test_scan_dir_yaml_is_layered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    (tmp_path / "sentryd.yaml").write_text("fail_on: critical\noutput: sarif\n", encoding="utf-8")

    config = load_config(scan_dir=tmp_path)

    assert config.fail_on.value == "critical"
    assert config.output_format == "sarif"


def test_cli_override_beats_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    (tmp_path / "sentryd.yaml").write_text("fail_on: low\n", encoding="utf-8")

    config = load_config(scan_dir=tmp_path, overrides={"fail_on": "critical"})

    assert config.fail_on.value == "critical"
