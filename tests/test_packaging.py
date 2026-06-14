"""The M2 adoption artifacts (GitHub Action + pre-commit hook) are well-formed."""

from __future__ import annotations

from pathlib import Path

import yaml

_ROOT = Path(__file__).parent.parent


def test_action_yml_is_valid_composite_action() -> None:
    doc = yaml.safe_load((_ROOT / "action.yml").read_text(encoding="utf-8"))

    assert doc["runs"]["using"] == "composite"
    assert {"path", "fail-on", "deep", "enrich"} <= set(doc["inputs"])
    runs = " ".join(str(step.get("run", "")) for step in doc["runs"]["steps"])
    assert "sentryd scan" in runs
    assert "--output sarif" in runs


def test_precommit_hook_is_valid() -> None:
    hooks = yaml.safe_load((_ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))

    assert isinstance(hooks, list)
    sentryd = next(h for h in hooks if h["id"] == "sentryd")
    assert sentryd["language"] == "python"
    assert sentryd["pass_filenames"] is False
    assert "scan" in sentryd["entry"]
