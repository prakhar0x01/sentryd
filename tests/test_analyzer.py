"""LLM analyzer: structured tool verdict parsing, caching, degradation (mocked)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest.mock import AsyncMock

import anthropic
from anthropic.types import ToolUseBlock

from sentryd.analysis.llm.analyzer import PackageAnalyzer
from sentryd.core.cache import Cache
from sentryd.core.models import Config, Ecosystem, Package, SuspiciousFile, Verdict

_PKG = Package(name="evil", version="1.0.0", ecosystem=Ecosystem.NPM)
_FILES = [SuspiciousFile(path="postinstall.js", reason="install-hook", content="exec('curl ...')")]

_MALICIOUS: dict[str, Any] = {
    "verdict": "malicious",
    "confidence": 0.95,
    "behaviors": [
        {
            "behavior": "credential-exfiltration",
            "evidence": "reads ~/.npmrc and POSTs it out",
            "location": "postinstall.js:3",
        }
    ],
    "self_propagation": False,
    "explanation": "Steals the npm token at install time.",
    "remediation": "Remove the package.",
    "rule_hints": ["credential-access", "outbound-beacon"],
}


def _fake_client(verdict_input: dict[str, Any]) -> tuple[anthropic.AsyncAnthropic, AsyncMock]:
    block = ToolUseBlock(type="tool_use", id="t1", name="submit_verdict", input=verdict_input)
    response = SimpleNamespace(
        content=[block],
        usage=SimpleNamespace(input_tokens=120, output_tokens=40),
    )
    create = AsyncMock(return_value=response)
    client = SimpleNamespace(messages=SimpleNamespace(create=create))
    return cast(anthropic.AsyncAnthropic, client), create


async def test_parses_structured_tool_verdict(tmp_path: Path) -> None:
    client, _create = _fake_client(_MALICIOUS)
    analyzer = PackageAnalyzer(
        Config(anthropic_api_key="sk-test", cache_dir=tmp_path), Cache(tmp_path), client=client
    )

    verdict = await analyzer.analyze(_PKG, _FILES)

    assert verdict is not None
    assert verdict.verdict is Verdict.MALICIOUS
    assert verdict.confidence == 0.95
    assert verdict.behaviors[0].behavior == "credential-exfiltration"
    assert verdict.tokens_used == 160
    assert verdict.model_used


async def test_verdict_is_cached(tmp_path: Path) -> None:
    client, create = _fake_client(_MALICIOUS)
    analyzer = PackageAnalyzer(
        Config(anthropic_api_key="sk-test", cache_dir=tmp_path), Cache(tmp_path), client=client
    )

    await analyzer.analyze(_PKG, _FILES)
    await analyzer.analyze(_PKG, _FILES)  # identical inputs -> cache hit

    assert create.await_count == 1  # the model was called only once


async def test_no_api_call_without_key(tmp_path: Path) -> None:
    client, create = _fake_client(_MALICIOUS)
    analyzer = PackageAnalyzer(
        Config(anthropic_api_key=None, cache_dir=tmp_path), Cache(tmp_path), client=client
    )

    assert await analyzer.analyze(_PKG, _FILES) is None
    assert create.await_count == 0
