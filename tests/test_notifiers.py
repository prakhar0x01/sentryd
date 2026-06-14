"""Webhook notifier posts a summary and degrades on error (mocked HTTP)."""

from __future__ import annotations

import httpx
from pytest_httpx import HTTPXMock

from sentryd.core.models import (
    Confidence,
    Ecosystem,
    Finding,
    Package,
    ScanResult,
    Severity,
)
from sentryd.output.notifiers import notify_webhook, summarize

_HOOK = "https://hooks.slack.com/services/T/B/x"


def _result() -> ScanResult:
    finding = Finding(
        rule_id="typosquat-popular",
        name="Typosquat",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        package=Package(name="loadsh", version="1.0.0", ecosystem=Ecosystem.NPM),
        evidence="e",
        explanation="x",
        remediation="y",
    )
    return ScanResult(
        scanned_path="/repo",
        ecosystem=[Ecosystem.NPM],
        packages_scanned=3,
        findings=[finding],
        llm_tier_used=False,
        duration_seconds=0.1,
        sentryd_version="0.1.0",
    )


def test_summarize_mentions_counts() -> None:
    text = summarize(_result())
    assert "/repo" in text
    assert "1 finding" in text


async def test_notify_posts_summary(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_response(url=_HOOK, json={"ok": True})
    async with httpx.AsyncClient() as http:
        sent = await notify_webhook(_HOOK, _result(), client=http)
    assert sent is True
    request = httpx_mock.get_requests()[0]
    assert b"text" in request.content


async def test_notify_degrades_on_error(httpx_mock: HTTPXMock) -> None:
    httpx_mock.add_exception(httpx.ConnectError("down"))
    async with httpx.AsyncClient() as http:
        assert await notify_webhook(_HOOK, _result(), client=http) is False
