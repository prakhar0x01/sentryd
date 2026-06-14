"""Outbound notifications (Slack / generic webhook).

Posts a compact scan summary to a user-configured webhook. The URL comes from the
user (a `--notify` flag / config), never from analyzed package content — this is
opt-in operator egress, not analysis egress. The payload uses ``{"text": ...}`` so
it renders in Slack and is also consumable by any generic webhook.

Degrades to ``False`` on any error; a failed notification never fails the scan.
"""

from __future__ import annotations

import httpx

from sentryd.core.logging import get_logger
from sentryd.core.models import ScanResult, Severity, severity_meets_threshold

log = get_logger(__name__)

_TIMEOUT = 10.0


def summarize(result: ScanResult) -> str:
    """Build a short human summary line for a scan result."""

    total = len(result.findings)
    high = sum(severity_meets_threshold(f.severity, Severity.HIGH) for f in result.findings)
    return (
        f"Sentryd scanned {result.scanned_path}: {total} finding(s) "
        f"({high} high+), {result.packages_scanned} package(s) "
        f"[{'LLM' if result.llm_tier_used else 'static'}]."
    )


async def notify_webhook(
    url: str, result: ScanResult, client: httpx.AsyncClient | None = None
) -> bool:
    """POST a scan summary to ``url``. Returns True on a 2xx response."""

    payload = {
        "text": summarize(result),
        "scan_id": result.scan_id,
        "findings": len(result.findings),
        "scanned_path": result.scanned_path,
    }
    owns_client = client is None
    if client is None:
        client = httpx.AsyncClient(timeout=_TIMEOUT)
    try:
        response = await client.post(url, json=payload)
        response.raise_for_status()
        return True
    except httpx.HTTPError as exc:
        log.warning("notify.failed", error=str(exc))
        return False
    finally:
        if owns_client:
            await client.aclose()
