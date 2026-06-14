"""Sandbox: hardened, no-execution extraction of untrusted archives."""

from __future__ import annotations

from sentryd.sandbox.extractor import UnsafeArchiveError, safe_extract

__all__ = ["UnsafeArchiveError", "safe_extract"]
