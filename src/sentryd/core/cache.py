"""A small content-addressed cache.

Memoizes expensive LLM verdicts (and registry lookups) keyed by
``package@version + file-hashes`` so that re-scanning an identical artifact hits
disk instead of the Anthropic API. Values are JSON documents; keys are derived
by hashing their component parts, so the same inputs always map to the same
entry. The cache is intentionally simple and does no eviction.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from sentryd.core.logging import get_logger

log = get_logger(__name__)


class Cache:
    """A JSON-document cache stored as one file per content-addressed key."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir

    @staticmethod
    def key_for(*parts: str) -> str:
        """Derive a stable hex key from the given string parts."""

        digest = hashlib.sha256()
        for part in parts:
            digest.update(part.encode("utf-8"))
            digest.update(b"\x00")  # delimiter so ('ab','c') != ('a','bc')
        return digest.hexdigest()

    def _path(self, key: str) -> Path:
        # Shard by the first two hex chars to avoid huge flat directories.
        return self.cache_dir / key[:2] / f"{key}.json"

    def get(self, key: str) -> dict[str, Any] | None:
        """Return the cached document for ``key``, or ``None`` on a miss."""

        path = self._path(key)
        if not path.is_file():
            return None
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            return None
        log.debug("cache.hit", key=key)
        return loaded

    def put(self, key: str, value: dict[str, Any]) -> None:
        """Store ``value`` (a JSON-serializable mapping) under ``key``."""

        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, indent=2, sort_keys=True), encoding="utf-8")
        log.debug("cache.put", key=key)
