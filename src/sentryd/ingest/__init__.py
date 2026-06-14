"""Ingest layer: turn project directories into dependency graphs.

Importing this package registers the built-in ingest plugins (npm, pypi) via
their ``@register_ingest`` decorators, so the registry is populated for plugin
discovery.
"""

from __future__ import annotations

from sentryd.ingest import cargo, npm, pypi  # noqa: F401  (imported for plugin registration)

__all__ = ["cargo", "npm", "pypi"]
