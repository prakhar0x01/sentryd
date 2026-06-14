"""Enrich layer: external reputation/advisory data (OSV, deps.dev, registry).

All network egress here is allow-listed to these services. Clients must never
fetch URLs discovered inside analyzed packages.
"""

from __future__ import annotations

from sentryd.enrich.deps_dev import DepsDevClient
from sentryd.enrich.osv import OSVClient
from sentryd.enrich.registry import RegistryClient

__all__ = ["DepsDevClient", "OSVClient", "RegistryClient"]
