"""Monitor: scan the newest packages published to a registry feed.

A bounded, on-demand poll (run it on a schedule for continuous monitoring) that
flags newly-published packages exhibiting suspicious behavior — the early-warning
surface for emerging malicious-package campaigns. PyPI is supported via its RSS
updates feed.
"""

from __future__ import annotations

from sentryd.monitor.feed import recent_packages
from sentryd.monitor.watch import WatchHit, watch_registry

__all__ = ["WatchHit", "recent_packages", "watch_registry"]
