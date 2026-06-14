"""Evaluator kinds for the static tier.

Each evaluator implements one *kind* of declarative check (``name-distance``,
``manifest-shape``, ``pattern``, ``entropy``, ``install-script``, ``ci-posture``
— see the detector-authoring guide) and registers itself with
``@register_evaluator(kind)``. Reuse an existing kind before inventing a new one.

Importing this package registers all built-in evaluators for discovery.
"""

from __future__ import annotations

from sentryd.analysis.static.evaluators import (  # noqa: F401  (registration side effects)
    ci_posture,
    install_script,
    manifest_shape,
    name_distance,
)

__all__ = ["ci_posture", "install_script", "manifest_shape", "name_distance"]
