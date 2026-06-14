"""Static tier: cheap, deterministic, always-on detection.

Detectors are *data* (declarative YAML in ``detectors/``) evaluated by reusable
evaluator kinds registered in ``evaluators/``. Identical input must yield
identical output (important for tests and CI gates).
"""

from __future__ import annotations

from sentryd.analysis.static import evaluators  # noqa: F401  (registers evaluators)
from sentryd.analysis.static.engine import StaticAnalysisEngine

__all__ = ["StaticAnalysisEngine", "evaluators"]
