"""The static analysis engine.

Loads declarative detector definitions from ``detectors/*.yaml`` and evaluates
each against the dependency graph using the evaluator kind named in its
``signal.type``. Detectors are data, not code: the engine just dispatches to the
registered evaluator for each kind. If a detector names an unknown evaluator, or
the detectors directory is empty, it degrades to zero findings deterministically.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from sentryd.core.logging import get_logger
from sentryd.core.models import Config, DependencyGraph, StaticFinding
from sentryd.core.plugins import EVALUATOR_REGISTRY

log = get_logger(__name__)


class StaticAnalysisEngine:
    """Evaluates declarative detectors against a dependency graph."""

    def __init__(self, detectors_dir: Path, config: Config) -> None:
        self.detectors_dir = detectors_dir
        self.config = config
        self.definitions = self._load_definitions()

    def _load_definitions(self) -> list[dict[str, Any]]:
        if not self.detectors_dir.is_dir():
            log.debug("static.no_detectors_dir", path=str(self.detectors_dir))
            return []
        definitions: list[dict[str, Any]] = []
        for path in sorted(self.detectors_dir.glob("*.yaml")):
            loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                definitions.append(loaded)
            else:
                log.warning("static.bad_detector", path=str(path))
        log.debug("static.loaded_detectors", count=len(definitions))
        return definitions

    def analyze(self, graph: DependencyGraph, root: Path) -> list[StaticFinding]:
        """Run every loaded detector against ``graph`` rooted at ``root``."""

        findings: list[StaticFinding] = []
        for definition in self.definitions:
            kind = str(definition.get("signal", {}).get("type", ""))
            evaluator_cls = EVALUATOR_REGISTRY.get(kind)
            if evaluator_cls is None:
                log.warning(
                    "static.unknown_evaluator",
                    detector=definition.get("id"),
                    kind=kind,
                )
                continue
            findings.extend(evaluator_cls().evaluate(definition, graph, root))

        log.info(
            "static.done",
            detectors=len(self.definitions),
            packages=len(graph.packages),
            findings=len(findings),
        )
        return findings
