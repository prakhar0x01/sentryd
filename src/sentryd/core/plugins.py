"""The plugin registry.

Sentryd has three extension points, each an abstract base class plus a registry
keyed by a stable string and a ``register_*`` decorator:

* :class:`IngestPlugin`    — keyed by ecosystem (``"npm"``, ``"pypi"``…).
* :class:`EvaluatorPlugin` — keyed by evaluator *kind* (``"name-distance"``…).
* :class:`OutputPlugin`    — keyed by output format (``"sarif"``, ``"json"``…).

Plugins register themselves at import time via the decorator. The composition
root (the CLI) imports the relevant subpackages to trigger registration, then
discovers implementations through the registries — keeping ``core`` free of any
upward imports (it never imports ingest/analysis/output itself).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable
from pathlib import Path
from typing import Any, ClassVar, TypeVar

from sentryd.core.models import DependencyGraph, ScanResult, StaticFinding


class IngestPlugin(ABC):
    """Resolves a project directory into a :class:`DependencyGraph`."""

    ecosystem: ClassVar[str]

    @abstractmethod
    def detect(self, path: Path) -> bool:
        """Return True if ``path`` looks like a project of this ecosystem."""

    @abstractmethod
    def ingest(self, path: Path) -> DependencyGraph:
        """Resolve the dependency graph for ``path`` (static reads only)."""


class EvaluatorPlugin(ABC):
    """Evaluates one declarative detector *kind* against a dependency graph."""

    kind: ClassVar[str]

    @abstractmethod
    def evaluate(
        self,
        definition: dict[str, Any],
        graph: DependencyGraph,
        root: Path,
    ) -> list[StaticFinding]:
        """Evaluate ``definition`` and return any static findings it produces."""


class OutputPlugin(ABC):
    """Renders a :class:`ScanResult` into a serialized artifact."""

    format: ClassVar[str]

    @abstractmethod
    def render(self, result: ScanResult) -> str:
        """Render ``result`` to a string in this plugin's format."""


INGEST_REGISTRY: dict[str, type[IngestPlugin]] = {}
EVALUATOR_REGISTRY: dict[str, type[EvaluatorPlugin]] = {}
OUTPUT_REGISTRY: dict[str, type[OutputPlugin]] = {}

_IngestT = TypeVar("_IngestT", bound=type[IngestPlugin])
_EvaluatorT = TypeVar("_EvaluatorT", bound=type[EvaluatorPlugin])
_OutputT = TypeVar("_OutputT", bound=type[OutputPlugin])


def register_ingest(ecosystem: str) -> Callable[[_IngestT], _IngestT]:
    """Register an :class:`IngestPlugin` under ``ecosystem``."""

    def decorator(cls: _IngestT) -> _IngestT:
        INGEST_REGISTRY[ecosystem] = cls
        cls.ecosystem = ecosystem
        return cls

    return decorator


def register_evaluator(kind: str) -> Callable[[_EvaluatorT], _EvaluatorT]:
    """Register an :class:`EvaluatorPlugin` under ``kind``."""

    def decorator(cls: _EvaluatorT) -> _EvaluatorT:
        EVALUATOR_REGISTRY[kind] = cls
        cls.kind = kind
        return cls

    return decorator


def register_output(fmt: str) -> Callable[[_OutputT], _OutputT]:
    """Register an :class:`OutputPlugin` under ``fmt``."""

    def decorator(cls: _OutputT) -> _OutputT:
        OUTPUT_REGISTRY[fmt] = cls
        cls.format = fmt
        return cls

    return decorator


def get_ingest_plugin(ecosystem: str) -> type[IngestPlugin] | None:
    """Look up a registered ingest plugin by ecosystem."""

    return INGEST_REGISTRY.get(ecosystem)


def get_output_plugin(fmt: str) -> type[OutputPlugin] | None:
    """Look up a registered output plugin by format."""

    return OUTPUT_REGISTRY.get(fmt)


def detect_ingest_plugin(path: Path) -> type[IngestPlugin] | None:
    """Return the first registered ingest plugin that claims ``path``."""

    for cls in INGEST_REGISTRY.values():
        if cls().detect(path):
            return cls
    return None
