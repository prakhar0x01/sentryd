"""Shared base for static evaluators.

The abstract :class:`EvaluatorPlugin` and the ``@register_evaluator`` decorator
live in :mod:`sentryd.core.plugins`. This base adds the small amount of shared
plumbing every concrete evaluator wants: reading a detector definition's common
fields and minting a :class:`StaticFinding` from them, so each evaluator only has
to supply the *evidence* and *location* it found.
"""

from __future__ import annotations

from typing import Any

from sentryd.core.models import Confidence, Package, Severity, StaticFinding
from sentryd.core.plugins import EvaluatorPlugin


class BaseEvaluator(EvaluatorPlugin):
    """Common helpers for declarative-detector evaluators."""

    @staticmethod
    def signal_params(definition: dict[str, Any]) -> dict[str, Any]:
        """Return ``signal.params`` from a detector definition (or ``{}``)."""

        signal = definition.get("signal", {})
        params = signal.get("params", {}) if isinstance(signal, dict) else {}
        return params if isinstance(params, dict) else {}

    @staticmethod
    def applies_to(definition: dict[str, Any]) -> set[str]:
        """Return the ecosystem strings a detector applies to (empty == any)."""

        return {str(e) for e in definition.get("applies_to") or []}

    def make_finding(
        self,
        definition: dict[str, Any],
        *,
        package: Package,
        evidence: str,
        location: str | None = None,
    ) -> StaticFinding:
        """Build a :class:`StaticFinding` from a definition plus found evidence."""

        return StaticFinding(
            rule_id=str(definition.get("id", "unknown")),
            name=str(definition.get("name", definition.get("id", "unknown"))),
            severity=Severity(str(definition.get("severity", "medium"))),
            confidence=Confidence(str(definition.get("confidence", "medium"))),
            package=package,
            evidence=evidence,
            location=location,
            escalate_to_llm=bool(definition.get("escalate_to_llm", False)),
            remediation=str(definition.get("remediation", "")),
            references=[str(r) for r in definition.get("references") or []],
        )
