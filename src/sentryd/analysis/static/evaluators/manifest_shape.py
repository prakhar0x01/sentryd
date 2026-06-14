"""``manifest-shape`` evaluator — version pinning / lockfile hygiene.

Flags dependencies declared with a floating version range **when no lockfile is
present**. A caret/tilde range with a committed lockfile resolves to a fixed,
integrity-checked version and is fine; a floating range *without* a lockfile means
the build can silently pull a different (possibly compromised) version next time.

This is a deterministic posture finding: low severity, high confidence, and it
does not escalate to the LLM tier (there is nothing behavioral to reason about).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from sentryd.analysis.static.evaluators.base import BaseEvaluator
from sentryd.core.models import DependencyGraph, Ecosystem, StaticFinding
from sentryd.core.plugins import register_evaluator

_MANIFEST_BY_ECOSYSTEM: dict[Ecosystem, str] = {
    Ecosystem.NPM: "package.json",
    Ecosystem.PYPI: "requirements.txt",
}

# An exact pin: a bare version like 1.2.3 / ==1.2.3 / v1.2.3 with no range chars.
_EXACT_RE = re.compile(r"^v?=?=?\s*\d+(\.\d+)*([.\-+][0-9A-Za-z.\-+]+)?$")


def is_loose(spec: str) -> bool:
    """True if a version spec is a floating range rather than an exact pin."""

    value = spec.strip()
    if not value or value in {"*", "latest", "x", "X"}:
        return True
    if any(ch in value for ch in "^~|<>") or " - " in value or "||" in value:
        return True
    # Wildcards like 1.x / 1.2.* are loose.
    if re.search(r"\.[xX*]", value):
        return True
    return not _EXACT_RE.match(value)


@register_evaluator("manifest-shape")
class ManifestShapeEvaluator(BaseEvaluator):
    """Detects unpinned dependency ranges without a lockfile."""

    def evaluate(
        self, definition: dict[str, Any], graph: DependencyGraph, root: Path
    ) -> list[StaticFinding]:
        params = self.signal_params(definition)
        if str(params.get("check", "version-pinning")) != "version-pinning":
            return []
        applies = self.applies_to(definition)
        if applies and graph.ecosystem.value not in applies:
            return []
        # A lockfile pins resolved versions; floating ranges are then acceptable.
        if graph.lockfile_present:
            return []

        manifest = _MANIFEST_BY_ECOSYSTEM.get(graph.ecosystem, "manifest")
        findings: list[StaticFinding] = []
        for dependency in graph.packages:
            package = dependency.package
            if not is_loose(package.version):
                continue
            findings.append(
                self.make_finding(
                    definition,
                    package=package,
                    evidence=(
                        f"'{package.name}' uses the floating range '{package.version}' and no "
                        f"lockfile is present, so the resolved version is not reproducible."
                    ),
                    location=manifest,
                )
            )
        return findings
