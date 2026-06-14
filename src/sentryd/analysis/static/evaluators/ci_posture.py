"""``ci-posture`` evaluator — GitHub Actions workflow checks.

Two checks, selected by ``signal.params.check``:

* ``unpinned-action`` — a ``uses:`` reference pinned to a tag/branch (``@v4``,
  ``@main``) instead of a full 40-char commit SHA. Tags are mutable, so a
  compromised action upstream silently becomes code execution on your runner.
* ``broad-permissions`` — a ``permissions: write-all`` grant, handing the
  workflow's ``GITHUB_TOKEN`` far more than least privilege.

CI posture is ecosystem-agnostic: it reads ``.github/workflows/*.yml`` from the
scanned root regardless of the project's package ecosystem.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from sentryd.analysis.static.evaluators.base import BaseEvaluator
from sentryd.core.models import DependencyGraph, StaticFinding
from sentryd.core.plugins import register_evaluator

# Capture the value of a `uses:` key, ignoring surrounding quotes/comments.
_USES_RE = re.compile(r"""^\s*-?\s*uses:\s*['"]?([^'"#\s]+)['"]?""", re.MULTILINE)
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_WRITE_ALL_RE = re.compile(r"permissions:\s*write-all\b")


def _is_unpinned(uses: str) -> bool:
    """True if a ``uses:`` ref is an external action pinned to a non-SHA ref."""

    if uses.startswith((".", "./", "docker://")):
        return False  # local composite action / docker image, not a tag pin
    if "@" not in uses:
        return False
    _, _, ref = uses.partition("@")
    return _SHA_RE.match(ref) is None


@register_evaluator("ci-posture")
class CiPostureEvaluator(BaseEvaluator):
    """Detects GitHub Actions posture issues in workflow files."""

    def evaluate(
        self, definition: dict[str, Any], graph: DependencyGraph, root: Path
    ) -> list[StaticFinding]:
        check = str(self.signal_params(definition).get("check", "unpinned-action"))
        workflows_dir = root / ".github" / "workflows"
        if not workflows_dir.is_dir():
            return []

        findings: list[StaticFinding] = []
        workflows = sorted(workflows_dir.glob("*.yml")) + sorted(workflows_dir.glob("*.yaml"))
        for workflow in workflows:
            text = workflow.read_text(encoding="utf-8", errors="replace")
            location = str(workflow.relative_to(root))
            if check == "unpinned-action":
                findings.extend(self._unpinned(definition, graph, text, location))
            elif check == "broad-permissions":
                findings.extend(self._broad_permissions(definition, graph, text, location))
        return findings

    def _unpinned(
        self, definition: dict[str, Any], graph: DependencyGraph, text: str, location: str
    ) -> list[StaticFinding]:
        findings: list[StaticFinding] = []
        for match in _USES_RE.finditer(text):
            uses = match.group(1)
            if _is_unpinned(uses):
                findings.append(
                    self.make_finding(
                        definition,
                        package=graph.root_package,
                        evidence=(
                            f"Action '{uses}' is pinned to a mutable tag/branch instead of a "
                            f"full commit SHA."
                        ),
                        location=location,
                    )
                )
        return findings

    def _broad_permissions(
        self, definition: dict[str, Any], graph: DependencyGraph, text: str, location: str
    ) -> list[StaticFinding]:
        if not _WRITE_ALL_RE.search(text):
            return []
        return [
            self.make_finding(
                definition,
                package=graph.root_package,
                evidence="GITHUB_TOKEN granted 'write-all' (not least privilege).",
                location=location,
            )
        ]
