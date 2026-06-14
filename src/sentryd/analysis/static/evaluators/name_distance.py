"""``name-distance`` evaluator — typosquat detection.

Fires when a dependency's name is a small edit distance from a *popular* package
name but is not itself a known package. Uses optimal-string-alignment
(Damerau-Levenshtein) distance so single transpositions like ``loadsh`` ->
``lodash`` are caught.

Tuning that keeps precision up (per the detector-authoring guide):
* A name that is itself in the popularity list never fires (this is what keeps
  ``preact`` quiet next to ``react``).
* Names shorter than ``min_name_length`` are skipped — short names are inherently
  close to many others and produce false positives.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from sentryd.analysis.static.evaluators.base import BaseEvaluator
from sentryd.analysis.static.evaluators.popularity import POPULAR
from sentryd.core.models import DependencyGraph, Ecosystem, StaticFinding
from sentryd.core.plugins import register_evaluator

_LOCATION_BY_ECOSYSTEM: dict[Ecosystem, str] = {
    Ecosystem.NPM: "package.json (dependencies)",
    Ecosystem.PYPI: "requirements.txt",
}


def osa_distance(a: str, b: str) -> int:
    """Optimal string alignment (Damerau-Levenshtein) edit distance."""

    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def nearest_popular(name: str, popular: frozenset[str], max_distance: int) -> str | None:
    """Return the closest popular name within ``max_distance`` (distance > 0)."""

    best: str | None = None
    best_distance = max_distance + 1
    for candidate in popular:
        if abs(len(candidate) - len(name)) > max_distance:
            continue
        distance = osa_distance(name, candidate)
        if 0 < distance < best_distance:
            best, best_distance = candidate, distance
            if best_distance == 1:
                break
    return best


@register_evaluator("name-distance")
class NameDistanceEvaluator(BaseEvaluator):
    """Detects names suspiciously close to popular packages."""

    def evaluate(
        self, definition: dict[str, Any], graph: DependencyGraph, root: Path
    ) -> list[StaticFinding]:
        params = self.signal_params(definition)
        max_distance = int(params.get("max_edit_distance", 1))
        min_length = int(params.get("min_name_length", 4))
        applies = self.applies_to(definition)

        findings: list[StaticFinding] = []
        for dependency in graph.packages:
            package = dependency.package
            if applies and package.ecosystem.value not in applies:
                continue
            popular = POPULAR.get(package.ecosystem, frozenset())
            name = package.name
            if len(name) < min_length or name in popular:
                continue
            target = nearest_popular(name, popular, max_distance)
            if target is None:
                continue
            findings.append(
                self.make_finding(
                    definition,
                    package=package,
                    evidence=(
                        f"Dependency '{name}' is within edit distance {max_distance} of the "
                        f"popular package '{target}', a classic typosquat pattern."
                    ),
                    location=_LOCATION_BY_ECOSYSTEM.get(package.ecosystem),
                )
            )
        return findings
