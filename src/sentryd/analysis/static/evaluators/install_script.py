"""``install-script`` evaluator — install-hook presence.

Flags npm lifecycle install hooks (``preinstall`` / ``install`` / ``postinstall``)
declared in the scanned project's ``package.json``. Install hooks are the classic
malicious-package delivery vector (code that runs at ``npm install`` time), but
presence alone is not malice — plenty of legitimate native modules use them.

So the signal is high-confidence (the hook *is* there) but the finding escalates
to the LLM tier to judge intent, rather than auto-failing — the "install-time vs.
runtime intent" problem the LLM tier exists to solve.

Scope: the scanned project's own manifest. Reading a dependency's install hooks
requires fetching its tarball, which the ``--deep`` tier does.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sentryd.analysis.static.evaluators.base import BaseEvaluator
from sentryd.core.models import DependencyGraph, Ecosystem, StaticFinding
from sentryd.core.plugins import register_evaluator

# npm lifecycle scripts that run at install time (and are thus attacker vectors).
# `prepare`/`prepublishOnly` also run on `npm install` / before publish — added
# after the red-team evasion suite showed they bypassed a preinstall/postinstall-only list.
_LIFECYCLE_HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepublishOnly")


@register_evaluator("install-script")
class InstallScriptEvaluator(BaseEvaluator):
    """Detects npm install lifecycle hooks in the scanned manifest."""

    def evaluate(
        self, definition: dict[str, Any], graph: DependencyGraph, root: Path
    ) -> list[StaticFinding]:
        applies = self.applies_to(definition)
        if applies and graph.ecosystem.value not in applies:
            return []
        if graph.ecosystem is not Ecosystem.NPM:
            return []

        manifest = root / "package.json"
        if not manifest.is_file():
            return []
        loaded = json.loads(manifest.read_text(encoding="utf-8"))
        scripts = loaded.get("scripts") if isinstance(loaded, dict) else None
        if not isinstance(scripts, dict):
            return []

        findings: list[StaticFinding] = []
        for hook in _LIFECYCLE_HOOKS:
            command = scripts.get(hook)
            if isinstance(command, str) and command.strip():
                findings.append(
                    self.make_finding(
                        definition,
                        package=graph.root_package,
                        evidence=f"{hook} hook runs at install time: {command[:200]}",
                        location=f"package.json (scripts.{hook})",
                    )
                )
        return findings
