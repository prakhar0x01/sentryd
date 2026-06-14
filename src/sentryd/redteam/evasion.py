"""Adversarial evasion suite — attack Sentryd's own static tier.

The differentiator: the author breaks the detector as an attacker,
documents the bypasses, and hardens against them. This generates defanged variants
of a malicious npm package using common evasion techniques, runs each through the
static tier, and reports which slip past — turning every bypass into a test case.

All payloads are inert (a log line); nothing here is runnable malware.
"""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel, Field

from sentryd.analysis.static import StaticAnalysisEngine
from sentryd.core.logging import get_logger
from sentryd.core.models import Config
from sentryd.ingest.npm import NpmIngest

log = get_logger(__name__)

_DETECTORS_DIR = Path(__file__).resolve().parents[3] / "detectors"
_TARGET_RULE = "npm-install-hook"

# Inert payload — a real version would steal ~/.npmrc; this just logs.
_PAYLOAD = "console.log('[DEFANGED] would exfiltrate ~/.npmrc')"
# base64("console.log('[DEFANGED] obfuscated')")
_PAYLOAD_B64 = "Y29uc29sZS5sb2coJ1tERUZBTkdFRF0gb2JmdXNjYXRlZCcp"


class EvasionResult(BaseModel):
    """Outcome of one evasion variant against the static tier."""

    variant: str = Field(description="Variant name.")
    technique: str = Field(description="The evasion technique applied.")
    detected: bool = Field(description="Whether the static tier caught it.")
    note: str = Field(description="What the result means.")


def _write_package(directory: Path, scripts: dict[str, str], files: dict[str, str]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    manifest = {"name": "evasion-sample", "version": "1.0.0", "private": True}
    if scripts:
        manifest["scripts"] = scripts
    (directory / "package.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    for name, content in files.items():
        (directory / name).write_text(content, encoding="utf-8")


def _variants(work_dir: Path) -> list[tuple[str, str, Path]]:
    """Materialize evasion variants; return (name, technique, directory)."""

    specs: list[tuple[str, str, dict[str, str], dict[str, str]]] = [
        ("baseline", "inline postinstall", {"postinstall": f'node -e "{_PAYLOAD}"'}, {}),
        ("preinstall-hook", "use preinstall", {"preinstall": f'node -e "{_PAYLOAD}"'}, {}),
        (
            "prepare-hook",
            "use prepare (less obvious lifecycle)",
            {"prepare": "node s.js"},
            {"s.js": _PAYLOAD},
        ),
        (
            "external-file",
            "payload in a referenced file",
            {"postinstall": "node s.js"},
            {"s.js": _PAYLOAD},
        ),
        (
            "obfuscated-command",
            "base64-encoded postinstall command",
            {"postinstall": f"node -e \"eval(Buffer.from('{_PAYLOAD_B64}','base64').toString())\""},
            {},
        ),
        ("runtime-only", "no install hook; payload at runtime", {}, {"index.js": _PAYLOAD}),
    ]
    out: list[tuple[str, str, Path]] = []
    for name, technique, scripts, files in specs:
        directory = work_dir / name
        _write_package(directory, scripts, files)
        out.append((name, technique, directory))
    return out


def run_evasion_suite(config: Config, work_dir: Path) -> list[EvasionResult]:
    """Run every evasion variant through the static tier and report bypasses."""

    engine = StaticAnalysisEngine(_DETECTORS_DIR, config)
    results: list[EvasionResult] = []
    for name, technique, directory in _variants(work_dir):
        graph = NpmIngest().ingest(directory)
        findings = engine.analyze(graph, directory)
        detected = any(f.rule_id == _TARGET_RULE for f in findings)
        note = (
            "caught by install-hook detector"
            if detected
            else "BYPASS — static tier blind here; needs the LLM tier"
        )
        results.append(
            EvasionResult(variant=name, technique=technique, detected=detected, note=note)
        )
    bypasses = sum(not r.detected for r in results)
    log.info("evasion.done", variants=len(results), bypasses=bypasses)
    return results
