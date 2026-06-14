"""Evasion suite: install-time variants caught, runtime-only documented as a gap."""

from __future__ import annotations

from pathlib import Path

from sentryd.core.models import Config
from sentryd.redteam.evasion import run_evasion_suite


def test_install_hook_variants_caught_runtime_bypasses(
    minimal_config: Config, tmp_path: Path
) -> None:
    results = run_evasion_suite(minimal_config, tmp_path)
    by = {r.variant: r for r in results}

    # Every install-time lifecycle hook is caught (presence-based detection).
    assert by["baseline"].detected
    assert by["preinstall-hook"].detected
    assert by["prepare-hook"].detected  # hardened after this suite first flagged it
    assert by["external-file"].detected
    assert by["obfuscated-command"].detected  # obfuscating the payload doesn't hide the hook

    # No install hook at all -> the static tier is blind; this is the LLM tier's job.
    assert by["runtime-only"].detected is False
