"""Configuration loading.

Resolution order (later overrides earlier):

1. Defaults baked into the :class:`~sentryd.core.models.Config` model.
2. ``sentryd.yaml`` in the scanned directory.
3. ``~/.config/sentryd/config.yaml`` (user-level).
4. Environment variables (``SENTRYD_*`` prefix, plus ``ANTHROPIC_API_KEY``).
5. CLI flags (passed in as ``overrides``).

If no Anthropic API key is resolved, the LLM tier is disabled
(``deep = False``) and a warning is emitted — Sentryd never crashes because an
optional capability is unavailable (graceful degradation).
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

from sentryd.core import console
from sentryd.core.models import Config, Ecosystem, Policy

# Friendly keys used in the YAML files mapped to model field names.
_KEY_ALIASES: dict[str, str] = {
    "api_key": "anthropic_api_key",
    "output": "output_format",
}

# Environment variables (without the SENTRYD_ prefix where applicable) mapped to
# model field names.
_ENV_MAP: dict[str, str] = {
    "ANTHROPIC_API_KEY": "anthropic_api_key",
    "SENTRYD_API_KEY": "anthropic_api_key",
    "SENTRYD_FAIL_ON": "fail_on",
    "SENTRYD_DEEP": "deep",
    "SENTRYD_ENRICH": "enrich",
    "SENTRYD_OUTPUT": "output_format",
    "SENTRYD_ECOSYSTEMS": "ecosystems",
    "SENTRYD_CACHE_DIR": "cache_dir",
    "SENTRYD_LOG_LEVEL": "log_level",
}

USER_CONFIG_PATH = Path.home() / ".config" / "sentryd" / "config.yaml"


def _read_yaml(path: Path) -> dict[str, Any]:
    """Read a YAML mapping from ``path``; return ``{}`` if absent or not a map."""

    if not path.is_file():
        return {}
    loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        return {}
    return loaded


def _normalize(raw: dict[str, Any]) -> dict[str, Any]:
    """Apply key aliases and coerce a couple of shorthand value forms."""

    out: dict[str, Any] = {}
    for key, value in raw.items():
        field = _KEY_ALIASES.get(key, key)
        out[field] = value

    # Allow ecosystems to be given as a comma-separated string.
    eco = out.get("ecosystems")
    if isinstance(eco, str):
        out["ecosystems"] = [Ecosystem(e.strip()) for e in eco.split(",") if e.strip()]

    # An empty api_key string means "unset" — treat it as absent.
    if out.get("anthropic_api_key") == "":
        out.pop("anthropic_api_key", None)

    return out


def _env_overrides() -> dict[str, Any]:
    """Collect recognised environment variables into a normalized dict."""

    out: dict[str, Any] = {}
    for env_name, field in _ENV_MAP.items():
        value = os.environ.get(env_name)
        if value is None or value == "":
            continue
        if field == "ecosystems":
            out[field] = [Ecosystem(e.strip()) for e in value.split(",") if e.strip()]
        else:
            out[field] = value
    return out


def load_policy(path: Path) -> Policy:
    """Load a policy-as-code file into a :class:`Policy`."""

    data = _read_yaml(path)
    return Policy.model_validate(data)


def load_config(
    scan_dir: Path | None = None,
    overrides: dict[str, Any] | None = None,
    config_file: Path | None = None,
    policy_file: Path | None = None,
) -> Config:
    """Build a :class:`Config` from all layered sources.

    Layering (later wins): scanned-dir ``sentryd.yaml`` < user config <
    explicit ``--config`` file < environment < CLI overrides.

    Args:
        scan_dir: Directory being scanned; a ``sentryd.yaml`` there is layered in.
        overrides: CLI-supplied values (highest priority). Keys are model field
            names or YAML aliases; ``None`` values are ignored so unset flags do
            not clobber lower layers.
        config_file: An explicit config file pointed at via ``--config``.
    """

    merged: dict[str, Any] = {}

    if scan_dir is not None:
        merged.update(_normalize(_read_yaml(scan_dir / "sentryd.yaml")))

    merged.update(_normalize(_read_yaml(USER_CONFIG_PATH)))

    if config_file is not None:
        merged.update(_normalize(_read_yaml(config_file)))

    merged.update(_env_overrides())

    if overrides:
        cleaned = {k: v for k, v in overrides.items() if v is not None}
        merged.update(_normalize(cleaned))

    # A policy file path may be supplied via config (policy_file:) or the CLI.
    policy_key = merged.pop("policy_file", None)
    if policy_key is not None and merged.get("policy") is None:
        merged["policy"] = load_policy(Path(policy_key)).model_dump()
    if policy_file is not None:  # explicit --policy wins over any config-declared one
        merged["policy"] = load_policy(policy_file).model_dump()

    config = Config.model_validate(merged)

    if not config.anthropic_api_key:
        if config.deep:
            console.warn(
                "no ANTHROPIC_API_KEY found — disabling the LLM tier and "
                "running in static-only mode."
            )
        config.deep = False

    return config
