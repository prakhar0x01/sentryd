"""Rule validators — never emit a rule that doesn't parse.

The detection-rule guide is firm: a rule that doesn't compile is
worse than no rule. Sigma is validated with **pySigma** (the real parser); the
other formats are validated structurally (YAML shape / required tokens). YARA is
compiled when ``yara-python`` is available, else checked structurally.
"""

from __future__ import annotations

from collections.abc import Callable

import yaml


def validate_sigma(content: str) -> tuple[bool, str]:
    """Validate a Sigma rule with pySigma (falls back to structural checks)."""

    try:
        from sigma.collection import SigmaCollection
        from sigma.exceptions import SigmaError
    except ImportError:  # pragma: no cover - pysigma is a hard dependency
        return _validate_yaml(content, required=("title", "logsource", "detection"))
    try:
        SigmaCollection.from_yaml(content)
    except (SigmaError, yaml.YAMLError, ValueError, TypeError) as exc:
        return False, str(exc)
    return True, ""


def validate_falco(content: str) -> tuple[bool, str]:
    """Validate a Falco rule list (one mapping with rule/condition/output)."""

    try:
        loaded = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        return False, str(exc)
    if not isinstance(loaded, list) or not loaded:
        return False, "Falco rules must be a non-empty list"
    first = loaded[0]
    if not isinstance(first, dict) or not {"rule", "condition", "output"} <= set(first):
        return False, "Falco rule missing rule/condition/output"
    return True, ""


def validate_kql(content: str) -> tuple[bool, str]:
    """Structurally validate a KQL query (real table + an operator)."""

    text = content.strip()
    if not text:
        return False, "empty query"
    tables = ("DeviceProcessEvents", "DeviceNetworkEvents", "DeviceFileEvents", "CloudAppEvents")
    if not any(table in text for table in tables):
        return False, "no recognized Defender table"
    if "| where" not in text and "| project" not in text:
        return False, "no KQL operators"
    return True, ""


def validate_yara(content: str) -> tuple[bool, str]:
    """Compile YARA when yara-python is present, else check structure."""

    try:
        import yara
    except ImportError:
        ok = content.lstrip().startswith("rule ") and "condition:" in content
        ok = ok and content.count("{") == content.count("}")
        return (ok, "" if ok else "malformed YARA rule")
    try:
        yara.compile(source=content)
    except yara.Error as exc:
        return False, str(exc)
    return True, ""


def _validate_yaml(content: str, required: tuple[str, ...]) -> tuple[bool, str]:
    try:
        loaded = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        return False, str(exc)
    if not isinstance(loaded, dict):
        return False, "expected a YAML mapping"
    missing = [k for k in required if k not in loaded]
    return (not missing, "" if not missing else f"missing keys: {missing}")


VALIDATORS: dict[str, Callable[[str], tuple[bool, str]]] = {
    "sigma": validate_sigma,
    "kql": validate_kql,
    "falco": validate_falco,
    "yara": validate_yara,
}
