"""SARIF 2.1.0 output plugin.

Emits a valid SARIF log so findings flow into GitHub code scanning and other
SARIF consumers. With zero findings it still emits a well-formed, empty run.

GitHub-specific hardening:
* ``properties.security-severity`` on each rule is a numeric (CVSS-like) string —
  GitHub uses it to assign the alert's severity in the Security tab.
* each result carries ``partialFingerprints`` so GitHub can de-duplicate the same
  alert across runs and track it over time.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sentryd import __version__
from sentryd.core.models import Finding, ScanResult, Severity
from sentryd.core.plugins import OutputPlugin, register_output

_INFO_URI = "https://github.com/prakhar0x01/sentryd"

# SARIF result levels are a small closed set; map our severities onto them.
_LEVEL_BY_SEVERITY: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}

# GitHub reads security-severity as a CVSS-like number string (0.0-10.0).
_SECURITY_SEVERITY: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.0",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def _rule_descriptor(finding: Finding) -> dict[str, Any]:
    return {
        "id": finding.rule_id,
        "name": finding.name,
        "shortDescription": {"text": finding.name},
        "fullDescription": {"text": finding.explanation},
        "helpUri": _INFO_URI,
        "defaultConfiguration": {"level": _LEVEL_BY_SEVERITY[finding.severity]},
        "properties": {
            "security-severity": _SECURITY_SEVERITY[finding.severity],
            "tags": ["supply-chain", *finding.mitre_techniques],
        },
    }


def _fingerprint(finding: Finding) -> str:
    raw = f"{finding.rule_id}|{finding.package.name}|{finding.package.version}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _result(finding: Finding) -> dict[str, Any]:
    location: dict[str, Any] = {
        "physicalLocation": {"artifactLocation": {"uri": finding.package.name}}
    }
    return {
        "ruleId": finding.rule_id,
        "level": _LEVEL_BY_SEVERITY[finding.severity],
        "message": {"text": f"{finding.explanation}\nRemediation: {finding.remediation}"},
        "locations": [location],
        "partialFingerprints": {"sentryd/v1": _fingerprint(finding)},
        "properties": {
            "package": f"{finding.package.name}@{finding.package.version}",
            "confidence": finding.confidence.value,
            "mitre": finding.mitre_techniques,
        },
    }


@register_output("sarif")
class SarifOutput(OutputPlugin):
    """Renders a :class:`ScanResult` as a SARIF 2.1.0 log."""

    def render(self, result: ScanResult) -> str:
        # Deduplicate rule descriptors by id (a rule may produce many results).
        rules: dict[str, dict[str, Any]] = {}
        for finding in result.findings:
            rules.setdefault(finding.rule_id, _rule_descriptor(finding))

        sarif: dict[str, Any] = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Sentryd",
                            "informationUri": _INFO_URI,
                            "version": __version__,
                            "rules": list(rules.values()),
                        }
                    },
                    "results": [_result(f) for f in result.findings],
                }
            ],
        }
        return json.dumps(sarif, indent=2)
