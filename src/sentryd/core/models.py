"""Canonical Pydantic models for Sentryd.

Every structured value that crosses a subsystem boundary is defined here. A
finding's shape is a *contract*: subsystems agree on these
models so that ingest, enrich, analysis, and output stay decoupled. Do not
fork these shapes ad hoc — extend them here.

Layering note: this module imports nothing internal. ``core`` is the leaf that
everyone depends on.
"""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# Enumerations — every bounded string is an enum, never a free string.
# ---------------------------------------------------------------------------


class Ecosystem(StrEnum):
    """A package ecosystem Sentryd can ingest."""

    NPM = "npm"
    PYPI = "pypi"
    CARGO = "cargo"
    GO = "go"
    MAVEN = "maven"
    RUBYGEMS = "rubygems"


class Severity(StrEnum):
    """How bad a finding is *if it is real* (independent of certainty)."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(StrEnum):
    """How sure the static signal alone is (distinct from severity)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Verdict(StrEnum):
    """The LLM tier's behavioral conclusion. ``INSUFFICIENT_SIGNAL`` is a
    first-class, encouraged answer — a calibrated abstention beats a guess."""

    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    INSUFFICIENT_SIGNAL = "insufficient-signal"


# Ordering used by the CI gate / policy engine. Higher == worse.
SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def severity_meets_threshold(severity: Severity, threshold: Severity) -> bool:
    """True if ``severity`` is at or above ``threshold`` (used by CI gating)."""

    return SEVERITY_RANK[severity] >= SEVERITY_RANK[threshold]


# ---------------------------------------------------------------------------
# Dependency graph
# ---------------------------------------------------------------------------


class Package(BaseModel):
    """A single resolved package coordinate."""

    name: str = Field(description="Package name as published in its registry.")
    version: str = Field(description="Resolved version string.")
    ecosystem: Ecosystem = Field(description="Ecosystem the package belongs to.")
    resolved_hash: str | None = Field(
        default=None,
        description="Integrity hash from the lockfile (e.g. sha512), if present.",
    )


class Dependency(BaseModel):
    """A package together with its role in the dependency graph."""

    package: Package = Field(description="The package this entry describes.")
    is_direct: bool = Field(description="True if declared directly by the root project.")
    is_dev: bool = Field(description="True if this is a development-only dependency.")
    depth: int = Field(description="Distance from the root project (root = 0).")
    dependents: list[str] = Field(
        default_factory=list,
        description="Names of packages that depend on this one.",
    )


class DependencyGraph(BaseModel):
    """The full resolved dependency tree for a scanned artifact."""

    root_package: Package = Field(description="The project being scanned.")
    packages: list[Dependency] = Field(
        default_factory=list,
        description="Every dependency resolved for the root, direct and transitive.",
    )
    ecosystem: Ecosystem = Field(description="Primary ecosystem of the graph.")
    lockfile_present: bool = Field(description="Whether a lockfile was found and parsed.")
    lockfile_path: str | None = Field(
        default=None,
        description="Path to the lockfile used, relative to the scanned root.",
    )


# ---------------------------------------------------------------------------
# Findings — static tier
# ---------------------------------------------------------------------------


class StaticFinding(BaseModel):
    """A hit from the deterministic static tier. Not yet a user-facing finding;
    it may escalate to the LLM tier before becoming a unified ``Finding``."""

    rule_id: str = Field(description="Stable id of the detector that fired.")
    name: str = Field(description="Human-readable detector name.")
    severity: Severity = Field(description="How bad this is if real.")
    confidence: Confidence = Field(description="How sure the static signal alone is.")
    package: Package = Field(description="The package the signal was found on.")
    evidence: str = Field(description="Concrete evidence quoted from the artifact.")
    location: str | None = Field(
        default=None,
        description="File and line/region where the signal was found, if applicable.",
    )
    escalate_to_llm: bool = Field(
        description="Whether a hit warrants LLM behavioral review before verdict."
    )
    remediation: str = Field(description="Concrete next step for the user.")
    references: list[str] = Field(
        default_factory=list,
        description="Supporting links (advisories, docs).",
    )


# ---------------------------------------------------------------------------
# Findings — LLM tier
# ---------------------------------------------------------------------------


class SuspiciousFile(BaseModel):
    """A file (or sliced region of one) the triage step selected to send to the
    LLM tier. Only relevant regions are included — never whole tarballs."""

    path: str = Field(description="Path of the file, relative to the package root.")
    reason: str = Field(description="Why triage selected this file (categories that matched).")
    content: str = Field(description="The sliced suspicious region(s) sent to the model.")
    truncated: bool = Field(
        default=False,
        description="True if the file was larger than the slice budget and was cut.",
    )


class LLMBehavior(BaseModel):
    """A single behavior the LLM tier identified, with quoted evidence."""

    behavior: str = Field(description="Behavior label, e.g. 'credential-exfiltration'.")
    evidence: str = Field(description="Quoted code region demonstrating the behavior.")
    location: str = Field(description="File and line range the evidence came from.")


class LLMVerdict(BaseModel):
    """The structured verdict returned by the LLM tier. Parsed from a structured
    field — never free-text — so attacker-authored in-band 'verdicts' are ignored."""

    verdict: Verdict = Field(description="Overall behavioral classification.")
    confidence: float = Field(
        ge=0.0,
        le=1.0,
        description="Calibrated confidence in the verdict, 0.0–1.0.",
    )
    behaviors: list[LLMBehavior] = Field(
        default_factory=list,
        description="Behaviors observed, each with quoted evidence.",
    )
    self_propagation: bool = Field(
        default=False,
        description="True if worm-like self-republication was observed (Shai-Hulud class).",
    )
    explanation: str = Field(description="One paragraph a human can act on.")
    remediation: str = Field(description="Concrete next step.")
    rule_hints: list[str] = Field(
        default_factory=list,
        description="Hints that feed the detection-rule generator.",
    )
    model_used: str = Field(description="Model id that produced the verdict.")
    tokens_used: int = Field(default=0, description="Total tokens consumed for this verdict.")


# ---------------------------------------------------------------------------
# Unified output finding
# ---------------------------------------------------------------------------


class Finding(BaseModel):
    """The unified, user-facing finding. Always explainable: it carries the
    evidence and explanation, never a bare score."""

    id: str = Field(default_factory=lambda: str(uuid4()), description="Unique finding id.")
    rule_id: str = Field(description="Id of the rule/detector that produced this finding.")
    name: str = Field(description="Human-readable finding name.")
    severity: Severity = Field(description="How bad this is if real.")
    confidence: Confidence = Field(description="Overall confidence in the finding.")
    package: Package = Field(description="The package the finding is about.")
    evidence: str = Field(description="Concrete evidence quoted from the artifact.")
    explanation: str = Field(description="Plain-English explanation of why this fired.")
    remediation: str = Field(description="Concrete next step for the user.")
    llm_verdict: LLMVerdict | None = Field(
        default=None,
        description="Attached LLM behavioral verdict, if the LLM tier ran.",
    )
    references: list[str] = Field(
        default_factory=list,
        description="Supporting links.",
    )
    mitre_techniques: list[str] = Field(
        default_factory=list,
        description="MITRE ATT&CK technique ids, e.g. 'T1552.001'.",
    )


# ---------------------------------------------------------------------------
# Scan result
# ---------------------------------------------------------------------------


class GeneratedRule(BaseModel):
    """A blue-team detection rule emitted from a finding's behavior."""

    format: str = Field(description="Rule format: sigma | kql | falco | yara.")
    rule_id: str = Field(description="Id of the finding/detector this rule came from.")
    behavior: str = Field(description="The behavior label this rule targets.")
    content: str = Field(description="The rendered rule text.")
    mitre: list[str] = Field(
        default_factory=list,
        description="MITRE ATT&CK technique ids the rule is tagged with.",
    )
    valid: bool = Field(
        default=True,
        description="Whether the rule passed its format validator before emission.",
    )


class ScanResult(BaseModel):
    """The complete result of one scan. The unit that ``output/`` renders."""

    scan_id: str = Field(default_factory=lambda: str(uuid4()), description="Unique scan id.")
    scanned_path: str = Field(description="Path that was scanned.")
    timestamp: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="UTC time the scan completed.",
    )
    ecosystem: list[Ecosystem] = Field(
        default_factory=list,
        description="Ecosystems detected during the scan.",
    )
    packages_scanned: int = Field(default=0, description="Number of packages analyzed.")
    findings: list[Finding] = Field(
        default_factory=list,
        description="All findings produced by the scan.",
    )
    llm_tier_used: bool = Field(
        default=False,
        description="Whether the LLM tier actually ran during this scan.",
    )
    duration_seconds: float = Field(default=0.0, description="Wall-clock scan duration.")
    sentryd_version: str = Field(description="Version of Sentryd that produced the result.")


# ---------------------------------------------------------------------------
# Policy as code
# ---------------------------------------------------------------------------


class PolicyRule(BaseModel):
    """One policy directive. Matches on package name, rule id, and/or a minimum
    severity, and applies an action."""

    action: Literal["allow", "deny", "warn"] = Field(
        description="What to do when this rule matches a finding."
    )
    package_name: str | None = Field(
        default=None,
        description="Match findings on this package name, if set.",
    )
    rule_id: str | None = Field(
        default=None,
        description="Match findings produced by this rule id, if set.",
    )
    severity_min: Severity | None = Field(
        default=None,
        description="Match findings at or above this severity, if set.",
    )
    reason: str = Field(description="Why this policy rule exists (for audit).")


class Policy(BaseModel):
    """A collection of policy rules, evaluated in order."""

    version: str = Field(description="Policy schema version.")
    rules: list[PolicyRule] = Field(
        default_factory=list,
        description="Policy rules, evaluated top to bottom.",
    )


# ---------------------------------------------------------------------------
# Runtime configuration
# ---------------------------------------------------------------------------


def _default_cache_dir() -> Path:
    return Path.home() / ".cache" / "sentryd"


class Config(BaseModel):
    """Resolved runtime configuration. Built by ``core.config.load_config`` from
    layered sources (defaults < file < user file < env < CLI flags)."""

    anthropic_api_key: str | None = Field(
        default=None,
        description="Anthropic API key; sourced from env ANTHROPIC_API_KEY by default.",
    )
    fail_on: Severity = Field(
        default=Severity.HIGH,
        description="Minimum severity that fails a CI gate.",
    )
    ecosystems: list[Ecosystem] = Field(
        default_factory=lambda: [Ecosystem.NPM, Ecosystem.PYPI],
        description="Ecosystems to scan.",
    )
    deep: bool = Field(
        default=False,
        description="Whether the LLM tier is enabled (auto-disabled without an API key).",
    )
    enrich: bool = Field(
        default=True,
        description="Whether network enrichment (OSV known-vuln lookups) runs during a scan.",
    )
    output_format: str = Field(
        default="json",
        description="Default machine output format (json|sarif|html).",
    )
    policy: Policy | None = Field(
        default=None,
        description="Loaded policy-as-code, if a policy file was provided.",
    )
    cache_dir: Path = Field(
        default_factory=_default_cache_dir,
        description="Directory for the content-addressed cache.",
    )
    log_level: str = Field(
        default="warning",
        description="Logging level (debug|info|warning|error); quiet by default.",
    )
