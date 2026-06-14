"""Behavior -> detection-telemetry profiles.

Rules are generated from *behaviors*, not packages. Each behavior maps to the
telemetry a defender would see it in, which determines the rule formats, the
MITRE technique, the log source, and the indicators that fill the templates
(see the behavior->telemetry table in the detection-rule guide).

This module is reference *data*, like ``detectors/`` — adding coverage for a new
behavior is a new :class:`BehaviorProfile`, not new branching logic.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class BehaviorProfile(BaseModel):
    """How one behavior is detected: formats, telemetry, indicators, MITRE."""

    label: str = Field(description="Canonical behavior label.")
    title: str = Field(description="Human-readable rule title.")
    mitre: list[str] = Field(description="MITRE ATT&CK technique ids.")
    level: str = Field(description="Sigma level / severity word.")
    formats: list[str] = Field(description="Rule formats this behavior maps to.")
    logsource_category: str = Field(description="Sigma logsource category.")
    logsource_product: str = Field(default="linux", description="Sigma logsource product.")
    kql_table: str = Field(description="Defender/Sentinel table for KQL.")
    parent_images: list[str] = Field(description="Parent process images to key on.")
    indicators: list[str] = Field(description="Command-line / path indicators.")
    falco_condition: str = Field(description="Falco rule condition expression.")
    yara_strings: list[str] = Field(description="YARA strings section entries.")
    falsepositives: list[str] = Field(description="Honest likely-benign triggers.")


_CREDENTIAL = BehaviorProfile(
    label="credential-exfiltration",
    title="Credential file access by package install script",
    mitre=["T1552.001", "T1195.002"],
    level="high",
    formats=["sigma", "kql", "falco"],
    logsource_category="process_creation",
    kql_table="DeviceProcessEvents",
    parent_images=["/npm", "/node", "/python", "/pip", "/yarn"],
    indicators=[".npmrc", ".aws/credentials", ".config/gcloud", ".ssh/id_rsa"],
    falco_condition=(
        "spawned_process and proc.pname in (npm, node, python, pip) and "
        '(fd.name contains ".npmrc" or fd.name contains ".aws/credentials" '
        'or fd.name contains ".ssh")'
    ),
    yara_strings=['$a = ".npmrc"', '$b = ".aws/credentials"', '$c = "child_process"'],
    falsepositives=["Legitimate tooling that reads credential files during setup"],
)

_OUTBOUND = BehaviorProfile(
    label="outbound-beacon",
    title="Outbound network beacon from a package process",
    mitre=["T1071", "T1041"],
    level="high",
    formats=["sigma", "kql"],
    logsource_category="process_creation",
    kql_table="DeviceNetworkEvents",
    parent_images=["/node", "/python", "/npm"],
    indicators=["http://", "https://", "webhook"],
    falco_condition="outbound and proc.pname in (node, python, npm)",
    yara_strings=['$a = "XMLHttpRequest"', '$b = "http://"', '$c = "dns.lookup"'],
    falsepositives=["Packages that legitimately contact their own services (telemetry, licensing)"],
)

_INSTALL = BehaviorProfile(
    label="install-script-execution",
    title="Package manager install hook spawns a child process",
    mitre=["T1195.002"],
    level="medium",
    formats=["sigma", "falco"],
    logsource_category="process_creation",
    kql_table="DeviceProcessEvents",
    parent_images=["/npm", "/yarn", "/pnpm", "/pip", "/node"],
    indicators=["postinstall", "preinstall", "sh -c", "curl", "wget"],
    falco_condition=(
        "spawned_process and proc.pname in (npm, yarn, pip) "
        "and proc.name in (sh, bash, curl, wget, node)"
    ),
    yara_strings=['$a = "postinstall"', '$b = "child_process"'],
    falsepositives=["Native modules with legitimate build steps (node-gyp, prebuild)"],
)

_SELF_PROP = BehaviorProfile(
    label="self-propagation",
    title="Self-propagating package: token harvest and re-publish",
    mitre=["T1195.002", "T1078"],
    level="critical",
    formats=["kql", "sigma"],
    logsource_category="process_creation",
    kql_table="DeviceProcessEvents",
    parent_images=["/npm", "/node"],
    indicators=["npm publish", "NPM_TOKEN", "npm whoami", "registry.npmjs.org/-/"],
    falco_condition='spawned_process and proc.cmdline contains "npm publish"',
    yara_strings=['$a = "npm publish"', '$b = "NPM_TOKEN"', '$c = "_authToken"'],
    falsepositives=["CI pipelines that legitimately publish packages"],
)

_OBFUSCATION = BehaviorProfile(
    label="obfuscated-payload",
    title="Obfuscated payload in package source",
    mitre=["T1027"],
    level="medium",
    formats=["yara"],
    logsource_category="process_creation",
    kql_table="DeviceProcessEvents",
    parent_images=["/node"],
    indicators=["eval(", "atob(", "Buffer.from"],
    falco_condition="spawned_process and proc.name=node",
    yara_strings=['$a = "eval("', '$b = "atob("', '$c = "Buffer.from"'],
    falsepositives=["Minified or bundled libraries (webpack / terser output)"],
)

_CI = BehaviorProfile(
    label="poisoned-pipeline-execution",
    title="Poisoned pipeline execution on a CI runner",
    mitre=["T1195", "T1078"],
    level="high",
    formats=["sigma", "falco"],
    logsource_category="process_creation",
    kql_table="DeviceProcessEvents",
    parent_images=["/Runner.Worker", "/bash", "/sh"],
    indicators=["curl", "wget", "base64 -d", "| sh"],
    falco_condition=(
        "spawned_process and proc.pname in (Runner.Worker, bash, sh) "
        'and proc.cmdline contains "curl"'
    ),
    yara_strings=['$a = "curl"', '$b = "| sh"'],
    falsepositives=["Legitimate CI steps that download and run tooling"],
)

_GENERIC = BehaviorProfile(
    label="suspicious-behavior",
    title="Suspicious package process activity",
    mitre=["T1195.002"],
    level="medium",
    formats=["sigma"],
    logsource_category="process_creation",
    kql_table="DeviceProcessEvents",
    parent_images=["/npm", "/node", "/python", "/pip"],
    indicators=["child_process", "exec", "spawn"],
    falco_condition="spawned_process and proc.pname in (npm, node, python, pip)",
    yara_strings=['$a = "child_process"'],
    falsepositives=["Packages with legitimate process-spawning build steps"],
)

# Static rule ids that have a clear runtime behavior worth a detection rule.
# Other static findings (typosquat, unpinned, known-vuln) have no good runtime
# signal, so they don't produce rules.
STATIC_RULE_BEHAVIORS: dict[str, str] = {
    "npm-install-hook": "install-script-execution",
    "gha-unpinned-action": "poisoned-pipeline-execution",
    "gha-broad-permissions": "poisoned-pipeline-execution",
    "llm-behavioral": "suspicious-behavior",
}


def profile_for(label: str) -> BehaviorProfile:
    """Map a (possibly free-text) behavior label to its detection profile."""

    s = label.lower()
    if any(k in s for k in ("propagat", "worm", "republish", "self-prop")):
        return _SELF_PROP
    if any(k in s for k in ("cred", "npmrc", "secret", "keychain", "token-theft")):
        return _CREDENTIAL
    if any(k in s for k in ("beacon", "c2", "exfil", "outbound", "network", "dns", "webhook")):
        return _OUTBOUND
    if any(k in s for k in ("install", "hook", "postinstall", "preinstall")):
        return _INSTALL
    if any(k in s for k in ("obfusc", "eval", "base64", "encoded", "minif", "packed")):
        return _OBFUSCATION
    if any(k in s for k in ("pipeline", "runner", "workflow", "ppe", "ci/cd")):
        return _CI
    return _GENERIC
