# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-06-15

The first public release. Sentryd is a working, end-to-end supply-chain scanner:
ingest → enrich → static + LLM analysis → policy gate → SARIF/JSON/HTML/SBOM and
Sigma/KQL/Falco/YARA detection rules, plus a red-team benchmark and a registry
monitor.

### Added

- **Ingest** — npm (lockfile-accurate, transitive), PyPI (`requirements.txt`), and
  Cargo (`Cargo.lock`) dependency-graph parsers via a plugin registry. Static reads
  only; install hooks are never executed.
- **Enrichment** — OSV.dev known-vulnerability lookups, deps.dev transitive
  resolution (no-lockfile fallback), and registry-backed dependency-confusion
  detection. Cached and degrades gracefully offline.
- **Static tier** — declarative detectors for typosquatting, npm install hooks,
  unpinned dependencies, and GitHub Actions posture (unpinned actions, `write-all`
  token), each with true-positive and true-negative fixtures.
- **LLM tier (`--deep`)** — fetch + hardened safe-extract, suspicious-file triage
  and slicing, and a structured behavioral verdict from the Anthropic API via a
  forced tool call (prompt-injection resistant). Verdicts are content-addressed and
  cached.
- **Detection-rule generation** — validated Sigma (via pySigma), KQL, Falco, and
  YARA emitted from finding behaviors, MITRE ATT&CK-tagged, with honest false
  positives. `sentryd rules --from last-scan`.
- **Policy-as-code** — `allow` / `deny` / `warn` rules in `sentryd.policy.yaml`
  wired into the CI gate.
- **Outputs** — Rich terminal tables, JSON, GitHub-ready SARIF (numeric
  `security-severity` + alert fingerprints), a self-contained HTML report, and
  CycloneDX / SPDX SBOMs.
- **Red-team surface** — a defanged malicious-package corpus, a precision/recall
  benchmark, and an evasion suite (`sentryd redteam`).
- **Registry monitor** — `sentryd watch` scans the newest packages published to
  PyPI for suspicious behavior.
- **Adoption** — a published GitHub Action (`action.yml`), a pre-commit hook
  (`.pre-commit-hooks.yaml`), and a `--notify` webhook/Slack integration.
- **Tooling** — strict `mypy`, `ruff` lint + format, a `pytest` suite (unit,
  integration, corpus regression, opt-in live), and a dogfooding CI pipeline.

[0.1.0]: https://github.com/prakhar0x01/sentryd/releases/tag/v0.1.0
