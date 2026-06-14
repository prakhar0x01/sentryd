<div align="center">

# 🛡️ Sentryd

**AI-assisted software supply-chain defense.**

Sentryd finds *malicious* packages and pipeline compromise — not just known CVEs —
explains every finding in plain English, and hands your blue team the detection
rules to catch the same attack in production.

[Features](#features) · [Architecture](#architecture-overview) · [Install](#installation) ·
[Quick Start](#quick-start) · [Usage](#usage-guide) · [Configuration](#configuration) ·
[Examples](#examples) · [How It Works](#how-it-works) · [FAQ](#faq) · [Contributing](#contributing)

</div>

---

## Table of contents

- [What is Sentryd?](#what-is-sentryd)
- [Why it exists](#why-it-exists)
- [Features](#features)
- [Architecture Overview](#architecture-overview)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage Guide](#usage-guide)
- [Configuration](#configuration)
- [Examples](#examples)
- [How It Works](#how-it-works)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Development](#development)
- [Project Structure](#project-structure)
- [Security Considerations](#security-considerations)
- [Contributing](#contributing)
- [Roadmap](#roadmap)
- [License](#license)
- [Credits](#credits)

---

## What is Sentryd?

Sentryd is a command-line **software supply-chain scanner**. You point it at a
repository (or a single published package) and it answers a question most scanners
don't:

> *"Could installing or building this get me compromised right now — by something
> malicious-by-design that has no CVE yet?"*

It does this in two tiers:

1. A **cheap, deterministic static tier** that always runs and finds suspects
   (typosquats, install hooks, dependency confusion, unpinned dependencies,
   poisoned CI workflows, known vulnerabilities).
2. An **optional LLM tier** (`--deep`) that fetches the flagged package, safely
   extracts it, sends only the suspicious slices to a model, and returns an
   explainable behavioral verdict.

It then turns findings into the artifacts security teams actually use: **SARIF**
for GitHub code scanning, **SBOMs** (CycloneDX / SPDX), and ready-to-deploy
**Sigma / KQL / Falco / YARA** detection rules.

## Why it exists

The crowded part of supply-chain security is **known vulnerabilities** — "you
depend on lodash X which has CVE-Y." That's a solved, commodity problem.

The unsolved, high-value part is **malicious-by-design code** that has no signature
the moment it lands:

- A package that, on `postinstall`, harvests your npm/PyPI tokens and re-publishes
  itself into every package you own (the **Shai-Hulud** worm class).
- **Dependency confusion** — a public package squatting an internal name your build
  will silently prefer.
- **Typosquats** — `loadsh`, `reqeusts`, `python-dateutil` clones with a payload.
- **Poisoned-pipeline-execution** in GitHub Actions — an unpinned action or an
  over-permissioned `GITHUB_TOKEN` that turns a pull request into code execution on
  your CI runner.

Signature-based tools miss these because there is no signature yet. Catching them
requires reasoning about **behavior** — which is exactly where an LLM, fenced in by
a strong static pre-filter, earns its keep, while a clean repo still costs ~$0.

Two principles make Sentryd trustworthy:

- **Untrusted code is never executed.** Analysis is fully static — fetch, safely
  extract, read, reason. Safe to point at genuinely malicious packages.
- **The AI is fenced, not sprinkled.** The static tier decides what the model sees,
  controlling cost, and the model is hardened against prompt injection from hostile
  package source.

---

## Features

| Area | What you get |
|---|---|
| **Ecosystems** | npm (lockfile-accurate, transitive), PyPI (`requirements.txt`), Cargo (`Cargo.lock`). Pluggable — adding one is a single module. |
| **Static detectors** | Typosquatting, npm install hooks, unpinned dependencies, GitHub Actions posture (unpinned actions, `write-all` token). Each ships with true-positive **and** true-negative fixtures. |
| **Enrichment** | OSV.dev known-vulnerability lookups, deps.dev transitive resolution, registry-backed dependency-confusion detection. Cached; degrades gracefully offline. |
| **LLM behavioral tier** | `--deep` fetches + safely extracts a package, triages suspicious files, and returns a structured `{verdict, confidence, behaviors[], explanation, remediation}` from the Anthropic API. Prompt-injection-resistant. |
| **Explainable findings** | No bare scores — every finding carries evidence, an explanation, and remediation. |
| **Detection-rule generation** | Validated **Sigma** (via pySigma), **KQL**, **Falco**, and **YARA**, generated from finding behaviors, MITRE ATT&CK-tagged, with honest false-positive notes. |
| **Policy-as-code** | `allow` / `deny` / `warn` rules in `sentryd.policy.yaml`, enforced at the CI gate. |
| **Outputs** | Rich terminal tables, JSON, GitHub-ready **SARIF**, a self-contained **HTML report**, and **CycloneDX / SPDX SBOMs**. |
| **Adoption** | A published **GitHub Action**, a **pre-commit hook**, a `--fail-on` CI gate, and `--notify` (Slack / webhook). |
| **Red-team surface** | A defanged malicious-package corpus, a precision/recall **benchmark**, and an **evasion suite** — `sentryd redteam`. |
| **Registry monitor** | `sentryd watch` scans the newest packages published to PyPI for suspicious behavior. |
| **Engineering** | Strict typing (`mypy --strict`), `ruff` lint + format, a `pytest` suite (unit / integration / corpus / opt-in live), and a self-scanning ("dogfooding") CI pipeline. |

---

## Architecture Overview

Sentryd is a layered pipeline. Each layer depends only on the ones below it; the
`core` package is the shared leaf that everyone imports.

```
                    ┌──────────────────────────────────────────────┐
                    │                     CLI                        │
                    │  scan · scan-package · ci · sbom · rules ·     │
                    │  watch · redteam                               │
                    └───────────────────────┬────────────────────────┘
                                            │
   ┌───────────┐    ┌───────────┐    ┌──────▼──────────────┐    ┌──────────────┐
   │  INGEST   │───▶│  ENRICH   │───▶│      ANALYSIS        │───▶│    OUTPUT     │
   │ npm/pypi/ │    │ OSV       │    │  static tier (always)│    │ table · json  │
   │ cargo     │    │ deps.dev  │    │  LLM tier (--deep)   │    │ SARIF · HTML  │
   │ + fetch   │    │ registry  │    │  correlate + policy  │    │ SBOM · rules  │
   └───────────┘    └───────────┘    └─────────────────────┘    └──────────────┘
                                            │
                       cross-cutting: SANDBOX (no-exec extract) · CACHE ·
                                CONFIG · LOGGING · PLUGIN REGISTRY
```

### Data flow

1. **Ingest** turns a project directory into a `DependencyGraph` (resolved
   versions from a lockfile when present). Static reads only — install hooks are
   never executed.
2. **Enrich** (network, optional) adds OSV known-vulnerability findings, expands
   the transitive graph via deps.dev when there's no lockfile, and checks
   dependency-confusion via registry existence.
3. **Static analysis** runs declarative detectors (data in `detectors/*.yaml`)
   against the graph. Deterministic and always on.
4. **LLM analysis** (`--deep`) runs only on flagged packages and only on the
   relevant slices: fetch → safe-extract → select suspicious files → model →
   structured verdict.
5. **Correlation** merges static + LLM signals, deduplicates, scores, and applies
   the **policy** (allow/deny/warn).
6. **Output** renders the result (table / JSON / SARIF / HTML / SBOM) and can
   generate detection rules from the behaviors.

### Design decisions

- **Detectors are data, not code.** A new check is a YAML definition plus a
  reusable evaluator — keeping contribution friction low and the engine clean.
- **Two-tier triage controls cost.** The expensive model only ever sees what the
  free tier flagged, and only the relevant slices of it.
- **Everything structured is a Pydantic model** (`core/models.py`) — the contract
  between subsystems. Human output uses Rich; machine output is byte-clean on
  stdout so it pipes cleanly.

---

## Installation

### Prerequisites

| Requirement | Notes |
|---|---|
| **Python 3.12+** | 3.12 and 3.13 are tested in CI. |
| **[uv](https://docs.astral.sh/uv/)** | The recommended installer/runner. It will provision a suitable Python automatically. |
| Network (optional) | Needed for enrichment (`OSV`, `deps.dev`), `--deep`, `scan-package`, and `watch`. Everything else works offline. |
| `ANTHROPIC_API_KEY` (optional) | Required only for the `--deep` LLM tier. Without it, Sentryd runs in static-only mode. |

### Supported operating systems

Linux, macOS, and Windows are all supported (pure-Python, no native build step).

### Install `uv`

**macOS / Linux:**

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

(macOS users can also `brew install uv`.)

**Windows (PowerShell):**

```powershell
powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
```

### Install Sentryd from source

```bash
git clone https://github.com/prakhar0x01/sentryd
cd sentryd
uv sync                 # creates .venv and installs everything
uv run sentryd --help   # verify
```

`uv run sentryd ...` runs the CLI inside the managed environment. To get a bare
`sentryd` command on your `PATH`, install the project as a tool:

```bash
uv tool install .
sentryd --help
```

> **Note:** Sentryd is not yet published to PyPI, so install from source as above.

---

## Quick Start

```bash
# 1. Scan a repository (static, offline-friendly)
uv run sentryd scan ./your-repo

# 2. Add deep behavioral analysis (needs an API key)
export ANTHROPIC_API_KEY=sk-ant-...
uv run sentryd scan ./your-repo --deep

# 3. Analyze a single published package
uv run sentryd scan-package express@4.18.2

# 4. Use it as a CI gate (exits non-zero on high+ findings, emits SARIF)
uv run sentryd ci ./your-repo --fail-on high > results.sarif

# 5. Generate blue-team detection rules from the last scan
uv run sentryd rules --from last-scan --format all --output ./rules
```

---

## Usage Guide

### Commands

| Command | Purpose |
|---|---|
| `sentryd scan <path>` | Scan a project: dependencies, lockfiles, and CI config. |
| `sentryd scan-package <spec>` | Fetch and analyze a single published package, e.g. `express@4.18.2`. |
| `sentryd ci <path>` | CI-gate mode: emit a machine artifact (SARIF by default) and exit non-zero on a policy/severity breach. |
| `sentryd sbom <path>` | Generate a CycloneDX or SPDX Software Bill of Materials. |
| `sentryd rules --from last-scan` | Emit validated Sigma/KQL/Falco/YARA from the last scan's findings. |
| `sentryd watch [pypi]` | Scan the newest packages published to a registry for suspicious behavior. |
| `sentryd redteam --suite all` | Run the corpus benchmark and the evasion suite. |
| `sentryd --version` | Print the version. |

Run any command with `--help` for its full options.

### Typical workflow: scanning a repository

```bash
# Static scan (fast, no network needed beyond OSV enrichment)
uv run sentryd scan ./my-app

# Fully offline (skip OSV / deps.dev / registry lookups)
uv run sentryd scan ./my-app --no-enrich

# Deep behavioral analysis on flagged packages
uv run sentryd scan ./my-app --deep --fail-on high

# Machine output for tooling
uv run sentryd scan ./my-app --output json   > scan.json
uv run sentryd scan ./my-app --output sarif  > scan.sarif
uv run sentryd scan ./my-app --output html   > report.html
```

### Advanced usage

```bash
# Enforce an organization policy (allow/deny/warn)
uv run sentryd scan ./my-app --policy sentryd.policy.yaml

# Notify a Slack / generic webhook with a scan summary
uv run sentryd scan ./my-app --notify "$SLACK_WEBHOOK_URL"

# Generate only Sigma rules into a directory
uv run sentryd rules --format sigma --output ./detections

# Monitor the 50 newest PyPI packages with the LLM tier
uv run sentryd watch pypi --limit 50 --deep
```

### In CI (GitHub Action)

Findings render natively in the GitHub **Security** tab via SARIF:

```yaml
# .github/workflows/supplychain.yml
name: supply-chain
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # required to upload SARIF to code scanning
jobs:
  sentryd:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: prakhar0x01/sentryd@v1
        with:
          path: .
          fail-on: high
```

### As a pre-commit hook

```yaml
# .pre-commit-config.yaml
repos:
  - repo: https://github.com/prakhar0x01/sentryd
    rev: v0.1.0
    hooks:
      - id: sentryd
```

---

## Configuration

Configuration is resolved from these sources, **later overrides earlier**:

1. Built-in defaults.
2. `sentryd.yaml` in the scanned directory.
3. `~/.config/sentryd/config.yaml` (user-level).
4. A file passed with `--config`.
5. Environment variables.
6. CLI flags.

### Config file (`sentryd.yaml`)

Copy [`sentryd.yaml.example`](./sentryd.yaml.example):

```yaml
api_key: ""              # prefer the ANTHROPIC_API_KEY env var
fail_on: high            # info | low | medium | high | critical
deep: false              # enable the LLM tier (auto-disabled without a key)
enrich: true             # OSV / deps.dev / registry lookups (false = offline)
ecosystems: [npm, pypi]
output: json             # json | sarif | html
cache_dir: ~/.cache/sentryd
log_level: warning       # debug | info | warning | error
# policy_file: sentryd.policy.yaml
```

### Environment variables

| Variable | Purpose |
|---|---|
| `ANTHROPIC_API_KEY` | API key for the `--deep` LLM tier. |
| `SENTRYD_FAIL_ON` | Minimum severity to fail on. |
| `SENTRYD_DEEP` | `true`/`false` — enable the LLM tier. |
| `SENTRYD_ENRICH` | `true`/`false` — enable network enrichment. |
| `SENTRYD_OUTPUT` | Default output format. |
| `SENTRYD_ECOSYSTEMS` | Comma-separated ecosystems, e.g. `npm,pypi`. |
| `SENTRYD_CACHE_DIR` | Cache directory. |
| `SENTRYD_LOG_LEVEL` | Logging level. |
| `LOG_FORMAT` | Set to `json` for structured logs in CI. |

### Key flags

| Flag | Commands | Default | Meaning |
|---|---|---|---|
| `--deep` | `scan`, `scan-package`, `watch` | off | Enable the LLM behavioral tier. |
| `--fail-on` | `scan`, `ci` | `high` | Minimum severity that sets a non-zero exit. |
| `--output` | `scan`, `scan-package`, `ci` | table / sarif | `json` \| `sarif` \| `html`. |
| `--no-enrich` | `scan` | off | Skip network enrichment (fully offline). |
| `--policy` | `scan`, `ci` | none | Path to a `sentryd.policy.yaml`. |
| `--notify` | `scan`, `ci` | none | Webhook/Slack URL to POST a summary. |
| `--format` | `sbom`, `rules` | — | SBOM / rule format selector. |

### Policy-as-code (`sentryd.policy.yaml`)

```yaml
version: "1"
rules:
  - action: deny           # fail the build on this finding, any severity
    rule_id: typosquat-popular
    reason: "No typosquats permitted in production builds"
  - action: warn           # report but never fail
    severity_min: medium
    reason: "Surface medium+ findings for review"
  - action: allow          # suppress an approved exception
    package_name: internal-auth-sdk
    reason: "Approved internal package"
```

Rules are evaluated top to bottom; the first match wins.

---

## Examples

### 1. Typosquat detection

**Input** — a `package.json` depending on `loadsh` (a typosquat of `lodash`).

**Command:**

```bash
uv run sentryd scan ./my-app
```

**Output:**

```
╭──────────────── Sentryd ─────────────────╮
│ Scanning ./my-app...                      │
╰──────────────────────────────────────────╯
                                    Findings
┏━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Severity ┃ Conf.  ┃ Rule              ┃ Package      ┃ Explanation           ┃
┡━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━┩
│ high     │ medium │ typosquat-popular │ loadsh@1.0.0 │ Dependency 'loadsh'   │
│          │        │                   │              │ is within edit        │
│          │        │                   │              │ distance 1 of the     │
│          │        │                   │              │ popular package       │
│          │        │                   │              │ 'lodash'.             │
└──────────┴────────┴───────────────────┴──────────────┴───────────────────────┘
1 findings in 1 package(s) · static only · 0.003s
```

### 2. JSON output for tooling

**Command:**

```bash
uv run sentryd scan ./my-app --output json
```

**Output (trimmed):**

```json
{
  "scanned_path": "./my-app",
  "packages_scanned": 1,
  "llm_tier_used": false,
  "findings": [
    { "rule_id": "npm-install-hook", "severity": "medium", "package": "my-app@0.0.1" },
    { "rule_id": "unpinned-dependency", "severity": "low", "package": "left-pad@^1.3.0" }
  ]
}
```

### 3. Generate detection rules

**Command:**

```bash
uv run sentryd scan ./my-app          # produces the last scan
uv run sentryd rules --from last-scan --format sigma
```

**Output (a generated, pySigma-valid rule):**

```yaml
title: Package manager install hook spawns a child process
id: 3c2303a6-460d-49bb-8b02-5f2f5b2d5762
status: experimental
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    ParentImage|endswith: ['/npm', '/yarn', '/pnpm', '/pip', '/node']
    CommandLine|contains: ['postinstall', 'preinstall', 'sh -c', 'curl', 'wget']
  condition: selection
level: medium
tags:
  - attack.t1195.002
falsepositives:
  - Native modules with legitimate build steps (node-gyp, prebuild)
```

### 4. Red-team benchmark + evasion suite

**Command:**

```bash
uv run sentryd redteam --suite all
```

**Output:**

```
                         Corpus benchmark (static tier)
┏━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┓
┃ Entry                ┃ Expected  ┃ Detected ┃ Outcome ┃ Detectors            ┃
┡━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━┩
│ ci-poisoned-pipeline │ malicious │ yes      │ TP      │ gha-broad-permissio… │
│ npm-clean-lib        │ benign    │ no       │ TN      │ -                    │
│ npm-install-stealer  │ malicious │ yes      │ TP      │ npm-install-hook     │
│ npm-scoped-private   │ benign    │ no       │ TN      │ -                    │
│ npm-typosquat-loadsh │ malicious │ yes      │ TP      │ typosquat-popular    │
└──────────────────────┴───────────┴──────────┴─────────┴──────────────────────┘
precision=1.00  recall=1.00  f1=1.00  (tp=3 fp=0 fn=0 tn=2)

                         Evasion suite (vs static tier)
   ... baseline / preinstall-hook / prepare-hook / external-file /
       obfuscated-command → caught ;  runtime-only → BYPASS
1/6 variant(s) bypassed the static tier — each is a documented gap handled by the LLM tier.
```

### 5. Deep behavioral analysis of a package

**Command:**

```bash
export ANTHROPIC_API_KEY=sk-ant-...
uv run sentryd scan-package some-suspicious-pkg@1.0.0 --deep --output json
```

**Output (shape):**

```json
{
  "findings": [{
    "rule_id": "llm-behavioral",
    "name": "LLM behavioral verdict: malicious",
    "severity": "critical",
    "llm_verdict": {
      "verdict": "malicious",
      "confidence": 0.95,
      "self_propagation": false,
      "behaviors": [{
        "behavior": "credential-exfiltration",
        "evidence": "postinstall reads ~/.npmrc and POSTs it to http://<ip>/c",
        "location": "scripts/postinstall.js:12-19"
      }],
      "explanation": "The install hook reads the npm auth token and sends it to a remote host.",
      "remediation": "Do not install this package; rotate any exposed npm tokens."
    }
  }]
}
```

---

## How It Works

A guided walkthrough of a first scan.

1. **You run a scan.**

   ```bash
   uv run sentryd scan ./my-app --fail-on high
   ```

2. **Sentryd detects the ecosystem and builds the dependency graph.** It finds
   `package.json` (and a lockfile if present) and resolves the exact, transitive
   set of packages — reading bytes only, never executing anything.

3. **Enrichment runs (if online).** Each exact-versioned package is checked against
   OSV.dev for known vulnerabilities; direct dependencies are checked for
   dependency-confusion (a name not claimable on the public registry). You'll see a
   `Scanning ./my-app...` panel while this happens.

4. **The static tier evaluates every detector.** Typosquats, install hooks,
   unpinned dependencies, and CI-posture issues are surfaced as findings — each
   with evidence and a remediation.

5. **(Optional) The deep tier analyzes flagged packages.** With `--deep` and an API
   key, Sentryd fetches each flagged package, safely extracts it, selects only the
   suspicious files, and asks the model for a structured behavioral verdict.

6. **You see the result** as a severity-colored table (worst first), and a summary
   line like `2 findings in 37 package(s) · static only · 0.4s`.

7. **The gate decides the exit code.** If any finding is at or above `--fail-on`
   (or a policy `deny` matched), Sentryd exits non-zero — failing your CI.

8. **You proceed.** Generate detection rules for the SOC
   (`sentryd rules --from last-scan`), open the SARIF in GitHub's Security tab, or
   add an `allow` policy rule for a reviewed false positive.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `LLM tier: no API key set, skipping.` | `--deep` used without `ANTHROPIC_API_KEY`. | `export ANTHROPIC_API_KEY=sk-ant-...`, or drop `--deep`. |
| Scan hangs or is slow | Network enrichment (OSV/deps.dev) on a large graph or slow link. | Add `--no-enrich` for a fast offline scan. |
| `Invalid value for 'PATH': ... does not exist` | The scanned path is wrong. | Pass a path that exists; for a single package use `scan-package`. |
| `sentryd rules` says "No previous scan found" | No scan has been run yet (rules read the last scan). | Run `sentryd scan <path>` first. |
| `watch npm ...` rejected | Only PyPI has a supported newest-packages feed today. | Use `sentryd watch pypi`. |
| Findings on your own repo's CI | Sentryd flags unpinned GitHub Actions / `write-all` tokens. | Pin actions to a commit SHA and scope `permissions:`, or add an `allow`/`warn` policy rule. |
| No SARIF in the Security tab | Missing `security-events: write` permission. | Add it to the workflow `permissions:` block. |

To debug, raise the log level:

```bash
SENTRYD_LOG_LEVEL=debug uv run sentryd scan ./my-app      # human logs on stderr
LOG_FORMAT=json SENTRYD_LOG_LEVEL=info uv run sentryd scan ./my-app   # structured
```

---

## FAQ

**Does Sentryd execute the packages it scans?**
No. Never. Analysis is fully static — it fetches tarballs, extracts them with a
hardened no-execution extractor, and reads bytes. Install hooks, `setup.py`, and
the like are never run. This is what makes it safe to point at malicious packages.

**Do I need an API key?**
Only for the `--deep` LLM tier. Everything else — static detectors, OSV
enrichment, SARIF/SBOM, detection rules — works without one.

**What does the deep tier cost?**
A clean repo costs ~$0 because nothing reaches the model. Only packages the static
tier flagged are analyzed, and only the relevant sliced regions are sent. Verdicts
are cached, so re-scanning the same version is free.

**Which ecosystems are supported?**
npm, PyPI, and Cargo today. The plugin architecture makes adding Go, Maven, or
RubyGems a single module.

**Is it accurate?**
The static tier is benchmarked against a defanged malicious-package corpus
(`sentryd redteam --suite benchmark`) and ships with both true-positive and
true-negative fixtures for every detector. False positives are treated as worse
than misses.

**Can I run it fully offline?**
Yes: `sentryd scan <path> --no-enrich` skips all network calls.

**Why is my own repository flagged?**
If your CI workflow uses unpinned actions or a `write-all` token, Sentryd reports
it — that's a real posture finding. Pin to a SHA, scope permissions, or allow it
via policy.

---

## Development

```bash
git clone https://github.com/prakhar0x01/sentryd
cd sentryd
uv sync
```

### Quality gates (run before every commit)

```bash
uv run ruff check .            # lint
uv run ruff format --check .   # formatting
uv run mypy src/               # strict type checking
uv run pytest -q               # full test suite
```

Or all at once:

```bash
uv run ruff check . && uv run ruff format . && uv run mypy src/ && uv run pytest -q
```

### Test suites

```bash
uv run pytest -q              # everything (live tests auto-skip)
uv run pytest -m corpus       # malicious-package zoo regression
RUN_LIVE=1 uv run pytest -m live   # opt-in tests that hit the real Anthropic API (cost money)
```

The suite has 32 test modules covering unit, integration, end-to-end (via Typer's
`CliRunner`), and corpus regression tests. Network code is mocked with
`pytest-httpx`; the LLM analyzer is tested with an injected fake client.

### Debugging

- `SENTRYD_LOG_LEVEL=debug` surfaces pipeline logs on stderr.
- `LOG_FORMAT=json` emits structured logs for machine consumption.
- Machine output (`--output json|sarif`) is byte-clean on stdout; status/logs go to
  stderr, so `sentryd ci . | jq` works.

See [CONTRIBUTING.md](./CONTRIBUTING.md) for the full contribution guide, including
how to add a detector.

---

## Project Structure

```
sentryd/
├── src/sentryd/
│   ├── cli.py              # Typer entrypoint and command wiring (composition root)
│   ├── core/               # models, config, cache, logging, console, plugin registry
│   ├── ingest/             # npm / pypi / cargo parsers + tarball fetch
│   ├── enrich/             # OSV, deps.dev, registry metadata clients
│   ├── analysis/
│   │   ├── static/         # detector engine + evaluators (typosquat, install-hook, …)
│   │   ├── llm/            # triage, file selection, prompts, analyzer, deep orchestration
│   │   ├── correlate.py    # merge + dedupe + score findings
│   │   └── policy.py       # allow/deny/warn evaluation
│   ├── rules/              # Sigma/KQL/Falco/YARA generation + validation
│   ├── output/             # sarif, html, sbom, json, notifiers
│   ├── monitor/            # registry feed watcher (`watch`)
│   ├── redteam/            # corpus loader, benchmark, evasion suite
│   └── sandbox/            # hardened, no-execution archive extraction
├── detectors/              # declarative detector definitions (YAML)
├── rule_templates/         # Sigma/KQL/Falco/YARA Jinja templates
├── corpus/                 # defanged malicious-package zoo + manifests
├── tests/                  # pytest suite + fixtures
├── docs/                   # MkDocs documentation site
├── action.yml              # published GitHub Action
├── .pre-commit-hooks.yaml  # pre-commit hook provider
├── sentryd.yaml.example    # sample config
└── sentryd.policy.yaml.example
```

---

## Security Considerations

Sentryd is designed to be pointed at genuinely malicious code. Its safety
guarantees, threat model, and known limitations are documented in
[SECURITY.md](./SECURITY.md). In short:

- Untrusted code is **never executed**; extraction is hardened (path-traversal-,
  symlink-, and bomb-safe).
- The LLM tier treats package source as hostile input and reads its verdict from a
  structured field (prompt-injection-resistant).
- Network egress is allow-listed (registry / OSV / deps.dev / Anthropic), plus the
  explicit opt-in `--notify` webhook.
- Secrets are read from the environment and never logged.

To report a vulnerability, see [SECURITY.md](./SECURITY.md#reporting-a-vulnerability).

---

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](./CONTRIBUTING.md) for the
development setup, the quality bar, the non-negotiable safety rules, and how to add
a detector.

In brief: branch off `main`, use [Conventional Commits](https://www.conventionalcommits.org/),
keep all four quality gates green, and add both a true-positive and a true-negative
test for any new detection.

---

## Roadmap

Implemented and shipped: npm/PyPI/Cargo ingest, OSV/deps.dev/registry enrichment,
the static detector tier, the LLM deep tier, detection-rule generation,
policy-as-code, SARIF/SBOM/HTML output, the GitHub Action + pre-commit hook, the
red-team corpus/benchmark/evasion suite, and the PyPI registry monitor.

Planned:

- More ecosystems (Go modules, Maven, RubyGems) via the existing plugin pattern.
- npm registry monitoring (the replication firehose).
- Reachability analysis — confirm a risky code path is actually reached.
- Rule precision/recall scoring against the corpus.
- A PDF report and additional notifier sinks.

---

## License

Released under the [MIT License](./LICENSE).

## Credits

Created and maintained by **[prakhar0x01](https://github.com/prakhar0x01)**.
