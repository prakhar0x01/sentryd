# Usage

## Install & run

```bash
uv sync
uv run sentryd scan ./your-repo            # static scan
uv run sentryd scan ./your-repo --deep     # + LLM behavioral analysis (needs ANTHROPIC_API_KEY)
```

## Commands

| Command | What it does |
|---|---|
| `scan <path>` | Scan a project: deps, lockfiles, and CI config. `--deep`, `--output json\|sarif\|html`, `--fail-on`, `--policy`, `--notify`. |
| `scan-package <spec>` | Fetch + analyze a single published package, e.g. `express@4.18.2 --deep`. |
| `ci <path>` | CI-gate mode: emits SARIF and exits non-zero on policy breach. |
| `sbom <path>` | Generate a CycloneDX or SPDX SBOM (`--format`). |
| `rules --from last-scan` | Emit Sigma/KQL/Falco/YARA from the last scan's findings (`--format`, `--output`). |
| `redteam --suite all` | Run the corpus benchmark and the evasion suite. |
| `watch <registry>` | Registry feed watcher (daemon — planned). |

## In CI (GitHub Action)

```yaml
permissions:
  contents: read
  security-events: write   # to upload SARIF to code scanning
jobs:
  sentryd:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: prakhar0x01/sentryd@v1
        with: { path: ., fail-on: high }
```

## Policy-as-code

Drop a `sentryd.policy.yaml` and pass `--policy`:

```yaml
version: "1"
rules:
  - action: deny
    rule_id: typosquat-popular
    reason: "No typosquats permitted"
  - action: warn
    severity_min: medium
    reason: "Surface medium+ for review without failing"
  - action: allow
    package_name: internal-auth-sdk
    reason: "Approved internal package"
```

* `deny` fails the build on that finding regardless of severity.
* `warn` keeps the finding but never fails.
* `allow` suppresses an approved finding. First matching rule wins.

## Notifications

`--notify <url>` POSTs a scan summary to a Slack/generic webhook
(`{"text": ...}` payload).

## Degrades gracefully

No `ANTHROPIC_API_KEY` → static-only mode. No network → enrichment is skipped, never
crashes (`--no-enrich` forces offline).
