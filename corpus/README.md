# Sentryd corpus

This directory holds the **defanged malicious-package samples** Sentryd's
regression tests run against (the "malicious-package zoo"). Every detector and
the LLM tier are benchmarked here for precision/recall so that changes can't
silently regress detection quality.

Tests that exercise the corpus are marked `@pytest.mark.corpus`:

```bash
uv run pytest -m corpus
```

## ⛔ Defanging requirements (non-negotiable)

A security tool must be safe to keep its own test data in a repo. Therefore:

1. **Never commit a live, runnable malicious sample.** Every payload must be
   **neutered** — the dangerous action replaced with an inert marker. For
   example, a credential-exfiltration `curl ... | sh` becomes
   `echo "[DEFANGED] would exfiltrate ~/.npmrc to <c2>"`.
2. **Never installable / never executable.** Samples must not be wired to run on
   `npm install` / `pip install` for real. Install hooks point at the inert
   marker only. Sentryd analyzes statically and never executes package code, but
   the *files themselves* must also be harmless if a human fat-fingers a command.
3. **Label clearly.** Every sample file that imitates malware carries a header
   comment: `// DEFANGED SAMPLE — inert. Do not run. See corpus/README.md`.
4. **No real secrets, no real C2.** Use obvious placeholders
   (`http://example.invalid/c2`, `TOKEN_PLACEHOLDER`). Never a real host or key.

If you cannot defang a technique while preserving the *signal* a detector keys
on, write a synthetic sample that reproduces the signal rather than copying real
malware.

## Adding a corpus entry

Each entry is a folder with a manifest describing the expected verdict:

```
corpus/
  <ecosystem>-<short-name>/
    manifest.yaml          # metadata + expected detection (see below)
    <package files...>     # the defanged sample tree
```

`manifest.yaml` shape:

```yaml
id: npm-cred-stealer-001
ecosystem: npm
description: "Defanged postinstall credential stealer (Shai-Hulud-like)."
defanged: true                 # MUST be true for anything committed here
expected:
  verdict: malicious           # malicious | suspicious | benign
  detectors:                   # static detector ids expected to fire
    - install-script-credential-access
  behaviors:                   # behaviors the LLM tier should report
    - credential-exfiltration
source: "Synthetic / based on public writeup <link>"
```

A benign **lookalike** (true-negative) entry uses `expected.verdict: benign` and
lists no detectors — these are as important as the positives: a noisy scanner
gets uninstalled.

## Benchmark & red-team (`sentryd redteam`)

The corpus is scored by the red-team harness:

```bash
uv run sentryd redteam --suite benchmark   # precision/recall/F1 of the static tier vs the zoo
uv run sentryd redteam --suite evasion      # generate evasion variants, report which bypass
uv run sentryd redteam --suite all
uv run pytest -m corpus                      # the regression subset (must not drop precision)
```

The benchmark measures the **static tier only** (offline, deterministic). Source-level
malice that needs the LLM tier (e.g. the `runtime-only` evasion variant) is a known,
documented gap — handled by `scan --deep`, measured live, not in this offline benchmark.

### Documented bypass → harden loop

1. **Bypass found:** the evasion suite's `prepare-hook` / `prepublishOnly` variants
   slipped past an install-hook detector that only watched `preinstall`/`install`/`postinstall`.
2. **Hardened:** `_LIFECYCLE_HOOKS` in `analysis/static/evaluators/install_script.py` now
   includes `prepare` and `prepublishOnly`; the variants are caught (see the evasion table).
3. **Remaining gap:** the `runtime-only` variant (no install hook) is intentionally left to
   the LLM tier — recorded here so the limit is honest, not hidden.
