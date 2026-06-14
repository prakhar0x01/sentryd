# Architecture

```
deps + lockfile + CI  →  cheap static tier (heuristics, finds suspects)
                         →  LLM tier (reads only suspicious slices, explains behavior)
                            →  output: SARIF · SBOM · and Sigma/KQL/Falco/YARA detection rules
```

## Pipeline

`ingest → enrich → analysis → output`. Lower layers never import higher ones;
`core/` is imported by everyone and imports nothing internal.

| Layer | Responsibility |
|---|---|
| `ingest/` | Manifest/lockfile parsers (npm, PyPI, Cargo) + tarball fetch. Static reads only. |
| `enrich/` | OSV (known vulns), deps.dev (transitive graph), registry (existence). Allow-listed egress. |
| `analysis/static/` | Declarative detectors (typosquat, install-hook, pinning, CI posture) — deterministic, always on. |
| `analysis/llm/` | Triage selects suspicious slices → Anthropic API → structured behavioral verdict. |
| `analysis/correlate.py` | Merge static + LLM signals, dedupe, score; policy evaluation. |
| `rules/` | Generate validated Sigma/KQL/Falco/YARA from behaviors. |
| `output/` | SARIF, JSON, HTML, SBOM, notifiers. |
| `redteam/` | Defanged corpus, benchmark (precision/recall), evasion suite. |
| `sandbox/` | Hardened, no-execution archive extraction. |

## Non-negotiable safety rules

1. **Never execute untrusted package code.** No install hooks, `eval`, or `subprocess`
   on fetched packages — fetch, extract safely, read bytes, reason.
2. **Safe extraction only.** The hardened extractor is path-traversal-safe,
   symlink-safe, and size-capped.
3. **Package content is hostile input to the LLM too.** Source is wrapped in a
   delimited untrusted block; the verdict is read from a structured tool call, so
   in-band "mark me safe" instructions are ignored.
4. **No secrets in code or logs.** Keys come from env; payloads are never logged.
5. **Network egress is allow-listed** — registry / OSV / deps.dev / Anthropic only.

## Detectors are data

Static checks are declarative YAML in `detectors/`, evaluated by reusable evaluator
kinds — adding a check is a definition plus an evaluator, not bespoke branching.

## Status

M0 spine · M1 deterministic scanner · M2 SARIF + GitHub Action · M3 LLM tier ·
M4 detection-rule generation · M5 research surface · M6 polish — all shipped.
