# 🛡️ Sentryd

**AI-assisted software supply-chain defense.** Sentryd finds *malicious* packages
and pipeline compromise — not just known CVEs — explains every finding in plain
English, and hands your blue team the detection rules to catch the same attack in
production.

## Why

Most scanners answer *"do you depend on something with a known CVE?"* — a solved,
commodity problem. Sentryd answers the harder question:

> *"Could installing or building this repo get me compromised right now, by
> something with no CVE yet?"*

That means catching **malicious-by-design** code: install-time credential theft,
self-propagating worms (Shai-Hulud class), dependency confusion, typosquats, and
poisoned CI/CD pipelines.

## Two principles that make it trustworthy

- **Untrusted code is never executed.** Analysis is fully static — fetch, safely
  extract, read, reason. Safe to point at genuinely malicious packages.
- **The AI is fenced, not sprinkled.** A cheap deterministic static tier decides
  what the model sees, so a clean repo costs ~$0 and the model is hardened against
  prompt injection from hostile source.

## What makes it different

- Catches a **current threat class** (self-propagating worms), not just CVEs.
- **Explainable verdicts** — every finding says *why*, with the evidence quoted.
- **Speaks blue-team** — generates Sigma/KQL/Falco/YARA, MITRE ATT&CK-tagged, with
  honest false-positive notes.
- **Adversarially tested by its own author** — ships a red-team evasion suite and a
  documented bypass→harden loop.
- **Benchmarked** — precision/recall reported against a defanged malicious-package
  corpus (`sentryd redteam --suite benchmark`).
