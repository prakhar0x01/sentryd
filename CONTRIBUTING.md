# Contributing to Sentryd

Thanks for your interest in improving Sentryd! This document explains how to set
up a development environment, the quality bar every change must meet, and how to
get a change merged.

## Code of conduct

Be respectful and constructive. Assume good faith. Security is a collaborative
discipline.

## Getting set up

Sentryd uses [uv](https://docs.astral.sh/uv/) for dependency management.

```bash
git clone https://github.com/prakhar0x01/sentryd
cd sentryd
uv sync                 # install runtime + dev dependencies into .venv
uv run sentryd --help   # sanity check
```

You need **Python 3.12+**. `uv` will provision a suitable interpreter
automatically if you do not have one.

## The quality gates

Every change must pass all four gates before it can be merged. They run in CI on
every pull request, and you should run them locally first:

```bash
uv run ruff check .            # lint
uv run ruff format --check .   # formatting
uv run mypy src/               # strict type checking
uv run pytest -q               # unit + integration + corpus tests
```

A one-liner for convenience:

```bash
uv run ruff check . && uv run ruff format . && uv run mypy src/ && uv run pytest -q
```

## Non-negotiable safety rules

Sentryd analyzes potentially-malicious code, so a few rules are absolute. A change
that violates one of these will not be merged:

1. **Never execute untrusted package code.** No `npm install`, `pip install`,
   `setup.py`, `eval`, `exec`, or `subprocess` on fetched packages. Analysis is
   static: fetch, safely extract, read bytes, reason.
2. **Use the hardened extractor.** Never call raw `tarfile.extractall` /
   `zipfile.extractall` on untrusted archives — use `sentryd.sandbox.safe_extract`.
3. **Treat analyzed content as hostile input to the LLM.** Package source goes in
   the untrusted block; the verdict is read from a structured field.
4. **No secrets in code or logs.** API keys come from the environment. Never log
   package payloads or tokens.
5. **Network egress is allow-listed** — registry / OSV / deps.dev / Anthropic only.

## Coding standards

- **Type everything.** `mypy --strict` must pass. A new `# type: ignore` needs an
  inline comment explaining why.
- **Pydantic models** for all structured data; their schemas live in
  `src/sentryd/core/models.py`.
- **Async for I/O** (registry, LLM, tarball fetch); CPU-bound static analysis stays
  sync.
- **No bare `except:`.** Catch specific exceptions; never swallow
  security-relevant errors silently.
- **Rich for human output, Pydantic models for machine output.** Never `print()`
  from library code.

## Adding a detector

A static detector is *data*, not code. It is not complete until all five exist in
the same change:

1. A declarative definition in `detectors/<id>.yaml`.
2. Engine wiring — reuse an existing evaluator kind in
   `src/sentryd/analysis/static/evaluators/` if you can; only add a new kind if the
   check is genuinely new (a new kind needs its own unit test).
3. A **true-positive** fixture under `tests/fixtures/` that the detector fires on.
4. A **true-negative** fixture — a benign lookalike that must stay quiet. This is
   the part people skip and it is the most important: a noisy scanner gets
   uninstalled.
5. A severity + confidence rationale recorded in the definition's `rationale` field.

Keep **severity** (how bad if real) and **confidence** (how sure the static signal
alone is) distinct. A high-severity / low-confidence hit should set
`escalate_to_llm: true` rather than auto-failing a build.

## Git & pull-request workflow

- Branch off `main`: `git checkout -b feat/typosquat-cargo`.
- Use [Conventional Commits](https://www.conventionalcommits.org/):
  `feat(static): add cargo typosquat detector`, `fix(ingest): handle npm aliases`,
  `docs:`, `test:`, `refactor:`, `chore:`.
- One logical change per pull request. A new detector = definition + both fixtures
  + docs note, together.
- Ensure all four quality gates are green and add tests for new behavior (both the
  happy path and the failure path).
- Open a pull request against `main` with a clear description of *what* changed and
  *why*.

## Running the adversarial suite

If you touch detection logic, run the red-team harness to check you have not
regressed precision or opened a bypass:

```bash
uv run pytest -m corpus          # corpus regression
uv run sentryd redteam --suite all
```

When you find a bypass, the convention is to turn it into a fixture and a
hardening change in the same pull request.
