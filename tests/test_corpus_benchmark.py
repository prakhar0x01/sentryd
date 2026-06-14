"""Corpus regression: the static tier's precision/recall must not drop.

Marked ``corpus`` so `uv run pytest -m corpus` runs the malicious-zoo benchmark.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sentryd.core.models import Config
from sentryd.redteam.benchmark import run_benchmark
from sentryd.redteam.corpus import load_corpus

_CORPUS = Path(__file__).parent.parent / "corpus"


@pytest.mark.corpus
def test_every_corpus_sample_is_defanged() -> None:
    entries = load_corpus(_CORPUS)
    assert entries, "corpus is empty"
    for entry in entries:
        assert entry.defanged is True, f"{entry.id} is not marked defanged"


@pytest.mark.corpus
def test_static_tier_precision_and_recall(minimal_config: Config) -> None:
    report = run_benchmark(_CORPUS, minimal_config)

    assert report.total >= 5
    assert report.fp == 0  # no benign lookalike is flagged
    assert report.precision == 1.0
    assert report.recall == 1.0  # the static tier catches every in-corpus malicious entry

    by_id = {r.id: r for r in report.results}
    assert "npm-install-hook" in by_id["npm-install-stealer"].rule_ids
    assert "typosquat-popular" in by_id["npm-typosquat-loadsh"].rule_ids
    assert {"gha-unpinned-action", "gha-broad-permissions"} <= set(
        by_id["ci-poisoned-pipeline"].rule_ids
    )
    assert not by_id["npm-clean-lib"].detected
    assert not by_id["npm-scoped-private"].detected
