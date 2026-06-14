"""Loader for the defanged malicious-package corpus (the "zoo").

Each entry is a directory with a ``manifest.yaml`` (see ``corpus/README.md``) plus
the defanged sample files. This reads the manifests into typed records the
benchmark harness scores against.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field

from sentryd.core.logging import get_logger

log = get_logger(__name__)


class CorpusExpectation(BaseModel):
    """What a corpus entry is expected to produce."""

    verdict: str = Field(description="Expected verdict: malicious | suspicious | benign.")
    detectors: list[str] = Field(default_factory=list, description="Static detector ids expected.")
    behaviors: list[str] = Field(
        default_factory=list, description="Behaviors the LLM should report."
    )


class CorpusEntry(BaseModel):
    """One defanged sample plus its expectations."""

    id: str = Field(description="Stable corpus entry id.")
    ecosystem: str = Field(description="Ecosystem of the sample.")
    description: str = Field(description="What the sample is.")
    defanged: bool = Field(description="Must be true for any committed sample.")
    path: Path = Field(description="Directory containing the sample files.")
    expected: CorpusExpectation = Field(description="Expected detection outcome.")

    @property
    def is_malicious(self) -> bool:
        return self.expected.verdict in ("malicious", "suspicious")


def load_corpus(corpus_dir: Path) -> list[CorpusEntry]:
    """Load every ``*/manifest.yaml`` under ``corpus_dir`` into entries."""

    entries: list[CorpusEntry] = []
    for manifest in sorted(corpus_dir.glob("*/manifest.yaml")):
        data: Any = yaml.safe_load(manifest.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            log.warning("corpus.bad_manifest", path=str(manifest))
            continue
        expected = data.get("expected", {}) or {}
        entries.append(
            CorpusEntry(
                id=str(data.get("id", manifest.parent.name)),
                ecosystem=str(data.get("ecosystem", "npm")),
                description=str(data.get("description", "")),
                defanged=bool(data.get("defanged", False)),
                path=manifest.parent,
                expected=CorpusExpectation(
                    verdict=str(expected.get("verdict", "benign")),
                    detectors=[str(d) for d in expected.get("detectors", []) or []],
                    behaviors=[str(b) for b in expected.get("behaviors", []) or []],
                ),
            )
        )
    log.debug("corpus.loaded", count=len(entries))
    return entries
