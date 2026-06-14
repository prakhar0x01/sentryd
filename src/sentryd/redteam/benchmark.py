"""Benchmark the static tier against the corpus and report precision/recall.

The research-grade move (detection-rule guide, and conference
material): run the scanner over the defanged zoo plus benign lookalikes and
report precision/recall/F1, so detection quality is measured, not asserted.

This benchmarks the **static tier only** (offline, deterministic) — source-level
malice that needs the LLM tier is measured separately (live). Honest numbers beat
flattering ones.
"""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, Field

from sentryd.analysis.static import StaticAnalysisEngine
from sentryd.core.logging import get_logger
from sentryd.core.models import Config, DependencyGraph, Ecosystem, Package, StaticFinding
from sentryd.ingest.npm import NpmIngest
from sentryd.redteam.corpus import CorpusEntry, load_corpus

log = get_logger(__name__)

_DETECTORS_DIR = Path(__file__).resolve().parents[3] / "detectors"


class EntryResult(BaseModel):
    """Per-entry benchmark outcome."""

    id: str = Field(description="Corpus entry id.")
    expected_malicious: bool = Field(description="Whether the entry should be flagged.")
    detected: bool = Field(description="Whether the static tier produced any finding.")
    rule_ids: list[str] = Field(default_factory=list, description="Detector ids that fired.")

    @property
    def outcome(self) -> str:
        if self.expected_malicious and self.detected:
            return "TP"
        if self.expected_malicious and not self.detected:
            return "FN"
        if not self.expected_malicious and self.detected:
            return "FP"
        return "TN"


class BenchmarkReport(BaseModel):
    """Aggregate precision/recall/F1 over the corpus."""

    total: int = Field(description="Number of corpus entries scored.")
    tp: int = Field(description="True positives.")
    fp: int = Field(description="False positives.")
    fn: int = Field(description="False negatives.")
    tn: int = Field(description="True negatives.")
    precision: float = Field(description="TP / (TP + FP).")
    recall: float = Field(description="TP / (TP + FN).")
    f1: float = Field(description="Harmonic mean of precision and recall.")
    results: list[EntryResult] = Field(default_factory=list, description="Per-entry outcomes.")


def _scan_entry(entry: CorpusEntry, config: Config) -> list[StaticFinding]:
    path = entry.path
    if (path / "package.json").is_file():
        graph = NpmIngest().ingest(path)
    else:
        graph = DependencyGraph(
            root_package=Package(name=entry.id, version="0.0.0", ecosystem=Ecosystem.NPM),
            packages=[],
            ecosystem=Ecosystem.NPM,
            lockfile_present=False,
        )
    engine = StaticAnalysisEngine(_DETECTORS_DIR, config)
    return engine.analyze(graph, path)


def run_benchmark(corpus_dir: Path, config: Config) -> BenchmarkReport:
    """Scan every corpus entry with the static tier and aggregate the scores."""

    results: list[EntryResult] = []
    for entry in load_corpus(corpus_dir):
        findings = _scan_entry(entry, config)
        results.append(
            EntryResult(
                id=entry.id,
                expected_malicious=entry.is_malicious,
                detected=bool(findings),
                rule_ids=sorted({f.rule_id for f in findings}),
            )
        )

    tp = sum(r.outcome == "TP" for r in results)
    fp = sum(r.outcome == "FP" for r in results)
    fn = sum(r.outcome == "FN" for r in results)
    tn = sum(r.outcome == "TN" for r in results)
    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    log.info("benchmark.done", total=len(results), precision=precision, recall=recall, f1=f1)
    return BenchmarkReport(
        total=len(results),
        tp=tp,
        fp=fp,
        fn=fn,
        tn=tn,
        precision=precision,
        recall=recall,
        f1=f1,
        results=results,
    )
