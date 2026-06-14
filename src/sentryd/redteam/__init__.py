"""Red team: the adversarial harness and research surface.

* ``corpus`` — load the defanged malicious-package zoo.
* ``benchmark`` — measure precision/recall of the static tier against the zoo.
* ``evasion`` — generate evasion variants and report which bypass the detectors,
  driving a documented bypass->harden loop.

This is the "I built the defender, then broke it as an attacker" story.
"""

from __future__ import annotations

from sentryd.redteam.benchmark import BenchmarkReport, run_benchmark
from sentryd.redteam.corpus import CorpusEntry, load_corpus
from sentryd.redteam.evasion import EvasionResult, run_evasion_suite

__all__ = [
    "BenchmarkReport",
    "CorpusEntry",
    "EvasionResult",
    "load_corpus",
    "run_benchmark",
    "run_evasion_suite",
]
