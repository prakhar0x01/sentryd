"""Static detector tests: each evaluator unit-tested, plus engine integration
against the real detector definitions with true-positive AND true-negative
fixtures (the negative fixtures are the whole game — see detector-authoring)."""

from __future__ import annotations

from pathlib import Path

from sentryd.analysis.static import StaticAnalysisEngine
from sentryd.analysis.static.evaluators.ci_posture import CiPostureEvaluator
from sentryd.analysis.static.evaluators.install_script import InstallScriptEvaluator
from sentryd.analysis.static.evaluators.manifest_shape import ManifestShapeEvaluator, is_loose
from sentryd.analysis.static.evaluators.name_distance import (
    NameDistanceEvaluator,
    nearest_popular,
    osa_distance,
)
from sentryd.core.models import Config, Dependency, DependencyGraph, Ecosystem, Package
from sentryd.ingest.npm import NpmIngest

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _npm_graph(*names_specs: tuple[str, str], lockfile: bool = False) -> DependencyGraph:
    deps = [
        Dependency(
            package=Package(name=n, version=v, ecosystem=Ecosystem.NPM),
            is_direct=True,
            is_dev=False,
            depth=1,
        )
        for n, v in names_specs
    ]
    return DependencyGraph(
        root_package=Package(name="root", version="1.0.0", ecosystem=Ecosystem.NPM),
        packages=deps,
        ecosystem=Ecosystem.NPM,
        lockfile_present=lockfile,
    )


_TYPOSQUAT_DEF = {
    "id": "typosquat-popular",
    "name": "Typosquat",
    "severity": "high",
    "confidence": "medium",
    "applies_to": ["npm", "pypi"],
    "signal": {"type": "name-distance", "params": {"max_edit_distance": 1, "min_name_length": 4}},
    "escalate_to_llm": True,
    "remediation": "x",
}

_INSTALL_DEF = {
    "id": "npm-install-hook",
    "name": "install hook",
    "severity": "medium",
    "confidence": "high",
    "applies_to": ["npm"],
    "signal": {"type": "install-script", "params": {}},
    "escalate_to_llm": True,
    "remediation": "x",
}

_UNPINNED_DEF = {
    "id": "unpinned-dependency",
    "name": "unpinned",
    "severity": "low",
    "confidence": "high",
    "applies_to": ["npm", "pypi"],
    "signal": {"type": "manifest-shape", "params": {"check": "version-pinning"}},
    "escalate_to_llm": False,
    "remediation": "x",
}

_UNPINNED_ACTION_DEF = {
    "id": "gha-unpinned-action",
    "name": "unpinned action",
    "severity": "medium",
    "confidence": "high",
    "applies_to": ["npm", "pypi"],
    "signal": {"type": "ci-posture", "params": {"check": "unpinned-action"}},
    "escalate_to_llm": False,
    "remediation": "x",
}

_BROAD_PERMS_DEF = {
    "id": "gha-broad-permissions",
    "name": "broad perms",
    "severity": "medium",
    "confidence": "high",
    "applies_to": ["npm", "pypi"],
    "signal": {"type": "ci-posture", "params": {"check": "broad-permissions"}},
    "escalate_to_llm": False,
    "remediation": "x",
}


# ---------------------------------------------------------------------------
# name-distance (typosquat)
# ---------------------------------------------------------------------------


def test_osa_distance_handles_transposition() -> None:
    assert osa_distance("lodash", "loadsh") == 1  # adjacent transposition
    assert osa_distance("requests", "reqeusts") == 1
    assert osa_distance("react", "react") == 0


def test_nearest_popular_finds_target() -> None:
    assert nearest_popular("loadsh", frozenset({"lodash", "express"}), 1) == "lodash"
    assert nearest_popular("totally-unrelated", frozenset({"lodash"}), 1) is None


def test_typosquat_fires_on_squat() -> None:
    findings = NameDistanceEvaluator().evaluate(
        _TYPOSQUAT_DEF, _npm_graph(("loadsh", "1.0.0")), Path()
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "typosquat-popular"
    assert findings[0].package.name == "loadsh"


def test_typosquat_quiet_on_exact_and_hard_negative() -> None:
    # exact popular name, the hard negative (preact ~ react), and a far name.
    graph = _npm_graph(("lodash", "1"), ("preact", "1"), ("express-rate-limit", "1"))
    assert NameDistanceEvaluator().evaluate(_TYPOSQUAT_DEF, graph, Path()) == []


def test_typosquat_skips_short_names() -> None:
    # 'ms' is short and close to many names; must not fire.
    assert NameDistanceEvaluator().evaluate(_TYPOSQUAT_DEF, _npm_graph(("ms", "2")), Path()) == []


# ---------------------------------------------------------------------------
# install-script
# ---------------------------------------------------------------------------


def test_install_hook_fires(fixtures_dir: Path) -> None:
    graph = NpmIngest().ingest(fixtures_dir / "npm-suspicious")
    findings = InstallScriptEvaluator().evaluate(
        _INSTALL_DEF, graph, fixtures_dir / "npm-suspicious"
    )
    assert any(f.rule_id == "npm-install-hook" for f in findings)
    assert any("postinstall" in (f.location or "") for f in findings)


def test_install_hook_quiet_on_clean(fixtures_dir: Path) -> None:
    graph = NpmIngest().ingest(fixtures_dir / "npm-clean")
    assert InstallScriptEvaluator().evaluate(_INSTALL_DEF, graph, fixtures_dir / "npm-clean") == []


# ---------------------------------------------------------------------------
# manifest-shape (pinning)
# ---------------------------------------------------------------------------


def test_is_loose_classification() -> None:
    assert is_loose("^4.18.2")
    assert is_loose("~1.0.0")
    assert is_loose(">=2.0")
    assert is_loose("*")
    assert is_loose("latest")
    assert is_loose("1.x")
    assert not is_loose("4.18.2")
    assert not is_loose("==2.31.0")


def test_unpinned_fires_without_lockfile() -> None:
    graph = _npm_graph(("express", "^4.18.2"), lockfile=False)
    findings = ManifestShapeEvaluator().evaluate(_UNPINNED_DEF, graph, Path())
    assert len(findings) == 1
    assert findings[0].rule_id == "unpinned-dependency"


def test_unpinned_quiet_with_lockfile() -> None:
    graph = _npm_graph(("express", "^4.18.2"), lockfile=True)
    assert ManifestShapeEvaluator().evaluate(_UNPINNED_DEF, graph, Path()) == []


def test_unpinned_quiet_when_pinned() -> None:
    graph = _npm_graph(("express", "4.18.2"), lockfile=False)
    assert ManifestShapeEvaluator().evaluate(_UNPINNED_DEF, graph, Path()) == []


# ---------------------------------------------------------------------------
# ci-posture
# ---------------------------------------------------------------------------


def test_ci_unpinned_action_fires(fixtures_dir: Path) -> None:
    graph = _npm_graph()
    findings = CiPostureEvaluator().evaluate(_UNPINNED_ACTION_DEF, graph, fixtures_dir / "gha-bad")
    assert len(findings) == 2  # checkout@v4 and setup-node@main
    assert all(f.rule_id == "gha-unpinned-action" for f in findings)


def test_ci_unpinned_action_quiet_on_sha(fixtures_dir: Path) -> None:
    graph = _npm_graph()
    assert (
        CiPostureEvaluator().evaluate(_UNPINNED_ACTION_DEF, graph, fixtures_dir / "gha-good") == []
    )


def test_ci_broad_permissions_fires(fixtures_dir: Path) -> None:
    graph = _npm_graph()
    findings = CiPostureEvaluator().evaluate(_BROAD_PERMS_DEF, graph, fixtures_dir / "gha-bad")
    assert len(findings) == 1
    assert findings[0].rule_id == "gha-broad-permissions"


def test_ci_broad_permissions_quiet_on_least_privilege(fixtures_dir: Path) -> None:
    graph = _npm_graph()
    assert CiPostureEvaluator().evaluate(_BROAD_PERMS_DEF, graph, fixtures_dir / "gha-good") == []


# ---------------------------------------------------------------------------
# Engine integration against the real detector definitions
# ---------------------------------------------------------------------------


def _engine(detectors_dir: Path, minimal_config: Config) -> StaticAnalysisEngine:
    return StaticAnalysisEngine(detectors_dir, minimal_config)


def test_engine_clean_fixture_has_zero_findings(
    detectors_dir: Path, fixtures_dir: Path, minimal_config: Config
) -> None:
    # The whole game: a benign repo with a lockfile must stay completely quiet.
    graph = NpmIngest().ingest(fixtures_dir / "npm-clean")
    findings = _engine(detectors_dir, minimal_config).analyze(graph, fixtures_dir / "npm-clean")
    assert findings == []


def test_engine_flags_typosquat(
    detectors_dir: Path, fixtures_dir: Path, minimal_config: Config
) -> None:
    graph = NpmIngest().ingest(fixtures_dir / "npm-typosquat")
    findings = _engine(detectors_dir, minimal_config).analyze(graph, fixtures_dir / "npm-typosquat")
    assert [f.rule_id for f in findings] == ["typosquat-popular"]


def test_engine_flags_install_hook(
    detectors_dir: Path, fixtures_dir: Path, minimal_config: Config
) -> None:
    graph = NpmIngest().ingest(fixtures_dir / "npm-suspicious")
    rule_ids = {
        f.rule_id
        for f in _engine(detectors_dir, minimal_config).analyze(
            graph, fixtures_dir / "npm-suspicious"
        )
    }
    assert "npm-install-hook" in rule_ids


def test_engine_flags_unpinned(
    detectors_dir: Path, fixtures_dir: Path, minimal_config: Config
) -> None:
    graph = NpmIngest().ingest(fixtures_dir / "npm-unpinned")
    rule_ids = {
        f.rule_id
        for f in _engine(detectors_dir, minimal_config).analyze(
            graph, fixtures_dir / "npm-unpinned"
        )
    }
    assert rule_ids == {"unpinned-dependency"}


def test_engine_flags_ci_posture(
    detectors_dir: Path, fixtures_dir: Path, minimal_config: Config
) -> None:
    graph = DependencyGraph(
        root_package=Package(name="repo", version="0.0.0", ecosystem=Ecosystem.NPM),
        packages=[],
        ecosystem=Ecosystem.NPM,
        lockfile_present=False,
    )
    rule_ids = {
        f.rule_id
        for f in _engine(detectors_dir, minimal_config).analyze(graph, fixtures_dir / "gha-bad")
    }
    assert {"gha-unpinned-action", "gha-broad-permissions"} <= rule_ids


def test_engine_quiet_on_good_ci(
    detectors_dir: Path, fixtures_dir: Path, minimal_config: Config
) -> None:
    graph = DependencyGraph(
        root_package=Package(name="repo", version="0.0.0", ecosystem=Ecosystem.NPM),
        packages=[],
        ecosystem=Ecosystem.NPM,
        lockfile_present=False,
    )
    assert _engine(detectors_dir, minimal_config).analyze(graph, fixtures_dir / "gha-good") == []
