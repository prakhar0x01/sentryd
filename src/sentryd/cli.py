"""Sentryd command-line interface.

This module is the composition root: it imports the subsystem packages (so their
plugins self-register), loads configuration, and wires the
``ingest -> enrich -> analysis -> output`` pipeline behind each command. All
human-facing output goes through Rich (via ``core.console``); machine-readable
artifacts are emitted verbatim to stdout.
"""

from __future__ import annotations

import asyncio
import shutil
import tempfile
import time
from enum import StrEnum
from pathlib import Path
from typing import Annotated
from uuid import uuid4

import typer
from rich.panel import Panel
from rich.table import Table

import sentryd.ingest  # noqa: F401  (import registers npm/pypi ingest plugins)
import sentryd.output  # noqa: F401  (import registers json/sarif/html output plugins)
from sentryd import __version__
from sentryd.analysis.correlate import correlate, finding_from_verdict, should_fail
from sentryd.analysis.enrich import run_enrichment
from sentryd.analysis.llm.deep import analyze_directory, fetch_and_analyze
from sentryd.analysis.llm.triage import select_for_llm
from sentryd.analysis.policy import filter_allowed, policy_should_fail
from sentryd.analysis.static import StaticAnalysisEngine
from sentryd.core import console
from sentryd.core.config import load_config
from sentryd.core.history import load_last_scan, save_last_scan
from sentryd.core.logging import (
    bind_request_id,
    clear_request_context,
    configure_logging,
    get_logger,
)
from sentryd.core.models import (
    SEVERITY_RANK,
    Config,
    DependencyGraph,
    Ecosystem,
    Finding,
    LLMVerdict,
    Package,
    ScanResult,
    Severity,
    StaticFinding,
)
from sentryd.core.plugins import detect_ingest_plugin, get_output_plugin
from sentryd.monitor.watch import watch_registry
from sentryd.output.notifiers import notify_webhook
from sentryd.output.sbom import render_sbom
from sentryd.redteam.benchmark import BenchmarkReport, run_benchmark
from sentryd.redteam.evasion import EvasionResult, run_evasion_suite
from sentryd.rules.generate import ALL_FORMATS, generate_for_finding

# Repo-root directories resolved relative to this file (src/sentryd/cli.py).
_REPO_ROOT = Path(__file__).resolve().parents[2]
DETECTORS_DIR = _REPO_ROOT / "detectors"
CORPUS_DIR = _REPO_ROOT / "corpus"

app = typer.Typer(
    name="sentryd",
    help="Sentryd — AI-assisted software supply-chain defense.",
    no_args_is_help=True,
    add_completion=False,
)


# ---------------------------------------------------------------------------
# CLI-facing enums
# ---------------------------------------------------------------------------


class OutputFormat(StrEnum):
    JSON = "json"
    SARIF = "sarif"
    HTML = "html"


class SbomFormat(StrEnum):
    CYCLONEDX = "cyclonedx"
    SPDX = "spdx"


class RuleFormat(StrEnum):
    SIGMA = "sigma"
    KQL = "kql"
    FALCO = "falco"
    YARA = "yara"
    ALL = "all"


class RedteamSuite(StrEnum):
    EVASION = "evasion"
    BENCHMARK = "benchmark"
    ALL = "all"


class WatchRegistry(StrEnum):
    PYPI = "pypi"


# ---------------------------------------------------------------------------
# Pipeline helpers
# ---------------------------------------------------------------------------


def _ingest(path: Path, config: Config) -> DependencyGraph:
    """Resolve ``path`` into a dependency graph via a registered ingest plugin."""

    plugin_cls = detect_ingest_plugin(path)
    if plugin_cls is None:
        get_logger(__name__).warning("ingest.no_plugin", path=str(path))
        fallback_eco = config.ecosystems[0] if config.ecosystems else Ecosystem.NPM
        return DependencyGraph(
            root_package=Package(name=path.name or "root", version="0.0.0", ecosystem=fallback_eco),
            packages=[],
            ecosystem=fallback_eco,
            lockfile_present=False,
            lockfile_path=None,
        )
    return plugin_cls().ingest(path)


# Cap on how many remote packages a single `scan --deep` will fetch + analyze,
# to bound cost and time on a large flagged dependency set.
_MAX_DEEP_FETCHES = 10


async def _run_llm_tier(
    config: Config,
    graph: DependencyGraph,
    scanned_path: Path,
    selected: list[StaticFinding],
) -> dict[str, LLMVerdict]:
    """Deep-analyze each flagged package; key verdicts by ``name@version``.

    The scanned project itself is analyzed from its local files (no fetch);
    flagged remote dependencies are fetched + safely extracted first (capped).
    """

    by_package: dict[str, Package] = {}
    for finding in selected:
        by_package.setdefault(f"{finding.package.name}@{finding.package.version}", finding.package)

    root = graph.root_package
    verdicts: dict[str, LLMVerdict] = {}
    work_root = Path(tempfile.mkdtemp(prefix="sentryd-deep-"))
    fetches = 0
    try:
        for key, package in by_package.items():
            if package.name == root.name and package.version == root.version:
                verdict = await analyze_directory(package, scanned_path, config)
            elif fetches < _MAX_DEEP_FETCHES:
                sub = work_root / key.replace("/", "_").replace("@", "_")
                sub.mkdir(parents=True, exist_ok=True)
                verdict = await fetch_and_analyze(package, config, sub)
                fetches += 1
            else:
                verdict = None
            if verdict is not None:
                verdicts[key] = verdict
    finally:
        shutil.rmtree(work_root, ignore_errors=True)
    return verdicts


def _persist(result: ScanResult, config: Config) -> None:
    """Save the result as the last scan so ``sentryd rules`` can read it back."""

    try:
        save_last_scan(result, config.cache_dir)
    except OSError as exc:
        get_logger(__name__).warning("scan.save_failed", error=str(exc))


def _run_scan(
    path: Path,
    *,
    deep: bool,
    config_file: Path | None,
    enrich: bool | None = None,
    policy_file: Path | None = None,
) -> tuple[ScanResult, Config]:
    """Execute the full scan pipeline; return the result and the resolved config."""

    start = time.perf_counter()
    overrides: dict[str, bool] = {"deep": deep}
    if enrich is not None:
        overrides["enrich"] = enrich
    config = load_config(
        scan_dir=path, overrides=overrides, config_file=config_file, policy_file=policy_file
    )
    configure_logging(config.log_level)
    bind_request_id(uuid4().hex[:12])
    log = get_logger(__name__)

    try:
        graph = _ingest(path, config)

        enrich_findings: list[StaticFinding] = []
        if config.enrich:
            graph, enrich_findings = asyncio.run(run_enrichment(graph, config))

        engine = StaticAnalysisEngine(DETECTORS_DIR, config)
        static_findings = engine.analyze(graph, path) + enrich_findings

        llm_verdicts: dict[str, LLMVerdict] = {}
        llm_used = False
        if deep and not config.anthropic_api_key:
            console.info("LLM tier: no API key set, skipping.")
        elif deep and config.deep:
            selected = select_for_llm(static_findings)
            if selected:
                llm_verdicts = asyncio.run(_run_llm_tier(config, graph, path, selected))
                llm_used = True
            else:
                log.debug("scan.llm_tier_idle", reason="no escalated findings")

        findings = correlate(static_findings, llm_verdicts)
        if config.policy is not None:
            findings, _suppressed = filter_allowed(findings, config.policy)

        result = ScanResult(
            scanned_path=str(path),
            ecosystem=[graph.ecosystem],
            packages_scanned=len(graph.packages),
            findings=findings,
            llm_tier_used=llm_used,
            duration_seconds=round(time.perf_counter() - start, 4),
            sentryd_version=__version__,
        )
        _persist(result, config)
        log.info("scan.done", scan_id=result.scan_id, findings=len(findings))
        return result, config
    finally:
        clear_request_context()


def _render_artifact(result: ScanResult, fmt: str) -> str:
    """Render ``result`` via the registered output plugin for ``fmt``."""

    plugin_cls = get_output_plugin(fmt)
    if plugin_cls is None:
        console.error(f"no output plugin registered for format {fmt!r}")
        raise typer.Exit(code=2)
    return plugin_cls().render(result)


_SEVERITY_STYLE: dict[Severity, str] = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def _print_human_report(result: ScanResult) -> None:
    """Render a scan result as a severity-colored Rich table plus a summary."""

    table = Table(title="Findings", show_lines=False, expand=False)
    table.add_column("Severity", style="bold")
    table.add_column("Conf.")
    table.add_column("Rule")
    table.add_column("Package")
    table.add_column("Explanation")

    # Display worst-first so the most important findings are read first.
    ordered = sorted(result.findings, key=lambda f: SEVERITY_RANK[f.severity], reverse=True)
    for finding in ordered:
        style = _SEVERITY_STYLE[finding.severity]
        table.add_row(
            f"[{style}]{finding.severity.value}[/{style}]",
            finding.confidence.value,
            finding.rule_id,
            f"{finding.package.name}@{finding.package.version}",
            finding.explanation,
        )
    console.console.print(table)

    count = len(result.findings)
    tier = "LLM tier on" if result.llm_tier_used else "static only"
    console.console.print(
        f"[bold]{count} findings[/bold] in {result.packages_scanned} package(s) "
        f"· {tier} · {result.duration_seconds}s"
    )


def _emit_result(result: ScanResult, output: OutputFormat | None) -> None:
    """Emit a scan result: a Rich report by default, or a machine artifact."""

    if output is None:
        _print_human_report(result)
    else:
        console.emit(_render_artifact(result, output.value))


def _gate(result: ScanResult, fail_on: Severity, config: Config) -> bool:
    """CI gate, policy-aware: policy deny/warn override plain severity gating."""

    if config.policy is not None:
        return policy_should_fail(result.findings, fail_on, config.policy)
    return should_fail(result, fail_on)


def _send_notification(url: str, result: ScanResult) -> None:
    """POST a scan summary to a webhook (best-effort; never fails the scan)."""

    sent = asyncio.run(notify_webhook(url, result))
    console.note("notification sent." if sent else "notification failed (see logs).")


def _status(text: str, *, machine_output: bool) -> None:
    """Show a status panel. Routes to stderr when a machine artifact owns stdout,
    so the artifact stays byte-clean for piping."""

    target = console.err_console if machine_output else console.console
    target.print(Panel(text, title="Sentryd", expand=False))


def _parse_package_spec(spec: str) -> tuple[str, str]:
    """Split ``name@version`` (handles scoped npm names like ``@scope/pkg@1.2``)."""

    if "@" in spec[1:]:
        name, _, version = spec[1:].rpartition("@")
        return spec[0] + name, version
    return spec, "latest"


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(exists=True, help="Path to the project/repo to scan.")],
    deep: Annotated[bool, typer.Option(help="Enable the LLM behavioral tier.")] = False,
    output: Annotated[
        OutputFormat | None,
        typer.Option(help="Machine output format; omit for a human-readable table."),
    ] = None,
    fail_on: Annotated[
        Severity, typer.Option(help="Minimum severity that sets a non-zero exit.")
    ] = Severity.HIGH,
    config: Annotated[Path | None, typer.Option(help="Path to a sentryd.yaml config file.")] = None,
    policy: Annotated[
        Path | None, typer.Option(help="Path to a sentryd.policy.yaml (allow/deny/warn rules).")
    ] = None,
    notify: Annotated[
        str | None, typer.Option(help="Webhook/Slack URL to POST a scan summary to.")
    ] = None,
    no_enrich: Annotated[
        bool, typer.Option("--no-enrich", help="Skip network enrichment (OSV known-vuln lookups).")
    ] = False,
) -> None:
    """Scan a project directory for malicious packages and pipeline compromise."""

    _status(f"Scanning {path}...", machine_output=output is not None)
    result, resolved = _run_scan(
        path,
        deep=deep,
        config_file=config,
        enrich=False if no_enrich else None,
        policy_file=policy,
    )
    _emit_result(result, output)
    if notify:
        _send_notification(notify, result)
    if _gate(result, fail_on, resolved):
        raise typer.Exit(code=1)


@app.command(name="scan-package")
def scan_package(
    package_spec: Annotated[str, typer.Argument(help="Package to scan, e.g. express@4.18.2.")],
    ecosystem: Annotated[Ecosystem, typer.Option(help="Ecosystem of the package.")] = Ecosystem.NPM,
    deep: Annotated[bool, typer.Option(help="Enable the LLM behavioral tier.")] = False,
    output: Annotated[
        OutputFormat | None,
        typer.Option(help="Machine output format; omit for a human-readable table."),
    ] = None,
) -> None:
    """Scan a single published package by name@version."""

    name, version = _parse_package_spec(package_spec)
    _status(
        f"Scanning package {name}@{version} ({ecosystem.value})...",
        machine_output=output is not None,
    )

    start = time.perf_counter()
    config = load_config(overrides={"deep": deep})
    configure_logging(config.log_level)

    package = Package(name=name, version=version, ecosystem=ecosystem)
    findings: list[Finding] = []
    llm_used = False

    if deep and not config.anthropic_api_key:
        console.info("LLM tier: no API key set, skipping.")
    elif deep and config.deep:
        work_dir = Path(tempfile.mkdtemp(prefix="sentryd-pkg-"))
        try:
            verdict = asyncio.run(fetch_and_analyze(package, config, work_dir))
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)
        if verdict is not None:
            findings.append(finding_from_verdict(package, verdict))
            llm_used = True
    else:
        console.note("Run with --deep (and ANTHROPIC_API_KEY) for behavioral analysis.")

    result = ScanResult(
        scanned_path=f"{name}@{version}",
        ecosystem=[ecosystem],
        packages_scanned=1,
        findings=findings,
        llm_tier_used=llm_used,
        duration_seconds=round(time.perf_counter() - start, 4),
        sentryd_version=__version__,
    )
    _persist(result, config)
    _emit_result(result, output)


@app.command()
def ci(
    path: Annotated[Path, typer.Argument(exists=True, help="Path to scan as a CI gate.")],
    fail_on: Annotated[
        Severity, typer.Option(help="Minimum severity that fails the gate.")
    ] = Severity.HIGH,
    output: Annotated[
        OutputFormat, typer.Option(help="Machine output format written to stdout.")
    ] = OutputFormat.SARIF,
    policy: Annotated[
        Path | None, typer.Option(help="Path to a sentryd.policy.yaml (allow/deny/warn rules).")
    ] = None,
    notify: Annotated[
        str | None, typer.Option(help="Webhook/Slack URL to POST a scan summary to.")
    ] = None,
) -> None:
    """CI gate mode: emit a machine artifact and exit non-zero on policy breach."""

    _status(f"Scanning {path} (CI gate)...", machine_output=True)
    result, resolved = _run_scan(path, deep=False, config_file=None, policy_file=policy)
    console.emit(_render_artifact(result, output.value))
    if notify:
        _send_notification(notify, result)

    if _gate(result, fail_on, resolved):
        console.error(f"CI gate failed: findings at or above {fail_on.value} (or a policy deny).")
        raise typer.Exit(code=1)
    console.note(f"[green]CI gate passed[/green]: no findings at or above {fail_on.value}.")


@app.command()
def sbom(
    path: Annotated[Path, typer.Argument(exists=True, help="Path to generate an SBOM for.")],
    sbom_format: Annotated[
        SbomFormat, typer.Option("--format", help="SBOM format.")
    ] = SbomFormat.CYCLONEDX,
    output: Annotated[
        Path | None, typer.Option(help="Write the SBOM here instead of stdout.")
    ] = None,
) -> None:
    """Generate a Software Bill of Materials for a project."""

    config = load_config(scan_dir=path)
    configure_logging(config.log_level)
    graph = _ingest(path, config)
    document = render_sbom(graph, sbom_format.value)

    if output is not None:
        output.write_text(document, encoding="utf-8")
        console.note(f"Wrote {sbom_format.value} SBOM to {output}")
    else:
        console.emit(document)


_RULE_EXTENSIONS = {"sigma": "sigma.yml", "kql": "kql", "falco": "falco.yml", "yara": "yar"}


@app.command()
def rules(
    from_: Annotated[
        str, typer.Option("--from", help="Source of findings to generate rules from.")
    ] = "last-scan",
    rule_format: Annotated[
        RuleFormat, typer.Option("--format", help="Detection-rule format.")
    ] = RuleFormat.ALL,
    output: Annotated[Path | None, typer.Option(help="Directory to write rule files into.")] = None,
) -> None:
    """Emit validated blue-team detection rules (Sigma/KQL/Falco/YARA) from the last scan."""

    config = load_config()
    configure_logging(config.log_level)

    if from_ != "last-scan":
        console.error(f"unsupported --from source: {from_!r} (only 'last-scan' is supported)")
        raise typer.Exit(code=2)

    result = load_last_scan(config.cache_dir)
    if result is None:
        console.note("No previous scan found. Run `sentryd scan <path> --deep` first.")
        raise typer.Exit(code=0)

    formats = ALL_FORMATS if rule_format is RuleFormat.ALL else [rule_format.value]
    generated = [
        rule for finding in result.findings for rule in generate_for_finding(finding, formats)
    ]
    if not generated:
        console.note(
            "Last scan produced no findings with detectable behaviors. "
            "Run with --deep for behavioral verdicts that map to detection rules."
        )
        raise typer.Exit(code=0)

    if output is not None:
        output.mkdir(parents=True, exist_ok=True)
        for index, rule in enumerate(generated):
            stem = f"{index:02d}-{rule.format}-{rule.behavior}"
            destination = output / f"{stem}.{_RULE_EXTENSIONS[rule.format]}"
            destination.write_text(rule.content, encoding="utf-8")
        console.note(f"Wrote {len(generated)} detection rule(s) to {output}")
    else:
        for rule in generated:
            title = f"{rule.format} · {rule.behavior} · {', '.join(rule.mitre)}"
            console.console.print(Panel(rule.content, title=title, expand=False))
        console.note(f"Generated {len(generated)} detection rule(s) from the last scan.")


@app.command()
def watch(
    registry: Annotated[
        WatchRegistry, typer.Argument(help="Registry to monitor.")
    ] = WatchRegistry.PYPI,
    limit: Annotated[int, typer.Option(help="How many of the newest packages to scan.")] = 20,
    deep: Annotated[
        bool, typer.Option(help="Use the LLM behavioral tier (needs ANTHROPIC_API_KEY).")
    ] = False,
) -> None:
    """Scan the newest packages published to a registry for suspicious behavior.

    A single bounded poll — run it on a schedule (cron/CI) for continuous monitoring.
    """

    config = load_config(overrides={"deep": deep})
    configure_logging(config.log_level)
    ecosystem = Ecosystem(registry.value)

    _status(f"Monitoring {registry.value}: newest {limit} package(s)...", machine_output=False)
    hits = asyncio.run(watch_registry(ecosystem, limit, deep, config))

    if not hits:
        console.note(f"No suspicious packages in the latest {limit} on {registry.value}.")
        return

    table = Table(title=f"Flagged newly-published packages ({registry.value})", expand=False)
    table.add_column("Package")
    table.add_column("Verdict", style="bold")
    table.add_column("Reason")
    for hit in hits:
        table.add_row(
            f"{hit.package.name}@{hit.package.version}",
            hit.verdict or "suspicious-patterns",
            hit.reason,
        )
    console.console.print(table)
    console.console.print(f"[bold]{len(hits)} flagged[/bold] of the newest {limit}.")


def _print_benchmark(report: BenchmarkReport) -> None:
    table = Table(title="Corpus benchmark (static tier)", expand=False)
    table.add_column("Entry")
    table.add_column("Expected")
    table.add_column("Detected")
    table.add_column("Outcome", style="bold")
    table.add_column("Detectors")
    for r in report.results:
        table.add_row(
            r.id,
            "malicious" if r.expected_malicious else "benign",
            "yes" if r.detected else "no",
            r.outcome,
            ", ".join(r.rule_ids) or "-",
        )
    console.console.print(table)
    console.console.print(
        f"[bold]precision={report.precision:.2f}  recall={report.recall:.2f}  "
        f"f1={report.f1:.2f}[/bold]  (tp={report.tp} fp={report.fp} fn={report.fn} tn={report.tn})"
    )


def _print_evasion(results: list[EvasionResult]) -> None:
    table = Table(title="Evasion suite (vs static tier)", expand=False)
    table.add_column("Variant")
    table.add_column("Technique")
    table.add_column("Result", style="bold")
    table.add_column("Note")
    for r in results:
        table.add_row(r.variant, r.technique, "caught" if r.detected else "BYPASS", r.note)
    console.console.print(table)
    bypasses = sum(not r.detected for r in results)
    console.console.print(
        f"[bold]{bypasses}/{len(results)} variant(s) bypassed the static tier[/bold] "
        "— each is a documented gap handled by the LLM tier."
    )


@app.command()
def redteam(
    suite: Annotated[
        RedteamSuite, typer.Option(help="Which suite to run: evasion, benchmark, or all.")
    ] = RedteamSuite.EVASION,
) -> None:
    """Run the adversarial harness: corpus benchmark and/or evasion suite."""

    config = load_config()
    configure_logging(config.log_level)

    if suite in (RedteamSuite.BENCHMARK, RedteamSuite.ALL):
        _print_benchmark(run_benchmark(CORPUS_DIR, config))
    if suite in (RedteamSuite.EVASION, RedteamSuite.ALL):
        work = Path(tempfile.mkdtemp(prefix="sentryd-redteam-"))
        try:
            results = run_evasion_suite(config, work)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        _print_evasion(results)


def _version_callback(value: bool) -> None:
    if value:
        console.console.print(f"sentryd {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """Sentryd — AI-assisted software supply-chain defense."""


if __name__ == "__main__":
    app()
