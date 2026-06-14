"""The single sanctioned human-output channel.

Sentryd never uses bare ``print()``; Rich is the single human-facing output channel.
This module owns the one shared :class:`rich.console.Console` so that every
subsystem renders through the same styled, terminal-aware sink instead of
sprinkling ``print`` calls around. Machine output (SARIF/JSON/SBOM) is still
produced as models and rendered by ``output/`` — this channel is for the
interactive UI and operational notices only.

The console is created without an explicit ``file`` so that Rich resolves
``sys.stdout`` at write time; this keeps it compatible with test runners that
patch stdout (e.g. Typer's ``CliRunner``).
"""

from __future__ import annotations

from rich.console import Console

# stdout for normal UI; a separate stderr console for warnings/errors so that
# notices never corrupt machine-readable output piped from stdout.
console: Console = Console()
err_console: Console = Console(stderr=True)


def info(message: str) -> None:
    """Print an informational notice to stdout."""

    console.print(message)


def warn(message: str) -> None:
    """Print a warning to stderr (so it never pollutes piped machine output)."""

    err_console.print(f"[yellow]warning:[/yellow] {message}")


def error(message: str) -> None:
    """Print an error to stderr."""

    err_console.print(f"[bold red]error:[/bold red] {message}")


def note(message: str) -> None:
    """Print a neutral operational note to stderr (keeps stdout clean)."""

    err_console.print(message)


def emit(text: str) -> None:
    """Write a machine-readable artifact to stdout verbatim.

    Markup and syntax highlighting are disabled and wrapping is soft so the
    output is byte-faithful when piped to a file or another tool.
    """

    console.print(text, markup=False, highlight=False, soft_wrap=True)
