"""Structured logging for Sentryd, built on structlog.

Two render modes:

* ``LOG_FORMAT=json`` (or ``json=True``) emits one JSON object per line, for CI
  and machine consumption.
* otherwise a pretty, human-readable console renderer is used for development.

A ``request_id`` is threaded through a scan session via context variables so
every log line emitted during a scan can be correlated.

Logs are written to **stderr** so they never corrupt machine-readable output
(SARIF/JSON/SBOM) that callers pipe from stdout.

Safety: never pass full package payloads, file contents, API keys, or tokens to
the logger. Log *about* artifacts (names, hashes, counts), never their bytes.
"""

from __future__ import annotations

import logging
import os
import sys
from typing import Any

import structlog
from structlog.contextvars import bind_contextvars, clear_contextvars
from structlog.types import Processor

_LEVELS: dict[str, int] = {
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warning": logging.WARNING,
    "warn": logging.WARNING,
    "error": logging.ERROR,
    "critical": logging.CRITICAL,
}

_configured = False


class _StderrLogger:
    """A structlog logger that resolves ``sys.stderr`` at *write* time.

    structlog's built-in ``PrintLogger`` captures the stream at construction,
    which breaks when the stream is swapped (e.g. pytest's output capture, which
    can leave the original handle closed). Resolving ``sys.stderr`` lazily on
    every write keeps logging robust under capture and never corrupts stdout
    (where machine-readable artifacts are emitted).
    """

    def msg(self, message: str) -> None:
        print(message, file=sys.stderr, flush=True)

    # structlog dispatches by level-method name; map them all to msg().
    log = debug = info = warning = warn = error = err = critical = fatal = exception = msg


def _logger_factory(*_args: Any) -> _StderrLogger:
    return _StderrLogger()


def configure_logging(level: str = "info", *, json: bool | None = None) -> None:
    """Configure structlog. Idempotent within a process for a given config.

    Args:
        level: Minimum level name (debug|info|warning|error|critical).
        json: Force JSON output. If ``None``, honour the ``LOG_FORMAT`` env var.
    """

    global _configured

    json_mode = json if json is not None else os.getenv("LOG_FORMAT", "").lower() == "json"
    min_level = _LEVELS.get(level.lower(), logging.INFO)

    shared: list[Processor] = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.StackInfoRenderer(),
    ]

    renderer: Processor = (
        structlog.processors.JSONRenderer() if json_mode else structlog.dev.ConsoleRenderer()
    )

    structlog.configure(
        processors=[*shared, renderer],
        wrapper_class=structlog.make_filtering_bound_logger(min_level),
        logger_factory=_logger_factory,
        cache_logger_on_first_use=False,
    )
    _configured = True


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    """Return a bound logger, configuring with defaults if not yet configured."""

    if not _configured:
        configure_logging()
    logger: structlog.stdlib.BoundLogger = structlog.get_logger(name)
    return logger


def bind_request_id(request_id: str) -> None:
    """Bind a request id into the logging context for the current scan session."""

    bind_contextvars(request_id=request_id)


def clear_request_context() -> None:
    """Clear any context-local bindings (call at the end of a scan session)."""

    clear_contextvars()
