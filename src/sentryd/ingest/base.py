"""Base types for ingest plugins.

The abstract :class:`IngestPlugin` and the ``register_ingest`` decorator live in
:mod:`sentryd.core.plugins` so that the registry and the contract sit together
in the leaf ``core`` package (``core`` must never import ``ingest``). This module
is the canonical import location for *authors* of ingest plugins and may grow
shared helpers over time.

An ingest plugin's job: turn a project directory into a
:class:`~sentryd.core.models.DependencyGraph` using **static reads only** — no
``npm install``, no ``pip install``, no execution of any package code.
"""

from __future__ import annotations

from sentryd.core.plugins import IngestPlugin, register_ingest

__all__ = ["IngestPlugin", "register_ingest"]
