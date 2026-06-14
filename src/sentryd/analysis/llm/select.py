"""File selection + slicing for the LLM tier.

The golden rule (LLM-tier design): the model never sees a whole
tarball. This module walks an extracted package, keeps only files that match a
suspicious pattern, and slices each down to the relevant region(s) plus a few
lines of context — so a flagged package costs cents, not dollars.

Slicing here is line-window based (region around each pattern hit). Tree-sitter
AST extraction is a future refinement; for minified blobs we send a capped head
and mark it truncated rather than the raw 10k lines.
"""

from __future__ import annotations

import re
from pathlib import Path

from sentryd.core.logging import get_logger
from sentryd.core.models import SuspiciousFile

log = get_logger(__name__)

# Category -> patterns. Mirrors the file-selection priority order in the design notes.
_CATEGORIES: dict[str, list[re.Pattern[str]]] = {
    "install-hook": [re.compile(r'"(?:pre|post)?install"\s*:'), re.compile(r"binding\.gyp")],
    "credential-access": [
        re.compile(r"\.npmrc"),
        re.compile(r"\.aws"),
        re.compile(r"\.ssh"),
        re.compile(r"\.config/gcloud"),
        re.compile(r"process\.env"),
        re.compile(r"os\.environ"),
        re.compile(r"keytar|Keychain|LocalAppData|AppData"),
    ],
    "outbound-network": [
        re.compile(r"child_process"),
        re.compile(r"\b(?:exec|execSync|spawn|spawnSync)\s*\("),
        re.compile(r"""require\(['"](?:https?|net|dns|dgram)['"]\)"""),
        re.compile(r"\bfetch\s*\("),
        re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}"),
        re.compile(r"\bsubprocess\."),
        re.compile(r"\b(?:urllib|requests)\.(?:get|post|urlopen)"),
    ],
    "obfuscation": [
        re.compile(r"\beval\s*\("),
        re.compile(r"new Function\("),
        re.compile(r"\batob\s*\("),
        re.compile(r"Buffer\.from\([^)]*base64"),
        re.compile(r"\bb64decode\b|base64\.b64decode"),
        re.compile(r"(?:\\x[0-9a-fA-F]{2}){5,}"),
    ],
}

_SCAN_EXTENSIONS = {".js", ".cjs", ".mjs", ".ts", ".py", ".json", ".sh", ".bash", ".gyp"}
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
_MAX_READ_BYTES = 2 * 1024 * 1024
_MINIFIED_LINE = 2000  # a line this long signals a minified/obfuscated blob


def _categories_for(text: str) -> list[str]:
    return [cat for cat, pats in _CATEGORIES.items() if any(p.search(text) for p in pats)]


def _slice(text: str, per_file_bytes: int) -> tuple[str, bool]:
    """Return a relevant slice of ``text`` and whether it was truncated."""

    if len(text) <= per_file_bytes:
        return text, False

    lines = text.splitlines()
    if any(len(line) > _MINIFIED_LINE for line in lines):
        return text[:per_file_bytes], True  # minified: send a capped head

    flat = [p for pats in _CATEGORIES.values() for p in pats]
    hit_lines = sorted(i for i, line in enumerate(lines) if any(p.search(line) for p in flat))
    if not hit_lines:
        return text[:per_file_bytes], True

    keep: set[int] = set()
    for h in hit_lines:
        keep.update(range(max(0, h - 4), min(len(lines), h + 5)))

    out: list[str] = []
    previous = -1
    for i in sorted(keep):
        if previous != -1 and i != previous + 1:
            out.append("        ...")
        out.append(lines[i])
        previous = i
    snippet = "\n".join(out)
    if len(snippet) > per_file_bytes:
        return snippet[:per_file_bytes], True
    return snippet, True


def select_suspicious_files(
    root: Path,
    *,
    max_files: int = 6,
    per_file_bytes: int = 4000,
    max_total_bytes: int = 14000,
) -> list[SuspiciousFile]:
    """Select and slice the suspicious files under ``root`` for LLM analysis.

    Returns at most ``max_files`` files, highest-signal first, within the total
    byte budget. An empty list means nothing reached the LLM tier (the ~$0 case).
    """

    candidates: list[tuple[int, SuspiciousFile]] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix not in _SCAN_EXTENSIONS:
            continue
        if any(part in _SKIP_DIRS for part in path.parts):
            continue
        try:
            if path.stat().st_size > _MAX_READ_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        categories = _categories_for(text)
        if not categories:
            continue
        content, truncated = _slice(text, per_file_bytes)
        rel = path.relative_to(root).as_posix()
        candidates.append(
            (
                len(categories),
                SuspiciousFile(
                    path=rel, reason=", ".join(categories), content=content, truncated=truncated
                ),
            )
        )

    candidates.sort(key=lambda item: (-item[0], item[1].path))

    selected: list[SuspiciousFile] = []
    total = 0
    for _score, suspicious in candidates:
        if len(selected) >= max_files:
            break
        total += len(suspicious.content)
        if total > max_total_bytes and selected:
            break
        selected.append(suspicious)

    log.debug("llm.select", root=str(root), candidates=len(candidates), selected=len(selected))
    return selected
