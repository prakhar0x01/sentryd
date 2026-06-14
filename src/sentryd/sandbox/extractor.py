"""Hardened archive extraction for untrusted package tarballs/zips.

This is a non-negotiable safety boundary:

* **No code execution.** We only read bytes and write files. Install hooks are
  never run; that is the caller's responsibility to never invoke.
* **Path-traversal safe.** Members resolving outside the destination directory
  are rejected (``../`` and absolute paths).
* **Symlink/hardlink safe.** Link members are rejected outright — a malicious
  archive cannot plant a symlink that later redirects a write outside the tree.
* **Special files rejected.** Only regular files and directories are extracted.
* **Size-capped.** Per-file, total, and entry-count limits guard against
  decompression bombs.

Never use raw ``tarfile.extractall`` / ``zipfile.extractall`` on untrusted
archives — use :func:`safe_extract`.
"""

from __future__ import annotations

import os
import stat
import tarfile
import zipfile
from pathlib import Path
from typing import IO

from sentryd.core.logging import get_logger

log = get_logger(__name__)

DEFAULT_MAX_TOTAL_BYTES = 512 * 1024 * 1024  # 512 MiB extracted total
DEFAULT_MAX_FILE_BYTES = 64 * 1024 * 1024  # 64 MiB per file
DEFAULT_MAX_ENTRIES = 20_000

_COPY_CHUNK = 64 * 1024


class UnsafeArchiveError(Exception):
    """Raised when an archive violates an extraction safety constraint."""


def _resolve_within(dest_real: Path, name: str) -> Path:
    """Resolve member ``name`` under ``dest_real`` or reject path traversal."""

    if not name or os.path.isabs(name) or name.startswith(("/", "\\")):
        raise UnsafeArchiveError(f"absolute or empty member path rejected: {name!r}")

    normalized = Path(os.path.normpath(dest_real / name))
    if normalized != dest_real and dest_real not in normalized.parents:
        raise UnsafeArchiveError(f"path traversal blocked: {name!r}")
    return normalized


def _bounded_copy(src: IO[bytes], dst: IO[bytes], limit: int) -> int:
    """Copy ``src`` into ``dst``, raising if more than ``limit`` bytes appear."""

    copied = 0
    while True:
        chunk = src.read(_COPY_CHUNK)
        if not chunk:
            break
        copied += len(chunk)
        if copied > limit:
            raise UnsafeArchiveError("declared size exceeded during extraction (possible bomb)")
        dst.write(chunk)
    return copied


def _extract_tar(
    archive: Path,
    dest_real: Path,
    *,
    max_total_bytes: int,
    max_file_bytes: int,
    max_entries: int,
) -> list[Path]:
    written: list[Path] = []
    total = 0
    with tarfile.open(archive, mode="r:*") as tf:
        for index, member in enumerate(tf):
            if index >= max_entries:
                raise UnsafeArchiveError(f"archive has more than {max_entries} entries")
            if member.issym() or member.islnk():
                raise UnsafeArchiveError(f"link member rejected: {member.name!r}")
            if not (member.isfile() or member.isdir()):
                raise UnsafeArchiveError(f"special file rejected: {member.name!r}")

            target = _resolve_within(dest_real, member.name)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue

            if member.size > max_file_bytes:
                raise UnsafeArchiveError(f"member exceeds per-file cap: {member.name!r}")
            total += member.size
            if total > max_total_bytes:
                raise UnsafeArchiveError("archive exceeds total size cap")

            target.parent.mkdir(parents=True, exist_ok=True)
            source = tf.extractfile(member)
            if source is None:
                continue
            with source, open(target, "wb") as out:
                _bounded_copy(source, out, max_file_bytes)
            written.append(target)
    return written


def _extract_zip(
    archive: Path,
    dest_real: Path,
    *,
    max_total_bytes: int,
    max_file_bytes: int,
    max_entries: int,
) -> list[Path]:
    written: list[Path] = []
    total = 0
    with zipfile.ZipFile(archive) as zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            raise UnsafeArchiveError(f"archive has more than {max_entries} entries")
        for info in infos:
            unix_mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(unix_mode):
                raise UnsafeArchiveError(f"symlink member rejected: {info.filename!r}")

            target = _resolve_within(dest_real, info.filename)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue

            if info.file_size > max_file_bytes:
                raise UnsafeArchiveError(f"member exceeds per-file cap: {info.filename!r}")
            total += info.file_size
            if total > max_total_bytes:
                raise UnsafeArchiveError("archive exceeds total size cap")

            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info) as source, open(target, "wb") as out:
                _bounded_copy(source, out, max_file_bytes)
            written.append(target)
    return written


def safe_extract(
    archive: Path,
    dest: Path,
    *,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
) -> list[Path]:
    """Safely extract ``archive`` into ``dest``; return the files written.

    Supports tar (any compression) and zip. Raises :class:`UnsafeArchiveError`
    on any safety violation, leaving partial output for the caller to clean up.
    """

    archive = Path(archive)
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    dest_real = Path(os.path.normpath(dest.resolve()))

    if tarfile.is_tarfile(archive):
        kind = "tar"
        written = _extract_tar(
            archive,
            dest_real,
            max_total_bytes=max_total_bytes,
            max_file_bytes=max_file_bytes,
            max_entries=max_entries,
        )
    elif zipfile.is_zipfile(archive):
        kind = "zip"
        written = _extract_zip(
            archive,
            dest_real,
            max_total_bytes=max_total_bytes,
            max_file_bytes=max_file_bytes,
            max_entries=max_entries,
        )
    else:
        raise UnsafeArchiveError("unsupported or unrecognized archive format")

    log.debug("sandbox.extracted", archive=str(archive), kind=kind, files=len(written))
    return written
