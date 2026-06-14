"""Tests for the hardened archive extractor (a non-negotiable safety boundary)."""

from __future__ import annotations

import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from sentryd.sandbox import UnsafeArchiveError, safe_extract


def _add_tar_file(tf: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    tf.addfile(info, io.BytesIO(data))


def test_extracts_normal_tar(tmp_path: Path) -> None:
    archive = tmp_path / "ok.tar"
    with tarfile.open(archive, "w") as tf:
        _add_tar_file(tf, "pkg/index.js", b"console.log(1)")
    dest = tmp_path / "out"

    written = safe_extract(archive, dest)

    assert (dest / "pkg" / "index.js").read_bytes() == b"console.log(1)"
    assert len(written) == 1


def test_blocks_path_traversal_tar(tmp_path: Path) -> None:
    archive = tmp_path / "evil.tar"
    with tarfile.open(archive, "w") as tf:
        _add_tar_file(tf, "../escape.txt", b"pwned")
    dest = tmp_path / "out"

    with pytest.raises(UnsafeArchiveError):
        safe_extract(archive, dest)
    assert not (tmp_path / "escape.txt").exists()


def test_blocks_symlink_tar(tmp_path: Path) -> None:
    archive = tmp_path / "link.tar"
    with tarfile.open(archive, "w") as tf:
        info = tarfile.TarInfo(name="link")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        tf.addfile(info)
    dest = tmp_path / "out"

    with pytest.raises(UnsafeArchiveError):
        safe_extract(archive, dest)


def test_blocks_per_file_size_cap_zip(tmp_path: Path) -> None:
    archive = tmp_path / "big.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("payload.bin", b"A" * 4096)
    dest = tmp_path / "out"

    with pytest.raises(UnsafeArchiveError):
        safe_extract(archive, dest, max_file_bytes=1024)
