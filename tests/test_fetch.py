"""Package fetch: metadata -> tarball -> safe extract, with host allow-listing."""

from __future__ import annotations

import io
import tarfile
from pathlib import Path

import httpx
from pytest_httpx import HTTPXMock

from sentryd.core.models import Ecosystem, Package
from sentryd.ingest.fetch import PackageFetcher, _host_allowed


def _make_tgz() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        data = b'{"name": "leftpad", "scripts": {"postinstall": "node x.js"}}'
        info = tarfile.TarInfo("package/package.json")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_host_allowlist() -> None:
    assert _host_allowed("https://registry.npmjs.org/x/-/x-1.0.0.tgz")
    assert _host_allowed("https://files.pythonhosted.org/packages/x.tar.gz")
    assert not _host_allowed("https://evil.example.com/x.tgz")


async def test_fetch_npm_extracts_tarball(httpx_mock: HTTPXMock, tmp_path: Path) -> None:
    httpx_mock.add_response(
        url="https://registry.npmjs.org/leftpad",
        json={
            "dist-tags": {"latest": "1.0.0"},
            "versions": {
                "1.0.0": {
                    "dist": {"tarball": "https://registry.npmjs.org/leftpad/-/leftpad-1.0.0.tgz"}
                }
            },
        },
    )
    httpx_mock.add_response(
        url="https://registry.npmjs.org/leftpad/-/leftpad-1.0.0.tgz", content=_make_tgz()
    )
    async with httpx.AsyncClient() as http:
        extracted = await PackageFetcher(http).fetch_and_extract(
            Package(name="leftpad", version="1.0.0", ecosystem=Ecosystem.NPM), tmp_path
        )

    assert extracted is not None
    assert (extracted / "package" / "package.json").is_file()


async def test_fetch_blocks_non_allowlisted_tarball_host(
    httpx_mock: HTTPXMock, tmp_path: Path
) -> None:
    httpx_mock.add_response(
        url="https://registry.npmjs.org/evil",
        json={
            "dist-tags": {"latest": "1.0.0"},
            "versions": {"1.0.0": {"dist": {"tarball": "https://evil.example.com/payload.tgz"}}},
        },
    )
    async with httpx.AsyncClient() as http:
        extracted = await PackageFetcher(http).fetch_and_extract(
            Package(name="evil", version="1.0.0", ecosystem=Ecosystem.NPM), tmp_path
        )

    assert extracted is None  # never downloaded from a non-registry host
