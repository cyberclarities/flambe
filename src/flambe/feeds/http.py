"""Shared HTTP client for public feeds. file:// URLs are read from disk, which lets an
air-gapped install or a test point a feed at a local copy."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

import httpx

from .. import __version__
from ..config import get_settings

USER_AGENT = f"flambe/{__version__} (+internal SBOM tool)"


def client() -> httpx.Client:
    s = get_settings()
    return httpx.Client(
        timeout=s.http_timeout_seconds,
        headers={"User-Agent": USER_AGENT},
        follow_redirects=True,
    )


def get_bytes(c: httpx.Client, url: str) -> bytes:
    if url.startswith("file://"):
        return Path(urlparse(url).path).read_bytes()
    r = c.get(url)
    r.raise_for_status()
    return r.content


def download_to(c: httpx.Client, url: str, dest: Path) -> Path:
    if url.startswith("file://"):
        dest.write_bytes(Path(urlparse(url).path).read_bytes())
        return dest
    with c.stream("GET", url) as r:
        r.raise_for_status()
        with dest.open("wb") as fh:
            for chunk in r.iter_bytes(1 << 20):
                fh.write(chunk)
    return dest
