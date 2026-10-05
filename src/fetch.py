"""Скачивание источников и извлечение ссылок.

Поддерживает подписки в виде обычного текста и base64.
Кэширует уже обработанные источники (ETag + conditional GET).
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import logging
import re
from pathlib import Path
from typing import Any

import httpx

from .parsers import extract_links

log = logging.getLogger("fetch")

_B64_RE = re.compile(r"^[A-Za-z0-9+/=\s_-]+$")


def read_sources_file(path: str = "sources.txt") -> list[str]:
    p = Path(path)
    if not p.exists():
        return []
    urls = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            urls.append(line)
    return urls


def _maybe_base64_decode(text: str) -> str:
    """Если тело — base64 со ссылками внутри, декодирует его."""
    if extract_links(text):
        return text  # уже есть ссылки открытым текстом
    compact = text.strip()
    if len(compact) < 24 or not _B64_RE.match(compact):
        return text
    data = compact.replace("\n", "").replace("\r", "").replace("-", "+").replace("_", "/")
    pad = len(data) % 4
    if pad:
        data += "=" * (4 - pad)
    try:
        decoded = base64.b64decode(data).decode("utf-8", "ignore")
    except (binascii.Error, ValueError):
        return text
    return decoded if "://" in decoded else text


class _Cache:
    def __init__(self, cache_dir: str):
        self.dir = Path(cache_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.index_path = self.dir / "index.json"
        self.index: dict[str, dict[str, str]] = {}
        if self.index_path.exists():
            try:
                self.index = json.loads(self.index_path.read_text("utf-8"))
            except json.JSONDecodeError:
                self.index = {}

    def _file(self, url: str) -> Path:
        return self.dir / (hashlib.sha256(url.encode()).hexdigest()[:24] + ".cache")

    def get(self, url: str) -> tuple[str | None, str | None]:
        meta = self.index.get(url)
        if not meta:
            return None, None
        f = self._file(url)
        body = f.read_text("utf-8") if f.exists() else None
        return meta.get("etag"), body

    def put(self, url: str, etag: str | None, body: str) -> None:
        self._file(url).write_text(body, "utf-8")
        self.index[url] = {"etag": etag or ""}

    def save(self) -> None:
        self.index_path.write_text(json.dumps(self.index), "utf-8")


async def _fetch_one(
    client: httpx.AsyncClient, url: str, cache: _Cache, timeout: int
) -> list[str]:
    etag, cached_body = cache.get(url)
    headers = {"User-Agent": "vpn-sub-aggregator"}
    if etag:
        headers["If-None-Match"] = etag
    try:
        r = await client.get(url, headers=headers, timeout=timeout)
    except httpx.HTTPError as e:
        log.debug("fetch fail %s: %s", url, e)
        if cached_body:
            return extract_links(_maybe_base64_decode(cached_body))
        return []

    if r.status_code == 304 and cached_body is not None:
        body = cached_body
    elif r.status_code == 200:
        body = r.text
        cache.put(url, r.headers.get("etag"), body)
    else:
        log.debug("fetch %s -> HTTP %d", url, r.status_code)
        return []

    return extract_links(_maybe_base64_decode(body))


async def fetch_all(cfg: dict[str, Any], extra_sources: list[str]) -> list[str]:
    """Возвращает список всех найденных ссылок (с возможными дублями)."""
    sources = read_sources_file()
    all_sources = list(dict.fromkeys(sources + extra_sources))
    max_sources = cfg["fetch"]["max_sources"]
    if len(all_sources) > max_sources:
        log.info("Источников %d, обрезаю до %d", len(all_sources), max_sources)
        all_sources = all_sources[:max_sources]

    cache = _Cache(cfg["fetch"]["cache_dir"])
    timeout = cfg["fetch"]["timeout"]
    sem = asyncio.Semaphore(20)

    async def guarded(u: str) -> list[str]:
        async with sem:
            return await _fetch_one(client, u, cache, timeout)

    links: list[str] = []
    async with httpx.AsyncClient(follow_redirects=True) as client:
        results = await asyncio.gather(*(guarded(u) for u in all_sources))
    for lst in results:
        links.extend(lst)

    cache.save()
    log.info("Скачано источников: %d, извлечено ссылок: %d", len(all_sources), len(links))
    return links
