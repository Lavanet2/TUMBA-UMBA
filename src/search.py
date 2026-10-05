"""Поиск публичных источников через GitHub Search API.

Возвращает список raw-ссылок (raw.githubusercontent.com/...), которые
затем скачивает fetch.py. Авторизация строго через GITHUB_TOKEN из env.
Обрабатывает лимиты (403/429) с паузами и повторами.
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
from typing import Any

import httpx

log = logging.getLogger("search")

API = "https://api.github.com"
# типовые имена файлов подписок в репозиториях, найденных repo-поиском
REPO_CANDIDATE_FILES = [
    "README.md", "readme.md",
    "sub.txt", "subscribe.txt", "subscription.txt",
    "config.txt", "configs.txt", "v2ray.txt",
    "all.txt", "nodes.txt", "list.txt",
]


def _headers(token: str | None) -> dict[str, str]:
    h = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "vpn-sub-aggregator",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def _blob_to_raw(html_url: str) -> str | None:
    """https://github.com/o/r/blob/<ref>/path -> raw.githubusercontent.com/o/r/<ref>/path"""
    marker = "/blob/"
    if "github.com/" not in html_url or marker not in html_url:
        return None
    tail = html_url.split("github.com/", 1)[1].replace(marker, "/", 1)
    return f"https://raw.githubusercontent.com/{tail}"


async def _request(
    client: httpx.AsyncClient, url: str, params: dict[str, Any], headers: dict[str, str]
) -> dict[str, Any] | None:
    """GET с обработкой лимитов. До 5 попыток."""
    for attempt in range(5):
        try:
            r = await client.get(url, params=params, headers=headers, timeout=30)
        except httpx.HTTPError as e:
            log.warning("сеть: %s (попытка %d)", e, attempt + 1)
            await asyncio.sleep(2 * (attempt + 1))
            continue

        if r.status_code == 200:
            return r.json()

        if r.status_code in (403, 429):
            reset = r.headers.get("x-ratelimit-reset")
            retry_after = r.headers.get("retry-after")
            if retry_after:
                wait = int(retry_after)
            elif reset:
                wait = max(1, int(reset) - int(time.time())) + 1
            else:
                wait = 30 * (attempt + 1)
            wait = min(wait, 90)
            log.warning("лимит %d, пауза %dс", r.status_code, wait)
            await asyncio.sleep(wait)
            continue

        if r.status_code == 422:
            log.warning("422 (невалидный запрос): %s", params.get("q"))
            return None

        log.warning("HTTP %d для %s", r.status_code, params.get("q"))
        return None

    return None


async def _code_search(client, query, cfg, headers) -> set[str]:
    urls: set[str] = set()
    pages = cfg["search"]["per_query_pages"]
    per_page = min(cfg["search"]["per_page"], 100)
    for page in range(1, pages + 1):
        data = await _request(
            client, f"{API}/search/code",
            {"q": query, "per_page": per_page, "page": page}, headers,
        )
        if not data:
            break
        items = data.get("items", [])
        for it in items:
            raw = _blob_to_raw(it.get("html_url", ""))
            if raw:
                urls.add(raw)
        if len(items) < per_page:
            break
        await asyncio.sleep(2)  # мягкая пауза между страницами
    log.info("code '%s': %d файлов", query, len(urls))
    return urls


async def _repo_search(client, query, cfg, headers) -> set[str]:
    urls: set[str] = set()
    data = await _request(
        client, f"{API}/search/repositories",
        {"q": query, "per_page": 20, "sort": "updated"}, headers,
    )
    if not data:
        return urls
    for repo in data.get("items", []):
        full = repo.get("full_name")
        branch = repo.get("default_branch", "main")
        if not full:
            continue
        for fname in REPO_CANDIDATE_FILES:
            urls.add(f"https://raw.githubusercontent.com/{full}/{branch}/{fname}")
    log.info("repo '%s': %d репозиториев", query, len(data.get("items", [])))
    return urls


async def github_search(cfg: dict[str, Any]) -> list[str]:
    """Главная точка: возвращает уникальные raw-ссылки кандидатов."""
    if not cfg["search"]["enabled"]:
        log.info("Поиск по GitHub отключён в конфиге")
        return []

    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        log.warning("GITHUB_TOKEN не задан — code-поиск GitHub недоступен, "
                    "будут использованы только sources.txt")
        return []

    headers = _headers(token)
    found: set[str] = set()

    async with httpx.AsyncClient(follow_redirects=True) as client:
        for query in cfg["search"]["queries"]:
            is_link = "://" in query
            if cfg["search"]["code_search"]:
                found |= await _code_search(client, query, cfg, headers)
            if cfg["search"]["repo_search"] and not is_link:
                found |= await _repo_search(client, query, cfg, headers)

    log.info("Всего кандидатов-источников: %d", len(found))
    return sorted(found)
