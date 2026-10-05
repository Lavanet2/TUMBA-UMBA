"""Проверка доступа к Claude через прокси.

claude_ok = a AND b, где
  a) https://claude.ai не отдаёт региональную заглушку / 403 / Cloudflare-челлендж;
  b) https://api.anthropic.com/v1/messages без ключа отвечает 401 (API доступен).
Дополнительно определяется страна выходного IP (ipinfo.io).
"""
from __future__ import annotations

import logging
from typing import Any, Optional

import httpx

log = logging.getLogger("checks.claude")

_REGION_MARKERS = (
    "not available in your",
    "isn't available in your",
    "unavailable in your",
    "not available in the region",
    "app unavailable",
)
_CF_MARKERS = ("just a moment", "cf-chl", "cf-challenge", "attention required")


async def _check_claude_ai(client: httpx.AsyncClient) -> bool:
    try:
        r = await client.get("https://claude.ai/", timeout=15)
    except httpx.HTTPError as e:
        log.debug("claude.ai недоступен: %s", e)
        return False

    if r.status_code == 403:
        return False
    text = r.text[:20000].lower()
    if any(m in text for m in _CF_MARKERS):
        return False
    if any(m in text for m in _REGION_MARKERS):
        return False
    return r.status_code < 500


async def _check_anthropic_api(client: httpx.AsyncClient) -> bool:
    headers = {
        "content-type": "application/json",
        "anthropic-version": "2023-06-01",
    }
    body = {
        "model": "claude-3-5-haiku-20241022",
        "max_tokens": 1,
        "messages": [{"role": "user", "content": "hi"}],
    }
    try:
        r = await client.post(
            "https://api.anthropic.com/v1/messages",
            headers=headers, json=body, timeout=15,
        )
    except httpx.HTTPError as e:
        log.debug("anthropic api недоступен: %s", e)
        return False

    # 401 (нет ключа) = API доступен из этого региона.
    if r.status_code == 401:
        return True
    if r.status_code == 403:
        return False
    # прочие коды: доступен, если это не региональная ошибка
    return "region" not in r.text.lower()


async def _exit_country(client: httpx.AsyncClient) -> Optional[str]:
    try:
        r = await client.get("https://ipinfo.io/json", timeout=15)
        if r.status_code == 200:
            return r.json().get("country")
    except (httpx.HTTPError, ValueError):
        pass
    return None


async def check_claude(socks_url: str, cfg: dict[str, Any]) -> tuple[bool, Optional[str]]:
    async with httpx.AsyncClient(
        proxy=socks_url, follow_redirects=True, timeout=15
    ) as client:
        country = await _exit_country(client)
        a = await _check_claude_ai(client)
        b = await _check_anthropic_api(client)
    return (a and b), country
