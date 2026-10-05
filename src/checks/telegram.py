"""Проверка доступности Telegram через прокси.

telegram_ok = (a AND b) OR c, где
  a) HTTP-ответ от api.telegram.org / web.telegram.org;
  b) TCP-коннект к дата-центрам Telegram (443);
  c) опционально — MTProto-рукопожатие через Telethon.
"""
from __future__ import annotations

import asyncio
import logging
import os
from typing import Any

import httpx

from . import socks_tcp_connect

log = logging.getLogger("checks.telegram")


async def _http_reachable(socks_url: str, endpoints: list[str], timeout: float) -> bool:
    async with httpx.AsyncClient(proxy=socks_url, timeout=timeout) as client:
        for url in endpoints:
            try:
                r = await client.get(url)
                if r.status_code:  # любой валидный HTTP-ответ
                    return True
            except httpx.HTTPError:
                continue
    return False


async def _dc_reachable(socks_port: int, dc_endpoints: list[str], timeout: float) -> bool:
    tasks = []
    for ep in dc_endpoints:
        host, _, port = ep.rpartition(":")
        tasks.append(socks_tcp_connect(socks_port, host, int(port), timeout))
    results = await asyncio.gather(*tasks)
    return any(results)


async def _telethon_handshake(socks_port: int, timeout: float) -> bool:
    api_id = os.environ.get("TG_API_ID")
    api_hash = os.environ.get("TG_API_HASH")
    if not (api_id and api_hash):
        return False
    try:
        from telethon import TelegramClient  # type: ignore
        from telethon.sessions import MemorySession  # type: ignore
    except ImportError:
        return False

    # Telethon умеет работать через python-socks прокси
    proxy = ("socks5", "127.0.0.1", socks_port)
    client = TelegramClient(
        MemorySession(), int(api_id), api_hash,
        proxy=proxy, timeout=int(timeout), connection_retries=1,
    )
    try:
        await asyncio.wait_for(client.connect(), timeout=timeout + 5)
        ok = client.is_connected()
        return bool(ok)
    except Exception:  # noqa: BLE001
        return False
    finally:
        try:
            await client.disconnect()
        except Exception:  # noqa: BLE001
            pass


async def check_telegram(
    socks_url: str, socks_port: int, cfg: dict[str, Any]
) -> bool:
    tg = cfg["checks"]["telegram"]
    timeout = cfg["limits"]["check"]["timeout"]

    a = await _http_reachable(socks_url, tg["http_endpoints"], timeout)
    b = await _dc_reachable(socks_port, tg["dc_endpoints"], timeout)
    if a and b:
        return True

    if tg.get("use_telethon", True):
        c = await _telethon_handshake(socks_port, timeout)
        if c:
            return True
    return False
