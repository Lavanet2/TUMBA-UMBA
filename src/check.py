"""Оркестратор проверки серверов (этапы 1-4) с ограничением времени."""
from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timezone
from typing import Any, Optional

import httpx

from .checks.claude import check_claude
from .checks.telegram import check_telegram
from .core import SingBoxProcess
from .geo import Geo
from .models import ProxyServer

log = logging.getLogger("check")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------
# Этап 1 — быстрый TCP-префильтр (без ядра)
# --------------------------------------------------------------------------
async def _tcp_filter(servers: list[ProxyServer], cfg: dict[str, Any]) -> list[ProxyServer]:
    sem = asyncio.Semaphore(cfg["limits"]["tcp"]["concurrency"])
    timeout = cfg["limits"]["tcp"]["timeout"]

    async def probe(s: ProxyServer) -> None:
        async with sem:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(s.host, s.port), timeout=timeout
                )
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:  # noqa: BLE001
                    pass
                s.result.tcp_ok = True
            except (OSError, asyncio.TimeoutError):
                s.result.tcp_ok = False

    await asyncio.gather(*(probe(s) for s in servers))
    passed = [s for s in servers if s.result.tcp_ok]
    log.info("Этап 1 (TCP): прошло %d из %d", len(passed), len(servers))
    return passed


# --------------------------------------------------------------------------
# Этап 2 — базовая проверка (generate_204 + задержка)
# --------------------------------------------------------------------------
async def _base_check(socks_url: str, cfg: dict[str, Any]) -> Optional[int]:
    url = cfg["checks"]["base"]["url"]
    timeout = cfg["limits"]["check"]["timeout"]
    try:
        async with httpx.AsyncClient(proxy=socks_url, timeout=timeout) as client:
            t0 = time.perf_counter()
            r = await client.get(url)
            dt = (time.perf_counter() - t0) * 1000
            if r.status_code in (200, 204):
                return int(dt)
    except httpx.HTTPError:
        return None
    return None


# --------------------------------------------------------------------------
# Этапы 2-4 для одного сервера (через поднятый sing-box)
# --------------------------------------------------------------------------
async def _check_server(
    s: ProxyServer, cfg: dict[str, Any], sem: asyncio.Semaphore, deadline: float
) -> None:
    async with sem:
        if time.monotonic() > deadline:
            return
        async with SingBoxProcess(s, cfg) as proc:
            if not proc.started:
                return
            socks = proc.socks_url

            latency = await _base_check(socks, cfg)
            if latency is None:
                return
            s.result.base_ok = True
            s.result.latency_ms = latency

            if cfg["checks"]["telegram"]["enabled"]:
                try:
                    s.result.telegram_ok = await check_telegram(socks, proc.port, cfg)
                except Exception as e:  # noqa: BLE001
                    log.debug("telegram check err: %s", e)

            if cfg["checks"]["claude"]["enabled"]:
                try:
                    ok, country = await check_claude(socks, cfg)
                    s.result.claude_ok = ok
                    s.result.exit_country = country
                except Exception as e:  # noqa: BLE001
                    log.debug("claude check err: %s", e)

            s.result.checked_at = _now_iso()


# --------------------------------------------------------------------------
# Главная точка
# --------------------------------------------------------------------------
async def run_checks(
    servers: list[ProxyServer], cfg: dict[str, Any], geo: Geo
) -> list[ProxyServer]:
    budget = cfg["limits"]["total_time_budget_sec"]
    deadline = time.monotonic() + budget

    tcp_passed = await _tcp_filter(servers, cfg)

    sem = asyncio.Semaphore(cfg["limits"]["check"]["concurrency"])
    await asyncio.gather(
        *(_check_server(s, cfg, sem, deadline) for s in tcp_passed)
    )

    alive = [s for s in tcp_passed if s.result.base_ok]
    log.info("Этап 2 (base): живых %d", len(alive))
    log.info("  telegram_ok=%d  claude_ok=%d",
             sum(s.result.telegram_ok for s in alive),
             sum(s.result.claude_ok for s in alive))

    # Страна по адресу сервера (fallback, если ipinfo не дал выходную страну)
    async def set_geo(s: ProxyServer) -> None:
        s.geo_country = await geo.country_for_host(s.host)

    await asyncio.gather(*(set_geo(s) for s in alive))

    if time.monotonic() > deadline:
        log.warning("Достигнут лимит времени (%dс) — часть серверов могла не провериться", budget)

    # сортировка по задержке
    alive.sort(key=lambda s: s.result.latency_ms or 10**9)
    return alive
