"""Общие помощники для проверок через SOCKS-прокси."""
from __future__ import annotations

import asyncio
import logging

log = logging.getLogger("checks")

try:
    from python_socks.async_.asyncio import Proxy  # type: ignore
    _HAVE_PYSOCKS = True
except ImportError:  # pragma: no cover
    _HAVE_PYSOCKS = False


async def socks_tcp_connect(
    socks_port: int, dest_host: str, dest_port: int, timeout: float = 6.0
) -> bool:
    """TCP-коннект к dest через локальный SOCKS5. True = соединение установлено."""
    if not _HAVE_PYSOCKS:
        return False
    proxy = Proxy.from_url(f"socks5://127.0.0.1:{socks_port}")
    try:
        sock = await asyncio.wait_for(
            proxy.connect(dest_host=dest_host, dest_port=dest_port), timeout=timeout
        )
        try:
            sock.close()
        except OSError:
            pass
        return True
    except Exception:  # noqa: BLE001 — любой отказ = недоступно
        return False
