"""Парсинг ссылок, фильтрация мусора и дедупликация."""
from __future__ import annotations

import ipaddress
import logging
from typing import Any

from .models import ProxyServer
from .parsers import parse_link

log = logging.getLogger("dedupe")

_BAD_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1", "example.com"}


def _host_ok(host: str) -> bool:
    host = host.strip().lower().strip("[]")
    if not host or host in _BAD_HOSTS:
        return False
    if host.endswith(".local") or host.endswith(".localhost"):
        return False
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return True  # домен — считаем валидным
    return not (ip.is_private or ip.is_loopback or ip.is_reserved
                or ip.is_link_local or ip.is_unspecified or ip.is_multicast)


def parse_and_filter(links: list[str], cfg: dict[str, Any]) -> list[ProxyServer]:
    enabled = {k for k, v in cfg["protocols"].items() if v}
    seen: set[tuple] = set()
    servers: list[ProxyServer] = []

    stats = {"parsed": 0, "parse_err": 0, "filtered": 0, "dup": 0}

    for link in links:
        try:
            s = parse_link(link)
        except Exception:  # noqa: BLE001 — любой кривой линк просто пропускаем
            stats["parse_err"] += 1
            continue
        stats["parsed"] += 1

        if s.protocol not in enabled:
            stats["filtered"] += 1
            continue
        if not (0 < s.port < 65536):
            stats["filtered"] += 1
            continue
        if not _host_ok(s.host):
            stats["filtered"] += 1
            continue
        if not s.uid:
            stats["filtered"] += 1
            continue

        if s.dedup_key in seen:
            stats["dup"] += 1
            continue
        seen.add(s.dedup_key)
        servers.append(s)

    log.info(
        "Линков: %d | распознано: %d | ошибок: %d | отсеяно: %d | дублей: %d | уникальных: %d",
        len(links), stats["parsed"], stats["parse_err"],
        stats["filtered"], stats["dup"], len(servers),
    )
    return servers
