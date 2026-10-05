"""GeoIP по адресу сервера (офлайн-база db-ip lite / GeoLite2)."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
from pathlib import Path
from typing import Optional

log = logging.getLogger("geo")

try:
    import geoip2.database  # type: ignore
    _HAVE_GEOIP2 = True
except ImportError:  # pragma: no cover
    _HAVE_GEOIP2 = False


class Geo:
    def __init__(self, db_path: str):
        self.reader = None
        self._cache: dict[str, Optional[str]] = {}
        p = Path(db_path)
        if not p.exists():
            log.warning("GeoIP база не найдена: %s (страны по адресу недоступны)", db_path)
            return
        if not _HAVE_GEOIP2:
            log.warning("geoip2 не установлен — пропускаю GeoIP")
            return
        try:
            self.reader = geoip2.database.Reader(str(p))
            log.info("GeoIP база загружена: %s", db_path)
        except Exception as e:  # noqa: BLE001
            log.warning("Не удалось открыть GeoIP базу: %s", e)

    def _lookup_ip(self, ip: str) -> Optional[str]:
        if not self.reader:
            return None
        try:
            return self.reader.country(ip).country.iso_code
        except Exception:  # noqa: BLE001 — адрес не найден в базе
            return None

    async def country_for_host(self, host: str) -> Optional[str]:
        """Страна по хосту. Домен резолвится в IP (DNS в executor'е)."""
        if host in self._cache:
            return self._cache[host]
        if not self.reader:
            return None

        ip = host
        try:
            ipaddress.ip_address(host)
        except ValueError:
            # домен — резолвим
            try:
                loop = asyncio.get_running_loop()
                info = await loop.getaddrinfo(host, None)
                ip = info[0][4][0]
            except (socket.gaierror, OSError, IndexError):
                self._cache[host] = None
                return None

        country = self._lookup_ip(ip)
        self._cache[host] = country
        return country

    def close(self) -> None:
        if self.reader:
            self.reader.close()
