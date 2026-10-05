"""Модель прокси-сервера и результатов проверки.

ProxyServer — единая структура, в которую парсеры складывают любой
протокол. Из неё же собирается обратно ссылка (to_link) и конфиг
outbound для sing-box (to_singbox_outbound), который используется
при проверке работоспособности.
"""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Optional


@dataclass
class CheckResult:
    """Результаты всех этапов проверки одного сервера."""
    tcp_ok: bool = False
    base_ok: bool = False
    telegram_ok: bool = False
    claude_ok: bool = False
    latency_ms: Optional[int] = None      # задержка generate_204
    exit_country: Optional[str] = None    # страна выходного IP (ipinfo)
    checked_at: Optional[str] = None      # ISO-время проверки

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProxyServer:
    """Один прокси-сервер в нормализованном виде.

    params хранит всё протокол-специфичное (sni, pbk, path, method и т.д.),
    чтобы модель не разрасталась под каждый протокол.
    """
    protocol: str                       # vless | vmess | trojan | shadowsocks | hysteria2
    host: str
    port: int
    uid: str                            # uuid / пароль / (для ss) пароль
    params: dict[str, Any] = field(default_factory=dict)
    name: str = ""                      # исходное имя/remark
    raw: str = ""                       # исходная ссылка

    # страна по GeoIP (по адресу сервера); страну выхода см. в CheckResult
    geo_country: Optional[str] = None

    result: CheckResult = field(default_factory=CheckResult)

    # ------------------------------------------------------------------
    # Дедупликация
    # ------------------------------------------------------------------
    @property
    def dedup_key(self) -> tuple[str, str, int, str]:
        """Ключ дедупликации: (протокол, host, port, id/пароль).

        Намеренно НЕ включает имя и параметры — один и тот же сервер
        часто публикуют с разными remark'ами.
        """
        return (self.protocol, self.host.lower(), self.port, self.uid)

    # ------------------------------------------------------------------
    # Сериализация ссылки обратно — реализуется в parsers/<proto>.py
    # через реестр. Здесь просто делегируем.
    # ------------------------------------------------------------------
    def to_link(self) -> str:
        from .parsers import build_link
        return build_link(self)

    def to_singbox_outbound(self, tag: str = "proxy") -> dict[str, Any]:
        from .parsers import build_outbound
        return build_outbound(self, tag)

    def to_dict(self) -> dict[str, Any]:
        d = {
            "protocol": self.protocol,
            "host": self.host,
            "port": self.port,
            "name": self.name,
            "geo_country": self.geo_country,
            "link": self.to_link(),
        }
        d.update(self.result.to_dict())
        return d
