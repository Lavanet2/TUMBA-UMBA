"""Реестр парсеров: маршрутизация по схеме ссылки и по протоколу модели."""
from __future__ import annotations

import re
from typing import Any, Callable

from ..models import ProxyServer
from . import vless, vmess, trojan, shadowsocks, hysteria2

# scheme-префикс -> модуль
_BY_SCHEME = {
    "vless://": vless,
    "vmess://": vmess,
    "trojan://": trojan,
    "ss://": shadowsocks,
    "hysteria2://": hysteria2,
    "hy2://": hysteria2,
}

# protocol -> модуль
_BY_PROTOCOL = {
    "vless": vless,
    "vmess": vmess,
    "trojan": trojan,
    "shadowsocks": shadowsocks,
    "hysteria2": hysteria2,
}

# Регулярка для вытаскивания ссылок из произвольного текста.
LINK_RE = re.compile(
    r"(?:vless|vmess|trojan|ss|hysteria2|hy2)://[^\s\"'<>\\]+",
    re.IGNORECASE,
)


def parse_link(url: str) -> ProxyServer:
    """Парсит одну ссылку в ProxyServer или бросает ValueError."""
    url = url.strip()
    low = url.lower()
    for scheme, module in _BY_SCHEME.items():
        if low.startswith(scheme):
            return module.parse(url)
    raise ValueError(f"неизвестная схема: {url[:16]}")


def build_link(s: ProxyServer) -> str:
    module = _BY_PROTOCOL.get(s.protocol)
    if not module:
        raise ValueError(f"нет сборщика для {s.protocol}")
    return module.build_link(s)


def build_outbound(s: ProxyServer, tag: str) -> dict[str, Any]:
    module = _BY_PROTOCOL.get(s.protocol)
    if not module:
        raise ValueError(f"нет outbound для {s.protocol}")
    return module.build_outbound(s, tag)


def extract_links(text: str) -> list[str]:
    """Находит все прокси-ссылки в тексте."""
    return [m.group(0) for m in LINK_RE.finditer(text)]
