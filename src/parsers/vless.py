"""Парсер VLESS (включая Reality).

Формат: vless://<uuid>@<host>:<port>?<params>#<name>
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlparse, urlencode, quote

from ..models import ProxyServer
from .base import parse_query, build_tls, build_transport, clean_name

PROTOCOL = "vless"


def parse(url: str) -> ProxyServer:
    u = urlparse(url)
    if not u.username or not u.hostname or not u.port:
        raise ValueError("vless: нет uuid/host/port")
    params = parse_query(u.query)
    return ProxyServer(
        protocol=PROTOCOL,
        host=u.hostname,
        port=u.port,
        uid=u.username,
        params=params,
        name=clean_name(u.fragment),
        raw=url,
    )


def build_link(s: ProxyServer) -> str:
    query = urlencode(s.params, safe="/:+")
    base = f"vless://{s.uid}@{s.host}:{s.port}"
    if query:
        base += f"?{query}"
    if s.name:
        base += f"#{quote(s.name)}"
    return base


def build_outbound(s: ProxyServer, tag: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "type": "vless",
        "tag": tag,
        "server": s.host,
        "server_port": s.port,
        "uuid": s.uid,
        "packet_encoding": "xudp",
    }
    flow = s.params.get("flow")
    if flow:
        out["flow"] = flow

    tls = build_tls(s.params, s.host)
    if tls:
        out["tls"] = tls

    transport = build_transport(s.params)
    if transport:
        out["transport"] = transport

    return out
