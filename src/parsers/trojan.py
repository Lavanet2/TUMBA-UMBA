"""Парсер Trojan.

Формат: trojan://<password>@<host>:<port>?<params>#<name>
Trojan всегда поверх TLS.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlparse, urlencode, quote

from ..models import ProxyServer
from .base import parse_query, build_tls, build_transport, clean_name

PROTOCOL = "trojan"


def parse(url: str) -> ProxyServer:
    u = urlparse(url)
    if not u.username or not u.hostname or not u.port:
        raise ValueError("trojan: нет password/host/port")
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
    base = f"trojan://{s.uid}@{s.host}:{s.port}"
    if query:
        base += f"?{query}"
    if s.name:
        base += f"#{quote(s.name)}"
    return base


def build_outbound(s: ProxyServer, tag: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "type": "trojan",
        "tag": tag,
        "server": s.host,
        "server_port": s.port,
        "password": s.uid,
    }
    tls = build_tls(s.params, s.host)
    if tls is None:
        # trojan без явного security всё равно TLS
        tls = {
            "enabled": True,
            "server_name": s.params.get("sni") or s.params.get("peer") or s.host,
            "insecure": False,
        }
    out["tls"] = tls

    transport = build_transport(s.params)
    if transport:
        out["transport"] = transport
    return out
