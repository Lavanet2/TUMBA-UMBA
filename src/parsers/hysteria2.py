"""Парсер Hysteria2.

Формат: hysteria2://<auth>@<host>:<port>?<params>#<name>
Схема hy2:// трактуется так же.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlparse, urlencode, quote

from ..models import ProxyServer
from .base import parse_query, truthy, clean_name

PROTOCOL = "hysteria2"


def parse(url: str) -> ProxyServer:
    u = urlparse(url)
    if not u.hostname or not u.port:
        raise ValueError("hysteria2: нет host/port")
    params = parse_query(u.query)
    # auth может быть в username или username:password
    auth = u.username or ""
    if u.password:
        auth = f"{auth}:{u.password}"
    return ProxyServer(
        protocol=PROTOCOL,
        host=u.hostname,
        port=u.port,
        uid=auth,
        params=params,
        name=clean_name(u.fragment),
        raw=url,
    )


def build_link(s: ProxyServer) -> str:
    query = urlencode(s.params, safe="/:+")
    base = f"hysteria2://{s.uid}@{s.host}:{s.port}"
    if query:
        base += f"?{query}"
    if s.name:
        base += f"#{quote(s.name)}"
    return base


def build_outbound(s: ProxyServer, tag: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "type": "hysteria2",
        "tag": tag,
        "server": s.host,
        "server_port": s.port,
        "password": s.uid,
    }
    tls: dict[str, Any] = {
        "enabled": True,
        "server_name": s.params.get("sni") or s.host,
        "insecure": truthy(s.params.get("insecure")),
    }
    alpn = s.params.get("alpn")
    if alpn:
        tls["alpn"] = [a for a in alpn.split(",") if a]
    out["tls"] = tls

    obfs = s.params.get("obfs")
    if obfs:
        out["obfs"] = {
            "type": obfs,
            "password": s.params.get("obfs-password") or s.params.get("obfs_password") or "",
        }
    return out
