"""Парсер Shadowsocks.

Поддерживает SIP002 (ss://base64(method:password)@host:port#name)
и legacy-форму (ss://base64(method:password@host:port)#name).
"""
from __future__ import annotations

import base64
import binascii
from typing import Any
from urllib.parse import unquote, quote, parse_qsl, urlencode

from ..models import ProxyServer

PROTOCOL = "shadowsocks"


def _b64decode(data: str) -> str:
    data = data.strip().replace("-", "+").replace("_", "/")
    pad = len(data) % 4
    if pad:
        data += "=" * (4 - pad)
    return base64.b64decode(data).decode("utf-8", "ignore")


def _split_hostport(hp: str) -> tuple[str, int]:
    hp = hp.strip()
    if hp.startswith("["):  # IPv6
        host, _, port = hp[1:].partition("]")
        port = port.lstrip(":")
    else:
        host, _, port = hp.rpartition(":")
    return host, int(port)


def _decode_userinfo(userinfo: str) -> tuple[str, str]:
    """Возвращает (method, password). userinfo может быть base64 или percent-encoded."""
    try:
        dec = _b64decode(userinfo)
        if ":" in dec:
            m, p = dec.split(":", 1)
            return m, p
    except (binascii.Error, ValueError):
        pass
    dec = unquote(userinfo)
    m, p = dec.split(":", 1)
    return m, p


def parse(url: str) -> ProxyServer:
    rest = url[len("ss://"):]

    name = ""
    if "#" in rest:
        rest, frag = rest.split("#", 1)
        name = unquote(frag)

    query = ""
    if "?" in rest:
        rest, query = rest.split("?", 1)

    if "@" in rest:
        userinfo, hostport = rest.rsplit("@", 1)
        method, password = _decode_userinfo(userinfo)
        host, port = _split_hostport(hostport)
    else:
        decoded = _b64decode(rest)
        userinfo, hostport = decoded.rsplit("@", 1)
        method, password = userinfo.split(":", 1)
        host, port = _split_hostport(hostport)

    if not host or not port:
        raise ValueError("ss: нет host/port")

    params: dict[str, Any] = {"method": method}
    for k, v in parse_qsl(query, keep_blank_values=True):
        params[k] = v

    return ProxyServer(
        protocol=PROTOCOL,
        host=host,
        port=port,
        uid=password,
        params=params,
        name=name,
        raw=url,
    )


def build_link(s: ProxyServer) -> str:
    method = s.params.get("method", "aes-256-gcm")
    userinfo = base64.b64encode(f"{method}:{s.uid}".encode()).decode().rstrip("=")
    base = f"ss://{userinfo}@{s.host}:{s.port}"
    q = {k: v for k, v in s.params.items() if k != "method"}
    if q:
        base += "?" + urlencode(q, safe="/:+;=")
    if s.name:
        base += f"#{quote(s.name)}"
    return base


def build_outbound(s: ProxyServer, tag: str) -> dict[str, Any]:
    out: dict[str, Any] = {
        "type": "shadowsocks",
        "tag": tag,
        "server": s.host,
        "server_port": s.port,
        "method": s.params.get("method", "aes-256-gcm"),
        "password": s.uid,
    }
    plugin = s.params.get("plugin")
    if plugin:
        # формат plugin: "obfs-local;obfs=http;obfs-host=..."
        parts = plugin.split(";", 1)
        name = parts[0]
        opts = parts[1] if len(parts) > 1 else ""
        mapping = {
            "obfs-local": "obfs-local",
            "simple-obfs": "obfs-local",
            "v2ray-plugin": "v2ray-plugin",
        }
        out["plugin"] = mapping.get(name, name)
        if opts:
            out["plugin_opts"] = opts
    return out
