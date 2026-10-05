"""Парсер VMess.

Формат (v2rayN): vmess://<base64(JSON)>
JSON: {v, ps, add, port, id, aid, scy, net, type, host, path, tls, sni, alpn, fp}
"""
from __future__ import annotations

import base64
import json
from typing import Any

from ..models import ProxyServer
from .base import build_tls, build_transport

PROTOCOL = "vmess"


def _b64decode(data: str) -> bytes:
    data = data.strip()
    pad = len(data) % 4
    if pad:
        data += "=" * (4 - pad)
    return base64.b64decode(data)


def parse(url: str) -> ProxyServer:
    payload = url[len("vmess://"):]
    j = json.loads(_b64decode(payload).decode("utf-8", "ignore"))

    host = str(j.get("add", "")).strip()
    port = int(str(j.get("port", "0")).strip() or 0)
    uid = str(j.get("id", "")).strip()
    if not host or not port or not uid:
        raise ValueError("vmess: нет add/port/id")

    # нормализуем ключи к строкам, значения оставляем как есть
    params = {str(k): v for k, v in j.items()}
    return ProxyServer(
        protocol=PROTOCOL,
        host=host,
        port=port,
        uid=uid,
        params=params,
        name=str(j.get("ps", "")),
        raw=url,
    )


def build_link(s: ProxyServer) -> str:
    j = dict(s.params)
    j["add"] = s.host
    j["port"] = s.port
    j["id"] = s.uid
    j["ps"] = s.name
    j.setdefault("v", "2")
    raw = json.dumps(j, ensure_ascii=False, separators=(",", ":"))
    enc = base64.b64encode(raw.encode("utf-8")).decode("ascii")
    return f"vmess://{enc}"


def _translate(j: dict[str, Any]) -> dict[str, Any]:
    """Переводит ключи vmess-JSON в имена, понятные base.build_* помощникам."""
    tls_field = str(j.get("tls", "")).lower()
    return {
        "security": "tls" if tls_field in {"tls", "reality"} else "none",
        "sni": j.get("sni") or j.get("host"),
        "fp": j.get("fp"),
        "alpn": j.get("alpn"),
        "allowInsecure": j.get("allowInsecure") or j.get("skip-cert-verify"),
        "type": j.get("net"),
        "host": j.get("host"),
        "path": j.get("path"),
        "serviceName": j.get("path"),
    }


def build_outbound(s: ProxyServer, tag: str) -> dict[str, Any]:
    tp = _translate(s.params)
    out: dict[str, Any] = {
        "type": "vmess",
        "tag": tag,
        "server": s.host,
        "server_port": s.port,
        "uuid": s.uid,
        "security": str(s.params.get("scy") or "auto"),
        "alter_id": int(str(s.params.get("aid") or 0) or 0),
    }
    tls = build_tls(tp, s.host)
    if tls:
        out["tls"] = tls
    transport = build_transport(tp)
    if transport:
        out["transport"] = transport
    return out
