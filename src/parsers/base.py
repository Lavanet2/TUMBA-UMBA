"""Общие помощники для парсеров ссылок.

Содержит разбор query-строки, а также сборку блоков tls/transport
для sing-box outbound — они одинаковы для vless/vmess/trojan.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import parse_qsl, unquote


def parse_query(query: str) -> dict[str, str]:
    """Разбирает query-строку ссылки в плоский dict (последнее значение выигрывает)."""
    out: dict[str, str] = {}
    for k, v in parse_qsl(query, keep_blank_values=True):
        out[k] = v
    return out


def truthy(value: str | None) -> bool:
    return str(value).lower() in {"1", "true", "yes", "on"}


def build_tls(params: dict[str, Any], server_name_fallback: str) -> dict[str, Any] | None:
    """Собирает блок tls для sing-box из параметров ссылки.

    Поддерживает обычный TLS, Reality и uTLS-отпечаток.
    Возвращает None, если TLS не используется.
    """
    security = str(params.get("security", "")).lower()
    # ss/vmess без security тоже могут иметь tls=... — учитываем оба варианта
    if security in {"", "none"} and not truthy(params.get("tls")):
        return None

    sni = params.get("sni") or params.get("peer") or params.get("host") or server_name_fallback
    tls: dict[str, Any] = {
        "enabled": True,
        "server_name": sni,
        "insecure": truthy(params.get("allowInsecure") or params.get("insecure")),
    }

    alpn = params.get("alpn")
    if alpn:
        tls["alpn"] = [a for a in alpn.split(",") if a]

    fp = params.get("fp") or params.get("fingerprint")
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp}

    if security == "reality":
        reality: dict[str, Any] = {"enabled": True}
        pbk = params.get("pbk") or params.get("publicKey")
        sid = params.get("sid") or params.get("shortId")
        if pbk:
            reality["public_key"] = pbk
        if sid is not None:
            reality["short_id"] = sid
        tls["reality"] = reality
        # для Reality uTLS-отпечаток обязателен; подставим дефолт
        tls.setdefault("utls", {"enabled": True, "fingerprint": fp or "chrome"})

    return tls


def build_transport(params: dict[str, Any]) -> dict[str, Any] | None:
    """Собирает блок transport для sing-box (ws / grpc / http / httpupgrade)."""
    net = str(params.get("type") or params.get("net") or "tcp").lower()

    if net in {"tcp", "raw", ""}:
        return None

    host = params.get("host") or params.get("sni") or ""
    path = params.get("path") or "/"

    if net == "ws":
        tr: dict[str, Any] = {"type": "ws", "path": path}
        if host:
            tr["headers"] = {"Host": host}
        ed = params.get("ed") or params.get("maxEarlyData")
        if ed:
            try:
                tr["max_early_data"] = int(ed)
                tr["early_data_header_name"] = "Sec-WebSocket-Protocol"
            except ValueError:
                pass
        return tr

    if net == "grpc":
        service = params.get("serviceName") or params.get("path") or ""
        return {"type": "grpc", "service_name": service.lstrip("/")}

    if net in {"http", "h2"}:
        tr = {"type": "http", "path": path}
        if host:
            tr["host"] = [h for h in host.split(",") if h]
        return tr

    if net == "httpupgrade":
        tr = {"type": "httpupgrade", "path": path}
        if host:
            tr["host"] = host
        return tr

    return None


def clean_name(name: str) -> str:
    """Декодирует и чистит remark сервера."""
    return unquote(name or "").strip()
