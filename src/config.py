"""Загрузка конфигурации из config.yml с дефолтами."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml

log = logging.getLogger("config")

DEFAULTS: dict[str, Any] = {
    "core": {
        "type": "sing-box",
        "binary": "sing-box",
        "socks_port_start": 20000,
    },
    "search": {
        "enabled": True,
        "code_search": True,
        "repo_search": True,
        "per_query_pages": 2,
        "per_page": 100,
        "queries": [
            "vless://",
            "vmess://",
            "trojan://",
            "ss://",
            "hysteria2://",
            "v2ray subscription",
            "free v2ray configs",
        ],
    },
    "fetch": {
        "timeout": 20,
        "max_sources": 500,
        "cache_dir": ".cache",
    },
    "protocols": {
        "vless": True,
        "vmess": True,
        "trojan": True,
        "shadowsocks": True,
        "hysteria2": True,
    },
    "limits": {
        "max_servers_output": 200,
        "total_time_budget_sec": 2400,
        "tcp": {"concurrency": 200, "timeout": 3},
        "check": {"concurrency": 32, "timeout": 10, "core_startup_timeout": 8},
    },
    "checks": {
        "base": {"url": "https://www.gstatic.com/generate_204"},
        "telegram": {
            "enabled": True,
            "http_endpoints": [
                "https://api.telegram.org",
                "https://web.telegram.org",
            ],
            "dc_endpoints": [
                "149.154.175.50:443",
                "149.154.167.51:443",
                "149.154.175.100:443",
                "91.108.4.1:443",
            ],
            "use_telethon": True,
        },
        "claude": {"enabled": True},
    },
    "geo": {"db_path": "geo/dbip.mmdb"},
    "output": {"dir": "output"},
}


def _deep_merge(base: dict[str, Any], over: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in over.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def load_config(path: str = "config.yml") -> dict[str, Any]:
    p = Path(path)
    user: dict[str, Any] = {}
    if p.exists():
        user = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    else:
        log.warning("config.yml не найден, использую дефолты")
    cfg = _deep_merge(DEFAULTS, user)

    enabled = [k for k, v in cfg["protocols"].items() if v]
    log.info("Протоколы: %s", ", ".join(enabled))
    return cfg
