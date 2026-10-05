"""Переименование серверов и запись всех выходных файлов."""
from __future__ import annotations

import base64
import json
import logging
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import ProxyServer

log = logging.getLogger("export")

PROTO_LABEL = {
    "vless": "VLESS",
    "vmess": "VMESS",
    "trojan": "TROJAN",
    "shadowsocks": "SS",
    "hysteria2": "HY2",
}
PROTO_FILE = {
    "vless": "vless.txt",
    "vmess": "vmess.txt",
    "trojan": "trojan.txt",
    "shadowsocks": "ss.txt",
    "hysteria2": "hy2.txt",
}


def flag(cc: str | None) -> str:
    if not cc or len(cc) != 2 or not cc.isalpha():
        return "🏳️"
    cc = cc.upper()
    return chr(0x1F1E6 + ord(cc[0]) - 65) + chr(0x1F1E6 + ord(cc[1]) - 65)


def _country_of(s: ProxyServer) -> str:
    """Страна выхода точнее, чем по адресу сервера."""
    return (s.result.exit_country or s.geo_country or "XX").upper()


def rename(servers: list[ProxyServer]) -> None:
    """Единообразное имя: '🇩🇪 DE-01 | VLESS | TG ✅ | AI ✅'."""
    counters: dict[str, int] = defaultdict(int)
    for s in servers:
        cc = _country_of(s)
        counters[cc] += 1
        tg = "✅" if s.result.telegram_ok else "❌"
        ai = "✅" if s.result.claude_ok else "❌"
        proto = PROTO_LABEL.get(s.protocol, s.protocol.upper())
        s.name = f"{flag(cc)} {cc}-{counters[cc]:02d} | {proto} | TG {tg} | AI {ai}"


def _write(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def _build_singbox(servers: list[ProxyServer]) -> dict[str, Any]:
    outbounds: list[dict[str, Any]] = []
    tags: list[str] = []
    for s in servers:
        tag = s.name
        outbounds.append(s.to_singbox_outbound(tag=tag))
        tags.append(tag)

    outbounds.append({
        "type": "urltest", "tag": "auto", "outbounds": tags,
        "url": "https://www.gstatic.com/generate_204", "interval": "3m",
    })
    outbounds.append({
        "type": "selector", "tag": "select",
        "outbounds": ["auto"] + tags, "default": "auto",
    })
    outbounds.append({"type": "direct", "tag": "direct"})

    return {
        "log": {"level": "info"},
        "inbounds": [{
            "type": "mixed", "tag": "in",
            "listen": "127.0.0.1", "listen_port": 2080,
        }],
        "outbounds": outbounds,
        "route": {"final": "select", "auto_detect_interface": True},
    }


def write_all(
    all_alive: list[ProxyServer], cfg: dict[str, Any], counters: dict[str, int]
) -> dict[str, Any]:
    out_dir = Path(cfg["output"]["dir"])
    out_dir.mkdir(parents=True, exist_ok=True)
    max_out = cfg["limits"]["max_servers_output"]

    # all_alive уже отсортированы по задержке в check.run_checks
    output_servers = all_alive[:max_out]
    rename(output_servers)

    links = [s.to_link() for s in output_servers]

    # sub.txt + base64
    _write(out_dir / "sub.txt", links)
    b64 = base64.b64encode(("\n".join(links) + "\n").encode()).decode()
    (out_dir / "sub_base64.txt").write_text(b64, encoding="utf-8")

    # по протоколу
    by_proto: dict[str, list[str]] = defaultdict(list)
    for s in output_servers:
        by_proto[s.protocol].append(s.to_link())
    for proto, fname in PROTO_FILE.items():
        _write(out_dir / fname, by_proto.get(proto, []))

    # по стране
    by_country: dict[str, list[str]] = defaultdict(list)
    for s in output_servers:
        by_country[_country_of(s)].append(s.to_link())
    for cc, lst in by_country.items():
        _write(out_dir / "countries" / f"{cc}.txt", lst)

    # telegram / claude / best
    _write(out_dir / "telegram.txt",
           [s.to_link() for s in output_servers if s.result.telegram_ok])
    _write(out_dir / "claude.txt",
           [s.to_link() for s in output_servers if s.result.claude_ok])
    _write(out_dir / "best.txt",
           [s.to_link() for s in output_servers
            if s.result.telegram_ok and s.result.claude_ok])

    # singbox.json
    (out_dir / "singbox.json").write_text(
        json.dumps(_build_singbox(output_servers), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    # results.json — детально по всем живым
    results = [s.to_dict() for s in all_alive]
    (out_dir / "results.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    # stats.json — агрегаты
    stats = {
        "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "found_links": counters.get("found_links", 0),
        "unique_servers": counters.get("unique", 0),
        "tcp_ok": counters.get("tcp_ok", 0),
        "base_ok": len(all_alive),
        "telegram_ok": sum(s.result.telegram_ok for s in all_alive),
        "claude_ok": sum(s.result.claude_ok for s in all_alive),
        "best": sum(s.result.telegram_ok and s.result.claude_ok for s in all_alive),
        "in_subscription": len(output_servers),
        "by_protocol": {
            PROTO_LABEL.get(p, p): sum(1 for s in output_servers if s.protocol == p)
            for p in PROTO_FILE
        },
        "by_country": {cc: len(lst) for cc, lst in sorted(by_country.items())},
    }
    (out_dir / "stats.json").write_text(
        json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    log.info("Записано в %s: %d серверов в подписке", out_dir, len(output_servers))
    return stats
