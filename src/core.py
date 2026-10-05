"""Запуск локального SOCKS-прокси через ядро sing-box для одного сервера.

На каждый проверяемый сервер поднимается отдельный процесс sing-box
с SOCKS-инбаундом на свободном порту; все проверки идут через него.
"""
from __future__ import annotations

import asyncio
import json
import logging
import socket
import tempfile
from pathlib import Path
from typing import Any

from .models import ProxyServer

log = logging.getLogger("core")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build_singbox_config(server: ProxyServer, socks_port: int) -> dict[str, Any]:
    """Минимальный конфиг sing-box: SOCKS-вход -> проверяемый сервер."""
    return {
        "log": {"level": "error", "timestamp": False},
        "inbounds": [
            {
                "type": "socks",
                "tag": "in",
                "listen": "127.0.0.1",
                "listen_port": socks_port,
            }
        ],
        "outbounds": [
            server.to_singbox_outbound(tag="proxy"),
            {"type": "direct", "tag": "direct"},
        ],
        "route": {"final": "proxy"},
    }


class SingBoxProcess:
    """Контекст-менеджер: поднимает sing-box, отдаёт socks_url, гасит процесс."""

    def __init__(self, server: ProxyServer, cfg: dict[str, Any], port: int | None = None):
        self.server = server
        self.binary = cfg["core"]["binary"]
        self.startup_timeout = cfg["limits"]["check"]["core_startup_timeout"]
        self.port = port or free_port()
        self.proc: asyncio.subprocess.Process | None = None
        self._cfg_file: Path | None = None
        self.started = False

    @property
    def socks_url(self) -> str:
        return f"socks5://127.0.0.1:{self.port}"

    async def __aenter__(self) -> "SingBoxProcess":
        config = build_singbox_config(self.server, self.port)
        fd = tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", delete=False, encoding="utf-8"
        )
        json.dump(config, fd)
        fd.close()
        self._cfg_file = Path(fd.name)

        try:
            self.proc = await asyncio.create_subprocess_exec(
                self.binary, "run", "-c", str(self._cfg_file),
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
        except FileNotFoundError:
            log.error("Ядро '%s' не найдено в PATH", self.binary)
            self._cleanup_file()
            return self

        self.started = await self._wait_ready()
        return self

    async def _wait_ready(self) -> bool:
        """Ждём, пока SOCKS-порт начнёт принимать соединения."""
        deadline = asyncio.get_event_loop().time() + self.startup_timeout
        while asyncio.get_event_loop().time() < deadline:
            if self.proc and self.proc.returncode is not None:
                return False  # процесс упал (битый конфиг)
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", self.port), timeout=1
                )
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:  # noqa: BLE001
                    pass
                return True
            except (ConnectionRefusedError, asyncio.TimeoutError, OSError):
                await asyncio.sleep(0.2)
        return False

    async def __aexit__(self, *exc) -> None:
        if self.proc and self.proc.returncode is None:
            try:
                self.proc.terminate()
                await asyncio.wait_for(self.proc.wait(), timeout=5)
            except asyncio.TimeoutError:
                self.proc.kill()
                await self.proc.wait()
            except ProcessLookupError:
                pass
        self._cleanup_file()

    def _cleanup_file(self) -> None:
        if self._cfg_file and self._cfg_file.exists():
            try:
                self._cfg_file.unlink()
            except OSError:
                pass
