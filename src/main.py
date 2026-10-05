"""Точка входа: поиск -> загрузка -> дедуп -> проверка -> экспорт."""
from __future__ import annotations

import asyncio
import logging
import sys

from .check import run_checks
from .config import load_config
from .dedupe import parse_and_filter
from .export import write_all
from .fetch import fetch_all
from .geo import Geo
from .search import github_search

log = logging.getLogger("main")


def setup_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


async def main_async() -> int:
    cfg = load_config()

    # 1-2. Поиск источников и извлечение ссылок
    search_urls = await github_search(cfg)
    links = await fetch_all(cfg, search_urls)
    if not links:
        log.error("Не найдено ни одной ссылки. Проверьте GITHUB_TOKEN и sources.txt")
        # всё равно пишем пустую статистику, чтобы файлы существовали
        write_all([], cfg, {"found_links": 0, "unique": 0, "tcp_ok": 0})
        return 1

    # 2. Дедуп и фильтрация
    servers = parse_and_filter(links, cfg)
    if not servers:
        log.error("После фильтрации не осталось серверов")
        write_all([], cfg, {"found_links": len(links), "unique": 0, "tcp_ok": 0})
        return 1

    # 3. Проверка
    geo = Geo(cfg["geo"]["db_path"])
    counters = {"found_links": len(links), "unique": len(servers)}
    alive = await run_checks(servers, cfg, geo)
    counters["tcp_ok"] = sum(1 for s in servers if s.result.tcp_ok)

    # 4. Экспорт
    stats = write_all(alive, cfg, counters)
    geo.close()

    log.info("Готово. В подписке: %d | TG: %d | AI: %d | best: %d",
             stats["in_subscription"], stats["telegram_ok"],
             stats["claude_ok"], stats["best"])
    return 0


def main() -> None:
    setup_logging()
    try:
        code = asyncio.run(main_async())
    except KeyboardInterrupt:
        code = 130
    sys.exit(code)


if __name__ == "__main__":
    main()
