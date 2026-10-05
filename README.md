# VPN Subscription Aggregator

Автоматический сбор публично опубликованных конфигов VPN/прокси, проверка
их работоспособности (включая доступ к **Telegram** и **Claude**) и сборка
в файлы подписки. Всё работает по расписанию через GitHub Actions и
коммитит свежие подписки в этот же репозиторий.

Поддерживаемые протоколы: **VLESS** (включая Reality), **VMess**,
**Trojan**, **Shadowsocks**, **Hysteria2**.

---

## Как это работает

1. Поиск публичных файлов со ссылками через **GitHub Search API** + ваши
   источники из `sources.txt` (обычный текст и base64).
2. Парсинг ссылок, отсев мусора (приватные IP, localhost, битые ссылки),
   дедупликация по `(протокол, host, port, id/пароль)`.
3. Проверка каждого сервера через локальный SOCKS-прокси, поднятый ядром
   **sing-box**:
   - TCP-доступность порта;
   - базовый выход в интернет (`generate_204`) + замер задержки;
   - доступность **Telegram** (HTTP к api/web + TCP к дата-центрам,
     опционально MTProto через Telethon);
   - доступность **Claude** (`claude.ai` + `api.anthropic.com`), плюс
     определение страны выходного IP через `ipinfo.io`.
4. Сборка рабочих серверов в файлы подписки и коммит в `output/`.

---

## Файлы подписки

Замените `<USER>` и `<REPO>` на свои. Базовый путь:

```
https://raw.githubusercontent.com/<USER>/<REPO>/main/output/
```

| Файл | Что внутри |
|------|-----------|
| [`sub.txt`](https://raw.githubusercontent.com/<USER>/<REPO>/main/output/sub.txt) | Все рабочие серверы, по ссылке в строке |
| [`sub_base64.txt`](https://raw.githubusercontent.com/<USER>/<REPO>/main/output/sub_base64.txt) | То же в base64 (для клиентов, которым нужен такой формат) |
| [`telegram.txt`](https://raw.githubusercontent.com/<USER>/<REPO>/main/output/telegram.txt) | Только серверы, через которые **работает Telegram** |
| [`claude.txt`](https://raw.githubusercontent.com/<USER>/<REPO>/main/output/claude.txt) | Только серверы, через которые **доступен Claude** |
| [`best.txt`](https://raw.githubusercontent.com/<USER>/<REPO>/main/output/best.txt) | Серверы, где работает **и Telegram, и Claude** одновременно |
| `vless.txt`, `vmess.txt`, `trojan.txt`, `ss.txt`, `hy2.txt` | По протоколам |
| `countries/DE.txt`, `countries/NL.txt`, … | По стране выхода |
| `singbox.json` | Готовый конфиг для sing-box / Hiddify |
| `results.json` | Детальные результаты по каждому серверу |
| `stats.json` | Статистика прогона и время обновления |

Имя каждого сервера размечено результатами проверок:

```
🇩🇪 DE-01 | VLESS | TG ✅ | AI ✅
```

---

## Как добавить подписку в клиент

В большинстве клиентов используется ссылка на `sub.txt` (или `best.txt` —
если нужны серверы сразу под Telegram и Claude).

- **v2rayN** (Windows): Подписки → Настроить подписку → добавить URL
  `sub.txt` → ОК → Обновить подписку без фильтрации.
- **v2rayNG** (Android): ☰ → Группы (Subscription) → `+` → вставить URL
  `sub.txt` → сохранить → из меню «Обновить подписки».
- **Hiddify**: `+` (Новый профиль) → «Добавить из ссылки» → вставить URL
  `sub.txt` или `singbox.json`. Можно включить автообновление профиля.
- **NekoBox** (Android): Группы → `+` → тип «Подписка» → вставить URL
  `sub.txt` → Обновить.

Для base64-клиентов используйте `sub_base64.txt`.

---

## Запуск в своём репозитории

1. **Создайте репозиторий** и загрузите в него все файлы проекта.
2. **Включите Actions и дайте право на запись:**
   Settings → Actions → General → *Workflow permissions* →
   **Read and write permissions** → Save.
3. **(Опционально) Добавьте секреты для MTProto-проверки Telegram:**
   получите `api_id` и `api_hash` на <https://my.telegram.org> →
   Settings → Secrets and variables → Actions → *New repository secret* →
   `TG_API_ID` и `TG_API_HASH`.
   Без них проверка Telegram всё равно работает (этапы a + b).
   `GITHUB_TOKEN` добавлять не нужно — он выдаётся Actions автоматически.
4. **Запустите вручную:** вкладка Actions → workflow
   *update-subscriptions* → **Run workflow**. По завершении проверьте
   коммит в `output/` и откройте `stats.json`.

Дальше workflow будет запускаться сам каждые 6 часов (настраивается в
`.github/workflows/update.yml`).

### Локальный запуск

```bash
pip install -r requirements.txt
# нужен бинарь sing-box в PATH (https://github.com/SagerNet/sing-box/releases)
export GITHUB_TOKEN=ghp_...        # иначе доступен только sources.txt
python -m src.main
```

Тесты парсеров:

```bash
pytest -q
```

---

## Настройка

Всё — в `config.yml`: список поисковых запросов, включение/отключение
протоколов и отдельных проверок, таймауты, параллельность, лимит серверов
в подписке (`max_servers_output`), общий лимит времени.

---

## ⚠️ Предупреждение

Серверы в подписках — **публичные и чужие**. Их владелец технически может
видеть и анализировать проходящий трафик.

- **Не используйте** эти серверы для банковских операций, входа в личные
  аккаунты, передачи паролей и любых чувствительных данных.
- Подходит для обхода блокировок при доступе к публичному контенту.
- Проект **только агрегирует уже опубликованные** в открытом доступе
  данные и проверяет их доступность. Он ничего не взламывает и не
  подбирает — используются лишь те реквизиты подключения, которые их
  владельцы сами выложили публично.

Используйте на свой риск.
