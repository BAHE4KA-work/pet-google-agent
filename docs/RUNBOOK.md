# Local Docker Runbook & E2E Acceptance Checklist

Руководство рассчитано на **локальный запуск через Docker Compose** на `127.0.0.1:8787` (без публичного сервера и без HTTPS webhook — Telegram-бот работает через встроенный `getUpdates` long-polling).

## 1. Подготовка `.env`

Все персональные данные, адреса почты, токены и ключи хранятся **только** в локальном `.env` (файл в `.gitignore`):

```powershell
# Windows (PowerShell)
Copy-Item .env.example .env
```

```bash
# Linux / macOS
cp .env.example .env && chmod 600 .env
```

Сгенерируйте два **разных** криптостойких токена (`>= 32` символов):

```bash
python -c "import secrets; print('HUB_API_KEY=' + secrets.token_urlsafe(32)); print('OWNER_CONFIRM_TOKEN=' + secrets.token_urlsafe(32))"
```

Основные переменные в `.env`:
- `HUB_API_KEY` — ключ для AI-агентов (REST + `/mcp`). Не может подтверждать approvals.
- `OWNER_CONFIRM_TOKEN` — отдельный токен владельца для HTTP `POST /approvals/{id}/confirm` и `/reject` (можно оставить пустым, чтобы подтверждать действия **только** inline-кнопками в Telegram от `OWNER_TELEGRAM_ID`).
- `MAIL_ALLOWLIST` / `MAIL_BLOCKLIST` / `MAIL_PASSWORDS_JSON` — 3 разрешённых и 2 заблокированных ящика с Gmail App Passwords (см. `README.md`).
- `TG_BOT_TOKEN`, `OWNER_TELEGRAM_ID`, `TG_CHANNEL_USERNAME`, `TG_POLLING_ENABLED=true`.
- Для голосовых (опционально): `WHISPER_ENABLED=true`, `WHISPER_BASE_URL=http://whisper:8000`.

## 2. Запуск и управление в Docker

```bash
# Базовый запуск (только контейнер hub на 127.0.0.1:8787)
docker compose up -d --build

# Запуск вместе с локальным Whisper для голосовых
docker compose --profile whisper up -d --build

# Логи и статус
docker compose ps
docker compose logs -f hub

# Проверка здоровья
curl -fsS http://127.0.0.1:8787/health
# Ожидается: {"status":"ok","version":"0.1.0"}
```

> На Linux перед первым запуском создайте каталоги и согласуйте UID/GID:
> `export HUB_UID=$(id -u) HUB_GID=$(id -g) && mkdir -p data docs/specs`

Обновление после правок кода (при остановке `APScheduler` делает `shutdown(wait=True)`):

```bash
docker compose up -d --build
```

Подключение MCP-клиента к контейнеру:
- **Streamable HTTP:** `http://127.0.0.1:8787/mcp` с заголовком `Authorization: Bearer <HUB_API_KEY>`.

## 3. Локальный онлайн-бэкап и восстановление SQLite WAL

Создание бэкапа прямо на работающем контейнере (через `sqlite3.Connection.backup()` + `PRAGMA integrity_check` + `PRAGMA wal_checkpoint(TRUNCATE)`):

```bash
docker compose exec hub python scripts/backup_db.py \
  --db /app/data/hub.db \
  --out /app/data/backups \
  --keep 14
```

Восстановление из бэкапа:

```bash
docker compose down
cp ./data/backups/hub-YYYYMMDDTHHMMSSZ.db ./data/hub.db
rm -f ./data/hub.db-wal ./data/hub.db-shm
docker compose up -d
curl -fsS http://127.0.0.1:8787/health
```

## 4. E2E чек-лист приёмки

- [ ] **Fail-closed старт:** запуск без `.env` или с плейсхолдерным/коротким `HUB_API_KEY` завершается ошибкой.
- [ ] **Health:** `GET /health` возвращает `200` за `< 2 с` (`{"status":"ok","version":"..."}`, без списка таблиц); `GET /health/details` требует `HUB_API_KEY` и показывает `journal_mode: "wal"`, `table_count: 9`, `schema_version: 2`.
- [ ] **Разделение прав:** `GET /rules/effective` без ключа → `401`; `POST /approvals/{id}/confirm` с `HUB_API_KEY` → `403`; подтверждение с `OWNER_CONFIRM_TOKEN` или inline-кнопкой в Telegram → `200`.
- [ ] **Почта:** запрос ящика из `MAIL_BLOCKLIST` или вне `MAIL_ALLOWLIST` → `403` + запись в `audit_log` с замаскированным email; `POST /mail/sync` работает строго read-only (`readonly=True`, `BODY.PEEK[]`) и идемпотентно.
- [ ] **Ledger & Rules:** повторный `POST /ledger/items` с тем же `source_ref` или подпиской → `created: false`; `soft-delete` без `confirm_token` → `403`; `POST /tg/notify` с клиентским `now_iso` → `422`.
- [ ] **Telegram & Whisper:** чужой `chat_id` молча игнорируется; локальный polling (`tg_polling_active: true` при заданном `TG_BOT_TOKEN`) принимает текст/голос и inline-кнопки; `POST /tg/channel/publish` без подтверждённого `approval_id` → `403`, сбой отправки не сжигает токен.
- [ ] **Antigravity Dispatch & MCP:** `POST /mcp` без Bearer → `401`, `confirm_approval` отсутствует в `tools/list`; `stage_tool_request` создаёт `draft` локально с веткой `feat/<slug>`; подмена `channel` после подтверждения → `403`.
- [ ] **Аудит и бэкап:** `UPDATE`/`DELETE` в `audit_log` запрещены триггерами SQLite; `backup_db.py` внутри read-only контейнера возвращает `integrity: "ok"`.
