# Production Deployment Runbook & E2E Acceptance Checklist

## 1. Подготовка секретов (`.env`)

Все персональные данные, адреса почты, токены и ключи хранятся **только** в локальном `.env` (файл в `.gitignore`):

```bash
cp .env.example .env
chmod 600 .env  # на Linux/macOS
```

Сгенерируйте два **разных** криптостойких токена (`>= 32` символов):

```bash
python -c "import secrets; print('HUB_API_KEY=' + secrets.token_urlsafe(32)); print('OWNER_CONFIRM_TOKEN=' + secrets.token_urlsafe(32))"
```

Обязательные и рекомендуемые переменные:
- `HUB_API_KEY` — ключ для AI-агентов (REST + `/mcp`). Не имеет прав подтверждать approvals.
- `OWNER_CONFIRM_TOKEN` — отдельный ключ владельца только для `POST /approvals/{id}/confirm` и `/reject` (можно оставить пустым, чтобы подтверждения работали **исключительно** через inline-кнопки в Telegram от `OWNER_TELEGRAM_ID`).
- `MAIL_ALLOWLIST` / `MAIL_BLOCKLIST` / `MAIL_PASSWORDS_JSON` — 3 разрешённых и 2 заблокированных ящика с Gmail App Passwords (см. `README.md`).
- `TG_BOT_TOKEN`, `OWNER_TELEGRAM_ID`, `TG_CHANNEL_USERNAME`, `TG_POLLING_ENABLED=true` (для локального ПК без публичного HTTPS).
- Если нужен голосовой ввод: `WHISPER_ENABLED=true`, `WHISPER_BASE_URL=http://whisper:8000`.

## 2. Деплой

### Локальный ПК (Docker Desktop / Linux)

```bash
# На Linux предварительно согласуйте UID/GID владельца ./data:
export HUB_UID=$(id -u) HUB_GID=$(id -g)
mkdir -p data docs/specs

docker compose up -d --build
# Или с локальным Whisper для голосовых:
docker compose --profile whisper up -d --build
```

Проверка:
```bash
curl -fsS http://127.0.0.1:8787/health
# Ожидается: {"status":"ok","version":"0.1.0"}
```

### Linux VPS + Tailscale / WireGuard

1. **Никогда не открывайте порт `8787` наружу** (`docker-compose.yml` слушает строго `127.0.0.1:8787`).
2. Для доступа с личного ПК используйте SSH-туннель (`ssh -L 8787:127.0.0.1:8787 user@vps`) или Tailscale Serve (только внутри tailnet).
3. Если используется Telegram webhook вместо `TG_POLLING_ENABLED=true`, проксируйте только `/tg/webhook` через HTTPS reverse-proxy и **обязательно** задайте `TG_WEBHOOK_SECRET` (fallback на Bearer отключён).
4. Обновление: `git pull && docker compose up -d --build` (при остановке `APScheduler` выполняет `shutdown(wait=True)`).

## 3. Онлайн-бэкапы и восстановление SQLite WAL

### Ручной онлайн-бэкап (безопасно на работающем сервисе)

```bash
docker compose exec hub python scripts/backup_db.py \
  --db /app/data/hub.db \
  --out /app/data/backups \
  --keep 14
```

Скрипт использует `sqlite3.Connection.backup()`, проверяет `PRAGMA integrity_check == ok`, выполняет `PRAGMA wal_checkpoint(TRUNCATE)` и хранит 14 последних копий.

### Ежедневный cron на Linux VPS (03:30)

```cron
30 3 * * * cd /opt/assistant-hub && docker compose exec -T hub python scripts/backup_db.py --db /app/data/hub.db --out /app/data/backups --keep 14 >> /var/log/assistant-hub-backup.log 2>&1
```

### Восстановление из бэкапа

```bash
docker compose down
cp ./data/backups/hub-YYYYMMDDTHHMMSSZ.db ./data/hub.db
rm -f ./data/hub.db-wal ./data/hub.db-shm
docker compose up -d
curl -fsS http://127.0.0.1:8787/health
```

## 4. E2E чек-лист приёмки перед продакшн-запуском

- [ ] **Fail-closed старт:** попытка запустить контейнер без `.env` или с дефолтным `HUB_API_KEY` завершается ошибкой.
- [ ] **Health:** `GET /health` возвращает `200` за `< 2 с` с `{"status":"ok","version":"..."}` без списка таблиц БД; `GET /health/details` требует Bearer `HUB_API_KEY` и показывает `journal_mode: "wal"`, `table_count: 9`, `schema_version: 2`.
- [ ] **Авторизация и разделение ролей:**
  - `GET /rules/effective` без ключа → `401`.
  - `POST /approvals/{id}/confirm` с обычным `HUB_API_KEY` → `403` (`owner_token_required`).
  - Подтверждение с `OWNER_CONFIRM_TOKEN` или inline-кнопкой в Telegram от `OWNER_TELEGRAM_ID` → `200`.
- [ ] **Почта (allowlist & read-only):**
  - Запрос любого ящика из `MAIL_BLOCKLIST` или вне `MAIL_ALLOWLIST` → `403` + запись в `audit_log` с замаскированным email.
  - `POST /mail/sync` не помечает письма прочитанными (`readonly=True`, `BODY.PEEK[]`) и не создаёт дублей при повторном запуске.
- [ ] **Ledger & Rules:**
  - Повторный `POST /ledger/items` с тем же `source_ref` или подпиской возвращает `created: false`.
  - `PATCH /ledger/items/{id}` со `status: "deleted"` без `confirm_token` → `403`.
  - `POST /tg/notify` с клиентским полем `now_iso` → `422`.
- [ ] **Telegram & Whisper:**
  - Сообщение боту от чужого `chat_id` молча игнорируется и не попадает в `/tg/inbox`.
  - Голосовое от владельца транскрибируется (при включённом Whisper) либо сохраняет `voice_file_id` при недоступности Whisper.
  - `POST /tg/channel/publish` без подтверждённого `approval_id` → `403`; при сбое сети токен не сгорает; после успешной публикации повторное использование → `403`.
- [ ] **Antigravity Dispatch & MCP:**
  - `POST /mcp` без Bearer → `401`; `tools/list` не содержит `confirm_approval`.
  - `stage_tool_request` создаёт `status: "draft"` локально без внешних вызовов и с веткой `feat/<slug>`.
  - Подмена `channel` после подтверждения → `403`; `mark_tool_request_done` принимает только `https://github.com/<owner>/<repo>/pull/<n>`.
- [ ] **Аудит и бэкап:** `UPDATE`/`DELETE` в `audit_log` блокируются SQLite-триггерами; `backup_db.py` создаёт валидный бэкап с `integrity: "ok"`.
