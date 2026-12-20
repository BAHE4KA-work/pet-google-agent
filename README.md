# Personal Assistant Hub (`assistant-hub`)

Модульный self-hosted бэкенд для личного ИИ-ассистента на Python 3.12, FastAPI, SQLite (WAL) и MCP (stdio + Streamable HTTP).

## Модули

1. **`mail_bridge`** (read-only IMAP) — агрегация разрешённых почтовых ящиков строго из `MAIL_ALLOWLIST` (fail-closed) с жёсткой блокировкой `MAIL_BLOCKLIST` (`403` + `audit_log`), инкрементальный синк по `UIDVALIDITY/UID`, дедупликация по `Message-ID`, очистка HTML и классификация сигналов (`ticket`, `billing`, `uni`, `terms`, `noise`).
2. **`ledger`** — реестр обязательств (`deadline`, `exam`, `subscription`, `ticket`, `milestone`) с `project_tag`, `source_ref`, `dedupe_key`, нормализацией в заданный часовой пояс (по умолчанию `Europe/Moscow`) и защитой от смешивания проектов. Удаление — только `soft-delete` через одноразовый `confirm_token`.
3. **`tg_gateway`** — приём текста и голосовых в `tg_inbox` строго от `OWNER_TELEGRAM_ID`, очередь пушей с учётом тихих часов и `idempotency_key`, read-only кэш подключённого Telegram-канала, постинг в канал строго через черновик + подтверждённый `approval_id` (TTL 10 мин).
4. **`dev_pulse`** (read-only) — кэш и diff-снимки GitHub, Modrinth, Hugging Face и ручных квот с поддержкой `ETag`/`If-Modified-Since` и экспоненциальным backoff при `429`.
5. **`rules_engine`** — единые правила (`quiet_hours`, `muted_senders`, `priority_topics`, `autonomy_mode`, `banned_mashups`) и оценка действий с приоритетом `deny > require_confirm > queue > allow`.
6. **`antigravity_dispatch`** — очередь ТЗ на новые инструменты (`draft → approved → dispatched → done | rejected`), безопасный `stage_tool_request` без внешних вызовов, отправка карточки ревью в Telegram и gated `dispatch_tool_request` с адаптерами `github_spec` (`docs/specs/<slug>.md` + опционально GitHub Issue), `telegram_prompt`, `local_bridge` (localhost only) и `mock`.

## Быстрый старт

### 1. Настройка `.env`

Все адреса почты, списки allowlist/blocklist, токены, Telegram ID и ники задаются **только** в локальном `.env` (в `.gitignore`, никогда не коммитится):

```bash
cp .env.example .env
```

Сгенерируй `HUB_API_KEY`:

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Заполни нужные переменные в `.env`:
- `HUB_API_KEY` — обязательный Bearer-ключ (`>= 32` символов, без плейсхолдеров) для REST API и Streamable HTTP MCP.
- `OWNER_CONFIRM_TOKEN` — отдельный токен владельца (`>= 32` символов, отличный от `HUB_API_KEY`) для HTTP `POST /approvals/{id}/confirm` и `/reject`. Если не задан — подтверждения работают только через inline-кнопки в Telegram (`OWNER_TELEGRAM_ID`).
- `MAIL_ALLOWLIST`, `MAIL_BLOCKLIST`, `MAIL_PASSWORDS_JSON` — разрешённые/заблокированные ящики и App Passwords для read-only IMAP (или `MAIL_MOCK_MODE=true` для локальной отладки).
- `MAIL_UNI_KEYWORDS` — опциональные дополнительные ключевые слова/домены вашего учебного заведения.
- `TG_BOT_TOKEN`, `OWNER_TELEGRAM_ID`, `TG_CHANNEL_USERNAME` — для Telegram-бота (работает локально через `TG_POLLING_ENABLED=true` без публичного webhook; или `TG_MOCK_MODE=true`).
- `WHISPER_ENABLED`, `WHISPER_BASE_URL`, `WHISPER_MODEL` — опциональная транскрипция голосовых через `faster-whisper-server` (профиль `whisper` в Compose).
- `PULSE_GITHUB_USER`, `PULSE_MODRINTH_USER`, `PULSE_HF_USER` + опциональные read-only токены `PULSE_GITHUB_TOKEN`, `PULSE_HF_TOKEN` (или `PULSE_MOCK_MODE=true`).
- `GITHUB_DISPATCH_REPO`, `GITHUB_DISPATCH_TOKEN` — опциональный репозиторий (`owner/repo`) и scoped-токен только для Issues / веток `feat/*`.

### Почта: осознанный выбор IMAP App Passwords (без OAuth2)

Модуль `mail_bridge` сознательно использует `IMAP4_SSL` с **Gmail App Passwords** вместо OAuth2 (`XOAUTH2`):
- **Local-first без веб-коллбэков:** не нужен Google Cloud Console проект, верификация OAuth-приложения и цикл обновления refresh-токенов.
- **Жёсткий read-only на уровне протокола:** соединение открывает `INBOX` с `readonly=True` и читает письма через `BODY.PEEK[]` (флаги `\Seen`, `STORE`, `EXPUNGE` не используются).
- **Безопасная настройка 3 разрешённых и 2 заблокированных ящиков (строго в локальном `.env`):**
  1. Включите 2FA в нужных Google-аккаунтах и создайте отдельный App Password (16 символов) для каждого из 3 разрешённых ящиков.
  2. Пропишите в `.env`:
     ```dotenv
     MAIL_ALLOWLIST=primary@example.com,study@example.com,work@example.com
     MAIL_BLOCKLIST=secondary1@example.com,secondary2@example.com
     MAIL_PASSWORDS_JSON={"primary@example.com":"xxxx xxxx xxxx xxxx","study@example.com":"yyyy yyyy yyyy yyyy","work@example.com":"zzzz zzzz zzzz zzzz"}
     ```
  3. Не добавляйте реальные адреса и пароли в репозиторий — `.env` находится в `.gitignore`, а пересечение `MAIL_ALLOWLIST` и `MAIL_BLOCKLIST` блокируется при старте.

### 2. Запуск через Docker Compose (основной способ)

```bash
# Базовый запуск на 127.0.0.1:8787
docker compose up -d --build

# С локальной транскрипцией голосовых (faster-whisper)
docker compose --profile whisper up -d --build

curl http://127.0.0.1:8787/health
```

Контейнер работает в hardened-режиме (`read_only`, `cap_drop: ALL`, non-root `hub`), порт проброшен строго на `127.0.0.1:8787`, база хранится в `./data/hub.db` (SQLite WAL). Подробный чек-лист запуска и онлайн-бэкапов — в [docs/RUNBOOK.md](docs/RUNBOOK.md).

### 3. Подключение MCP-клиента

- **Streamable HTTP** (встроен в Docker-контейнер): `http://127.0.0.1:8787/mcp` с заголовком `Authorization: Bearer <HUB_API_KEY>`.
- **Stdio** (опционально для локальных dev-утилит без Docker): `uv run hub-mcp`.

### 4. Тесты (dev)

```bash
uv sync --frozen --extra dev
uv run ruff check src tests scripts
uv run pytest -v
```
