"""Telegram Inbox & Notification Gateway (tg-gateway)."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

import httpx

from hub.config import Settings
from hub.db import Database
from hub.modules.rules_engine import RulesEngineService
from hub.security import HubError, NotFoundError, RuleDeniedError, SecurityService, ValidationHubError

TranscriberFn = Callable[[str], str]


class TelegramTransport(Protocol):
    def send_message(
        self,
        *,
        chat_id: int | str,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...

    def send_channel_post(
        self,
        *,
        channel: str,
        text: str,
    ) -> dict[str, Any]: ...

    def get_updates(
        self,
        *,
        offset: int | None = None,
        timeout: int = 25,
    ) -> list[dict[str, Any]]: ...

    def answer_callback_query(
        self,
        *,
        callback_query_id: str,
        text: str = "",
    ) -> dict[str, Any]: ...

    def download_file(self, *, file_id: str) -> tuple[bytes, str]: ...


class BotApiTelegramTransport:
    """Minimal httpx Telegram Bot API transport."""

    def __init__(self, settings: Settings, client: httpx.Client | None = None) -> None:
        self.settings = settings
        self._client = client

    def _base_url(self) -> str:
        token = self.settings.tg_bot_token.get_secret_value() if self.settings.tg_bot_token else ""
        if not token:
            raise RuntimeError("TG_BOT_TOKEN is not configured.")
        return f"https://api.telegram.org/bot{token}"

    def _post(
        self,
        method: str,
        payload: dict[str, Any],
        *,
        timeout: float = 15.0,
    ) -> Any:
        url = f"{self._base_url()}/{method}"
        if self._client is not None:
            resp = self._client.post(url, json=payload, timeout=timeout)
        else:
            with httpx.Client(timeout=timeout) as client:
                resp = client.post(url, json=payload)
        resp.raise_for_status()
        data = resp.json()
        if not data.get("ok"):
            raise RuntimeError(f"Telegram API error on {method}: {data.get('description')}")
        return data.get("result")

    def send_message(
        self,
        *,
        chat_id: int | str,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"chat_id": chat_id, "text": text}
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        return dict(self._post("sendMessage", payload) or {})

    def send_channel_post(self, *, channel: str, text: str) -> dict[str, Any]:
        target = channel if channel.startswith("@") or channel.lstrip("-").isdigit() else f"@{channel}"
        return dict(self._post("sendMessage", {"chat_id": target, "text": text}) or {})

    def get_updates(
        self,
        *,
        offset: int | None = None,
        timeout: int = 25,
    ) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {
            "timeout": timeout,
            "allowed_updates": ["message", "channel_post", "callback_query"],
        }
        if offset is not None:
            payload["offset"] = offset
        result = self._post("getUpdates", payload, timeout=float(timeout) + 10.0)
        return list(result) if isinstance(result, list) else []

    def answer_callback_query(
        self,
        *,
        callback_query_id: str,
        text: str = "",
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"callback_query_id": callback_query_id}
        if text:
            payload["text"] = text[:180]
        res = self._post("answerCallbackQuery", payload)
        return {"ok": bool(res)}

    def download_file(self, *, file_id: str) -> tuple[bytes, str]:
        token = self.settings.tg_bot_token.get_secret_value() if self.settings.tg_bot_token else ""
        if not token:
            raise RuntimeError("TG_BOT_TOKEN is not configured.")
        info = dict(self._post("getFile", {"file_id": file_id}) or {})
        file_path = str(info.get("file_path") or "").strip()
        if not file_path:
            raise RuntimeError(f"Telegram getFile returned no file_path for {file_id}")
        download_url = f"https://api.telegram.org/file/bot{token}/{file_path.lstrip('/')}"
        if self._client is not None:
            resp = self._client.get(download_url, timeout=30.0)
        else:
            with httpx.Client(timeout=30.0) as client:
                resp = client.get(download_url)
        resp.raise_for_status()
        filename = Path(file_path).name or "voice.ogg"
        return resp.content, filename


class MockTelegramTransport:
    """In-memory mock transport for tests and offline development."""

    def __init__(self) -> None:
        self.sent_messages: list[dict[str, Any]] = []
        self.channel_posts: list[dict[str, Any]] = []
        self.pending_updates: list[dict[str, Any]] = []
        self.answered_callbacks: list[dict[str, Any]] = []
        self.mock_files: dict[str, tuple[bytes, str]] = {}
        self._seq = 1000

    def send_message(
        self,
        *,
        chat_id: int | str,
        text: str,
        reply_markup: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._seq += 1
        record = {
            "message_id": self._seq,
            "chat_id": chat_id,
            "text": text,
            "reply_markup": reply_markup,
        }
        self.sent_messages.append(record)
        return record

    def send_channel_post(self, *, channel: str, text: str) -> dict[str, Any]:
        self._seq += 1
        record = {
            "message_id": self._seq,
            "channel": channel,
            "text": text,
        }
        self.channel_posts.append(record)
        return record

    def get_updates(
        self,
        *,
        offset: int | None = None,
        timeout: int = 25,
    ) -> list[dict[str, Any]]:
        _ = timeout
        if offset is None:
            batch = list(self.pending_updates)
        else:
            batch = [u for u in self.pending_updates if int(u.get("update_id", 0)) >= offset]
        return batch

    def answer_callback_query(
        self,
        *,
        callback_query_id: str,
        text: str = "",
    ) -> dict[str, Any]:
        record = {"callback_query_id": callback_query_id, "text": text}
        self.answered_callbacks.append(record)
        return {"ok": True}

    def download_file(self, *, file_id: str) -> tuple[bytes, str]:
        if file_id in self.mock_files:
            return self.mock_files[file_id]
        return b"OggS-mock-audio", f"{file_id}.ogg"


class WhisperTranscriber:
    """HTTP client for faster-whisper-server (/v1/audio/transcriptions)."""

    def __init__(
        self,
        settings: Settings,
        transport: TelegramTransport,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.settings = settings
        self.transport = transport
        self._http_client = http_client

    def __call__(self, file_id: str) -> str:
        audio_bytes, filename = self.transport.download_file(file_id=file_id)
        url = f"{self.settings.whisper_base_url.rstrip('/')}/v1/audio/transcriptions"
        files = {"file": (filename, audio_bytes, "audio/ogg")}
        data = {"model": self.settings.whisper_model}
        timeout = self.settings.whisper_timeout_seconds

        if self._http_client is not None:
            resp = self._http_client.post(url, files=files, data=data, timeout=timeout)
        else:
            with httpx.Client(timeout=timeout) as client:
                resp = client.post(url, files=files, data=data)
        resp.raise_for_status()
        content_type = resp.headers.get("content-type", "").lower()
        if "application/json" in content_type:
            return str(resp.json().get("text") or "").strip()
        return resp.text.strip()


def _extract_tags(text: str) -> list[str]:
    tags: list[str] = []
    for match in re.findall(r"#([A-Za-zА-Яа-я0-9_-]{2,32})", text):
        tag = match.lower()
        if tag not in tags:
            tags.append(tag)

    text_l = text.lower()
    heuristics = {
        "uni": ("университет", "вуз", "сессия", "экзамен", "зачет", "зачёт", "пара", "деканат"),
        "subscription": ("подписка", "продление", "списание", "тариф"),
        "deadline": ("дедлайн", "сдать", "до ", "deadline"),
        "ticket": ("тикет", "поддержка", "обращение"),
    }
    for tag, words in heuristics.items():
        if any(w in text_l for w in words) and tag not in tags:
            tags.append(tag)
    return tags


def _suggest_ledger_entry(text: str, tags: list[str]) -> dict[str, Any] | None:
    if not text.strip():
        return None
    if "uni" in tags:
        item_type = "exam" if any(k in text.lower() for k in ("экзамен", "зачет", "зачёт")) else "deadline"
        return {"type": item_type, "project_tag": "uni", "title": text.strip()[:120]}
    if "subscription" in tags:
        return {"type": "subscription", "project_tag": "personal", "title": text.strip()[:120]}
    if "deadline" in tags:
        return {"type": "deadline", "project_tag": "general", "title": text.strip()[:120]}
    if "ticket" in tags:
        return {"type": "ticket", "project_tag": "general", "title": text.strip()[:120]}
    return None


class TelegramGatewayService:
    """Owner-only Telegram inbox, quiet-hours push queue, read-only channel feed, and gated posting."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        security: SecurityService,
        rules: RulesEngineService,
        transport: TelegramTransport | None = None,
        transcriber: TranscriberFn | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.security = security
        self.rules = rules
        if transport is not None:
            self.transport: TelegramTransport = transport
        elif settings.tg_mock_mode or not settings.tg_bot_token:
            self.transport = MockTelegramTransport()
        else:
            self.transport = BotApiTelegramTransport(settings)
        self.transcriber = transcriber

    def _is_owner(self, sender_id: int | None) -> bool:
        return (
            sender_id is not None
            and self.settings.owner_telegram_id > 0
            and int(sender_id) == int(self.settings.owner_telegram_id)
        )

    def should_run_polling(self) -> bool:
        token = self.settings.tg_bot_token.get_secret_value().strip() if self.settings.tg_bot_token else ""
        return bool(self.settings.tg_polling_enabled and not self.settings.tg_mock_mode and token)

    def _safe_answer_callback(self, callback_query_id: str | None, text: str) -> None:
        if not callback_query_id:
            return
        try:
            self.transport.answer_callback_query(callback_query_id=callback_query_id, text=text)
        except Exception:
            pass

    def poll_once(
        self,
        offset: int | None = None,
        *,
        timeout: int | None = None,
        actor: str = "tg_polling",
    ) -> tuple[int | None, list[dict[str, Any]]]:
        """Fetch one batch of updates via Bot API getUpdates and process them locally."""
        poll_timeout = timeout if timeout is not None else self.settings.tg_polling_timeout_seconds
        updates = self.transport.get_updates(offset=offset, timeout=poll_timeout)
        next_offset = offset
        results: list[dict[str, Any]] = []

        for update in updates:
            update_id = update.get("update_id")
            if update_id is not None:
                candidate = int(update_id) + 1
                next_offset = candidate if next_offset is None else max(next_offset, candidate)

            try:
                res = self.ingest_update(update, actor=actor)
                results.append(res)
            except Exception as exc:
                # Never let a single failed/expired callback stall offset advancement
                self.security.record_audit(
                    actor=actor,
                    tool="tg_poll_update",
                    access_level="write",
                    target=f"update:{update_id}",
                    result=f"error:{type(exc).__name__}",
                )
                results.append(
                    {
                        "ignored": False,
                        "update_id": update_id,
                        "error": type(exc).__name__,
                        "detail": str(exc) if isinstance(exc, HubError) else "Failed to process update",
                    }
                )

        return next_offset, results

    def ingest_update(self, update: dict[str, Any], *, actor: str = "tg_webhook") -> dict[str, Any]:
        """Process incoming Telegram Bot API update (DM, voice, channel_post, or owner callback)."""
        # 1. Read-only mirror of channel_post from the configured channel
        if "channel_post" in update and isinstance(update["channel_post"], dict):
            return self._ingest_channel_post(update["channel_post"], actor=actor)

        # 2. Inline callback approval/rejection/task_ack strictly from OWNER_TELEGRAM_ID
        if "callback_query" in update and isinstance(update["callback_query"], dict):
            cb = update["callback_query"]
            cb_id = str(cb.get("id") or "").strip() or None
            sender_id = (cb.get("from") or {}).get("id")
            if not self._is_owner(sender_id):
                self.security.record_audit(
                    actor=actor,
                    tool="tg_callback",
                    access_level="gated",
                    target=f"chat:{sender_id}",
                    result="deny:foreign_telegram_user",
                )
                return {"ignored": True, "reason": "foreign_sender"}

            data = str(cb.get("data") or "").strip()
            if data.startswith("approve:"):
                apr_id = data.removeprefix("approve:").strip()
                try:
                    confirmed = self.security.confirm_approval(
                        apr_id, actor=f"tg_owner:{sender_id}"
                    )
                except HubError as exc:
                    self._safe_answer_callback(cb_id, exc.detail)
                    raise
                self._safe_answer_callback(cb_id, "Одобрено")
                return {"ignored": False, "action": "approved", "approval": confirmed}
            if data.startswith("reject:"):
                apr_id = data.removeprefix("reject:").strip()
                try:
                    rejected = self.security.reject_approval(
                        apr_id, actor=f"tg_owner:{sender_id}"
                    )
                except HubError as exc:
                    self._safe_answer_callback(cb_id, exc.detail)
                    raise
                self._safe_answer_callback(cb_id, "Отклонено")
                return {"ignored": False, "action": "rejected", "approval": rejected}
            if data.startswith("task_ack:"):
                raw_req_id = data.removeprefix("task_ack:").strip()
                if not raw_req_id.isdigit():
                    self._safe_answer_callback(cb_id, "Некорректный ID задачи")
                    raise ValidationHubError(f"Invalid task_ack request id: '{raw_req_id}'")
                req_id = int(raw_req_id)
                self.security.record_audit(
                    actor=f"tg_owner:{sender_id}",
                    tool="tg_task_ack",
                    access_level="write",
                    target=f"dispatch:{req_id}",
                    result="ok:acknowledged",
                )
                self._safe_answer_callback(cb_id, f"Задача #{req_id} принята в работу")
                return {"ignored": False, "action": "task_ack", "request_id": req_id}

            self._safe_answer_callback(cb_id, "Неизвестное действие")
            return {"ignored": True, "reason": "unknown_callback"}

        # 3. Direct message to bot — strictly from OWNER_TELEGRAM_ID
        message = update.get("message")
        if not isinstance(message, dict):
            return {"ignored": True, "reason": "unsupported_update"}

        sender_id = (message.get("from") or {}).get("id")
        chat_id = (message.get("chat") or {}).get("id")
        if not self._is_owner(sender_id):
            self.security.record_audit(
                actor=actor,
                tool="tg_ingest",
                access_level="write",
                target=f"chat:{chat_id}:from:{sender_id}",
                result="deny:ignored_foreign_chat",
            )
            return {"ignored": True, "reason": "foreign_sender"}

        raw_msg_id = message.get("message_id")
        tg_msg_key = f"msg:{raw_msg_id}" if raw_msg_id is not None else f"msg:{uuid.uuid4().hex}"
        now_iso = self.db.now_iso()

        voice = message.get("voice")
        voice_file_id: str | None = None
        transcription_error: str | None = None
        if isinstance(voice, dict) and voice.get("file_id"):
            kind = "voice"
            voice_file_id = str(voice["file_id"])
            raw_text = str(message.get("caption") or "").strip()
            if self.transcriber is not None:
                try:
                    transcript = self.transcriber(voice_file_id)
                    if transcript:
                        raw_text = transcript.strip()
                except Exception as exc:
                    # Preserve original voice_file_id when transcription fails (per TZ edge case)
                    transcription_error = str(exc)
        else:
            kind = "text"
            raw_text = str(message.get("text") or message.get("caption") or "").strip()

        tags = _extract_tags(raw_text)
        if transcription_error:
            tags.append("transcription_pending")

        with self.db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO tg_inbox (
                    tg_msg_id, kind, raw_text, voice_file_id, tags_json, status, created_at
                )
                VALUES (?, ?, ?, ?, ?, 'new', ?)
                """,
                (
                    tg_msg_key,
                    kind,
                    raw_text,
                    voice_file_id,
                    json.dumps(tags, ensure_ascii=False),
                    now_iso,
                ),
            )
            created = cur.rowcount == 1
            row = dict(
                conn.execute(
                    """
                    SELECT id, tg_msg_id, kind, raw_text, voice_file_id, tags_json, status, created_at
                    FROM tg_inbox
                    WHERE tg_msg_id = ?
                    """,
                    (tg_msg_key,),
                ).fetchone()
            )

        self.security.record_audit(
            actor=f"tg_owner:{sender_id}",
            tool="tg_ingest",
            access_level="write",
            target=f"tg_inbox:{row['id']}",
            result=f"ok:kind={kind},created={created}",
        )
        return {
            "ignored": False,
            "created": created,
            "item": {
                "id": int(row["id"]),
                "kind": row["kind"],
                "text": row["raw_text"],
                "voice_file_id": row["voice_file_id"],
                "tags": json.loads(row["tags_json"]),
                "status": row["status"],
                "created_at": row["created_at"],
            },
            "transcription_error": transcription_error,
            "suggested_ledger": _suggest_ledger_entry(raw_text, tags),
        }

    def _ingest_channel_post(self, post: dict[str, Any], *, actor: str) -> dict[str, Any]:
        chat = post.get("chat") or {}
        username = str(chat.get("username") or "").lstrip("@").lower()
        chat_id_str = str(chat.get("id") or "")
        expected_user = self.settings.tg_channel_username.lstrip("@").lower()
        expected_id = (self.settings.tg_channel_id or "").strip()

        if username != expected_user and (not expected_id or chat_id_str != expected_id):
            return {"ignored": True, "reason": "other_channel"}

        post_id = str(post.get("message_id") or uuid.uuid4().hex)
        text = str(post.get("text") or post.get("caption") or "").strip()
        media_kind = "text"
        for mk in ("photo", "video", "document", "audio", "voice", "animation"):
            if post.get(mk):
                media_kind = mk
                break

        now_iso = self.db.now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO channel_posts (post_id, text, media_kind, status, approval_id, published_at, synced_at)
                VALUES (?, ?, ?, 'synced', NULL, ?, ?)
                ON CONFLICT(post_id) DO UPDATE SET
                    text = excluded.text,
                    media_kind = excluded.media_kind,
                    synced_at = excluded.synced_at
                """,
                (post_id, text, media_kind, now_iso, now_iso),
            )
        self.security.record_audit(
            actor=actor,
            tool="tg_channel_sync",
            access_level="read-only",
            target=f"@{expected_user}:{post_id}",
            result="ok",
        )
        return {"ignored": False, "cached_post_id": post_id}

    def list_inbox(
        self,
        *,
        status: str = "new",
        limit: int = 50,
        actor: str = "api",
    ) -> dict[str, Any]:
        if status not in {"new", "processed", "all"}:
            raise ValidationHubError("status must be one of: new, processed, all")
        safe_limit = max(1, min(limit, 200))

        clauses = ["kind IN ('text', 'voice')"]
        params: list[Any] = []
        if status != "all":
            clauses.append("status = ?")
            params.append(status)

        sql = f"""
            SELECT id, kind, raw_text, voice_file_id, tags_json, status, created_at
            FROM tg_inbox
            WHERE {' AND '.join(clauses)}
            ORDER BY id DESC
            LIMIT ?
        """
        params.append(safe_limit)
        with self.db.connection() as conn:
            rows = conn.execute(sql, params).fetchall()

        items = [
            {
                "id": int(r["id"]),
                "kind": r["kind"],
                "text": r["raw_text"],
                "voice_file_id": r["voice_file_id"],
                "tags": json.loads(r["tags_json"]),
                "status": r["status"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]
        self.security.record_audit(
            actor=actor,
            tool="tg_list_inbox",
            access_level="read-only",
            target=f"status={status}",
            result=f"ok:count={len(items)}",
        )
        return {"items": items, "count": len(items)}

    def mark_inbox_processed(self, item_id: int, *, actor: str = "api") -> dict[str, Any]:
        with self.db.transaction() as conn:
            cur = conn.execute(
                """
                UPDATE tg_inbox
                SET status = 'processed'
                WHERE id = ? AND kind IN ('text', 'voice')
                """,
                (item_id,),
            )
            if cur.rowcount == 0:
                raise NotFoundError(f"Telegram inbox item {item_id} not found.")
            row = dict(
                conn.execute(
                    """
                    SELECT id, kind, raw_text, voice_file_id, tags_json, status, created_at
                    FROM tg_inbox WHERE id = ?
                    """,
                    (item_id,),
                ).fetchone()
            )
        self.security.record_audit(
            actor=actor,
            tool="tg_mark_processed",
            access_level="write",
            target=f"tg_inbox:{item_id}",
            result="ok",
        )
        return {
            "id": int(row["id"]),
            "kind": row["kind"],
            "text": row["raw_text"],
            "voice_file_id": row["voice_file_id"],
            "tags": json.loads(row["tags_json"]),
            "status": row["status"],
            "created_at": row["created_at"],
        }

    def get_channel_feed(self, *, limit: int = 20, actor: str = "api") -> dict[str, Any]:
        safe_limit = max(1, min(limit, 100))
        with self.db.connection() as conn:
            rows = conn.execute(
                """
                SELECT id, post_id, text, media_kind, status, published_at, synced_at
                FROM channel_posts
                WHERE status IN ('synced', 'published')
                ORDER BY COALESCE(published_at, synced_at) DESC, id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()

        posts = [dict(r) for r in rows]
        self.security.record_audit(
            actor=actor,
            tool="tg_channel_feed",
            access_level="read-only",
            target=f"@{self.settings.tg_channel_username}",
            result=f"ok:count={len(posts)}",
        )
        return {
            "channel": f"@{self.settings.tg_channel_username.lstrip('@')}",
            "posts": posts,
            "count": len(posts),
        }

    def send_push(
        self,
        *,
        text: str,
        urgent: bool = False,
        idempotency_key: str | None = None,
        reply_markup: dict[str, Any] | None = None,
        now_iso: str | None = None,
        actor: str = "api",
    ) -> dict[str, Any]:
        clean_text = text.strip()
        if not clean_text:
            raise ValidationHubError("Push notification text cannot be empty.")

        idem = (idempotency_key or "").strip()
        push_key = f"push:{idem}" if idem else f"push:{uuid.uuid4().hex}"

        if idem:
            with self.db.connection() as conn:
                existing = conn.execute(
                    "SELECT id, status FROM tg_inbox WHERE tg_msg_id = ?",
                    (push_key,),
                ).fetchone()
            if existing is not None:
                self.security.record_audit(
                    actor=actor,
                    tool="tg_send_push",
                    access_level="write",
                    target=push_key,
                    result="ok:deduplicated",
                )
                return {
                    "sent": False,
                    "queued": False,
                    "duplicate": True,
                    "idempotency_key": idem,
                    "existing_status": existing["status"],
                }

        eval_res = self.rules.evaluate(
            action="tg_send_push",
            payload_meta={"urgent": urgent, "now_iso": now_iso, "text": clean_text},
            actor=actor,
        )
        decision = eval_res["decision"]
        if decision == "deny":
            raise RuleDeniedError(eval_res["reason"])

        created_at = self.db.now_iso()
        meta_json = json.dumps({"reply_markup": reply_markup} if reply_markup else {}, ensure_ascii=False)

        if decision == "queue":
            with self.db.transaction() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO tg_inbox (tg_msg_id, kind, raw_text, voice_file_id, tags_json, status, created_at)
                    VALUES (?, 'push_queued', ?, NULL, ?, 'queued', ?)
                    """,
                    (push_key, clean_text, meta_json, created_at),
                )
                queue_id = int(cur.lastrowid or 0)
            self.security.record_audit(
                actor=actor,
                tool="tg_send_push",
                access_level="write",
                target=f"push:{queue_id}",
                result="ok:queued_quiet_hours",
            )
            return {
                "sent": False,
                "queued": True,
                "duplicate": False,
                "queue_id": queue_id,
                "reason": eval_res["reason"],
            }

        # Deliver immediately to OWNER_TELEGRAM_ID
        target_chat = self.settings.owner_telegram_id or 0
        delivery = self.transport.send_message(
            chat_id=target_chat,
            text=clean_text,
            reply_markup=reply_markup,
        )
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO tg_inbox (tg_msg_id, kind, raw_text, voice_file_id, tags_json, status, created_at)
                VALUES (?, 'push_sent', ?, NULL, ?, 'sent', ?)
                """,
                (push_key, clean_text, meta_json, created_at),
            )
        self.security.record_audit(
            actor=actor,
            tool="tg_send_push",
            access_level="write",
            target=f"owner:{target_chat}",
            result="ok:sent",
        )
        return {
            "sent": True,
            "queued": False,
            "duplicate": False,
            "telegram_message_id": delivery.get("message_id"),
        }

    def flush_queued_pushes(self, *, now_iso: str | None = None, actor: str = "scheduler") -> dict[str, Any]:
        """Deliver queued quiet-hours notifications once quiet hours end."""
        eval_res = self.rules.evaluate(
            action="tg_send_push",
            payload_meta={"urgent": False, "now_iso": now_iso},
            actor=actor,
        )
        if eval_res["decision"] != "allow":
            return {"flushed": 0, "skipped_reason": eval_res["reason"]}

        with self.db.connection() as conn:
            rows = conn.execute(
                """
                SELECT id, raw_text, tags_json
                FROM tg_inbox
                WHERE kind = 'push_queued' AND status = 'queued'
                ORDER BY id ASC
                """
            ).fetchall()

        flushed = 0
        target_chat = self.settings.owner_telegram_id or 0
        for row in rows:
            meta = json.loads(row["tags_json"]) if row["tags_json"] else {}
            reply_markup = meta.get("reply_markup") if isinstance(meta, dict) else None
            self.transport.send_message(
                chat_id=target_chat,
                text=row["raw_text"],
                reply_markup=reply_markup,
            )
            with self.db.transaction() as conn:
                conn.execute(
                    "UPDATE tg_inbox SET kind = 'push_sent', status = 'sent' WHERE id = ?",
                    (row["id"],),
                )
            flushed += 1

        if flushed > 0:
            self.security.record_audit(
                actor=actor,
                tool="tg_flush_queue",
                access_level="write",
                target=f"owner:{target_chat}",
                result=f"ok:flushed={flushed}",
            )
        return {"flushed": flushed}

    def create_channel_draft(
        self,
        *,
        text: str,
        media_kind: str = "text",
        actor: str = "api",
    ) -> dict[str, Any]:
        """Safely stage a channel post draft and issue a pending one-time approval_id."""
        clean_text = text.strip()
        if not clean_text:
            raise ValidationHubError("Channel draft text cannot be empty.")

        mashup_violation = self.rules.check_banned_mashup(text=clean_text)
        if mashup_violation:
            self.security.record_audit(
                actor=actor,
                tool="tg_channel_draft",
                access_level="draft",
                target=f"@{self.settings.tg_channel_username}",
                result=f"deny:{mashup_violation}",
            )
            raise RuleDeniedError(mashup_violation)

        draft_post_id = f"draft:{uuid.uuid4().hex[:12]}"
        now_iso = self.db.now_iso()
        with self.db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO channel_posts (post_id, text, media_kind, status, approval_id, published_at, synced_at)
                VALUES (?, ?, ?, 'draft', NULL, NULL, ?)
                """,
                (draft_post_id, clean_text, media_kind.strip() or "text", now_iso),
            )
            draft_id = int(cur.lastrowid or 0)

        approval = self.security.create_approval(
            action="tg_channel_publish",
            payload={"draft_id": draft_id, "text": clean_text, "media_kind": media_kind.strip() or "text"},
            actor=actor,
        )
        with self.db.transaction() as conn:
            conn.execute(
                "UPDATE channel_posts SET approval_id = ? WHERE id = ?",
                (approval["id"], draft_id),
            )

        self.security.record_audit(
            actor=actor,
            tool="tg_channel_draft",
            access_level="draft",
            target=f"draft:{draft_id}",
            result=f"ok:approval_id={approval['id']}",
        )
        return {
            "draft_id": draft_id,
            "post_id": draft_post_id,
            "text": clean_text,
            "media_kind": media_kind.strip() or "text",
            "status": "draft",
            "approval_id": approval["id"],
            "approval_expires_at": approval["expires_at"],
        }

    def publish_channel_draft(
        self,
        *,
        draft_id: int,
        approval_id: str | None,
        actor: str = "api",
    ) -> dict[str, Any]:
        """Gated publication to the configured Telegram channel requiring a confirmed one-time approval_id."""
        with self.db.connection() as conn:
            row = conn.execute(
                """
                SELECT id, post_id, text, media_kind, status, approval_id
                FROM channel_posts
                WHERE id = ?
                """,
                (draft_id,),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"Channel draft {draft_id} not found.")
        if row["status"] != "draft":
            raise ValidationHubError(
                f"Channel post {draft_id} is not a draft (status={row['status']})."
            )

        target_channel = self.settings.tg_channel_id or f"@{self.settings.tg_channel_username.lstrip('@')}"
        with self.security.approval_transaction(
            approval_id,
            expected_action="tg_channel_publish",
            payload={
                "draft_id": int(row["id"]),
                "text": row["text"],
                "media_kind": row["media_kind"],
            },
            actor=actor,
            target=f"@{self.settings.tg_channel_username}:draft:{draft_id}",
        ):
            res = self.transport.send_channel_post(channel=target_channel, text=row["text"])

        ext_post_id = str(res.get("message_id") or f"pub:{draft_id}")
        now_iso = self.db.now_iso()

        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE channel_posts
                SET post_id = ?, status = 'published', published_at = ?, synced_at = ?
                WHERE id = ?
                """,
                (ext_post_id, now_iso, now_iso, draft_id),
            )

        self.security.record_audit(
            actor=actor,
            tool="tg_channel_publish",
            access_level="gated",
            target=f"{target_channel}:{ext_post_id}",
            result="ok:published",
        )
        return {
            "draft_id": draft_id,
            "post_id": ext_post_id,
            "channel": target_channel,
            "status": "published",
            "published_at": now_iso,
        }
