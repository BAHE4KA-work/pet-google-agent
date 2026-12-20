"""Tests for Telegram Inbox & Notification Gateway (tg-gateway)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from hub.modules.tg_gateway import MockTelegramTransport
from hub.services import HubServices
from tests.conftest import TEST_OWNER_TG_ID


def test_tg_webhook_requires_secret_header_without_bearer_fallback_and_validates_json(
    client: TestClient,
    auth_headers: dict[str, str],
    webhook_headers: dict[str, str],
) -> None:
    update = {"update_id": 1, "message": {"message_id": 1, "from": {"id": 999}, "chat": {"id": 999}, "text": "hi"}}

    # When TG_WEBHOOK_SECRET is set, Bearer HUB_API_KEY MUST NOT bypass secret header
    r_fallback = client.post("/tg/webhook", json=update, headers=auth_headers)
    assert r_fallback.status_code == 401

    # Wrong webhook secret -> 401
    r_wrong = client.post(
        "/tg/webhook",
        json=update,
        headers={"X-Telegram-Bot-Api-Secret-Token": "wrong-secret"},
    )
    assert r_wrong.status_code == 401

    # Broken JSON -> 422 (NOT 500)
    r_bad_json = client.post(
        "/tg/webhook",
        content=b"{broken json",
        headers={**webhook_headers, "Content-Type": "application/json"},
    )
    assert r_bad_json.status_code == 422

    # Invalid update schema -> 422 (NOT 500)
    r_bad_schema = client.post(
        "/tg/webhook",
        json={"update_id": "not-an-int", "message": "not-a-dict"},
        headers=webhook_headers,
    )
    assert r_bad_schema.status_code == 422


def test_tg_notify_http_rejects_client_supplied_now_iso(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    resp = client.post(
        "/tg/notify",
        json={
            "text": "Попытка обойти тихие часы",
            "urgent": False,
            "now_iso": "2026-12-20T14:00:00+03:00",
        },
        headers=auth_headers,
    )
    assert resp.status_code == 422


def test_foreign_telegram_user_silently_ignored(
    client: TestClient,
    auth_headers: dict[str, str],
    webhook_headers: dict[str, str],
) -> None:
    update = {
        "message": {
            "message_id": 999,
            "from": {"id": 111222333},  # NOT OWNER_TELEGRAM_ID
            "chat": {"id": 111222333},
            "text": "чужое сообщение",
        }
    }
    resp = client.post("/tg/webhook", json=update, headers=webhook_headers)
    assert resp.status_code == 200
    assert resp.json()["ignored"] is True

    inbox = client.get("/tg/inbox", headers=auth_headers).json()
    assert inbox["count"] == 0


def test_owner_text_and_voice_failure_preserves_file_id(
    services: HubServices,
) -> None:
    def failing_transcriber(_file_id: str) -> str:
        raise RuntimeError("whisper offline")

    services.tg.transcriber = failing_transcriber

    text_res = services.tg.ingest_update(
        {
            "message": {
                "message_id": 101,
                "from": {"id": TEST_OWNER_TG_ID},
                "chat": {"id": TEST_OWNER_TG_ID},
                "text": "Сдать курсовую #университет дедлайн до пятницы",
            }
        }
    )
    assert text_res["ignored"] is False
    assert text_res["created"] is True
    assert "uni" in text_res["item"]["tags"]
    assert text_res["suggested_ledger"] is not None

    voice_res = services.tg.ingest_update(
        {
            "message": {
                "message_id": 102,
                "from": {"id": TEST_OWNER_TG_ID},
                "chat": {"id": TEST_OWNER_TG_ID},
                "voice": {"file_id": "AwACAgIAAxkBA_voice_123"},
            }
        }
    )
    assert voice_res["ignored"] is False
    assert voice_res["item"]["kind"] == "voice"
    assert voice_res["item"]["voice_file_id"] == "AwACAgIAAxkBA_voice_123"
    assert voice_res["transcription_error"] == "whisper offline"
    assert "transcription_pending" in voice_res["item"]["tags"]


def test_tg_push_quiet_hours_queue_flush_and_idempotency(
    services: HubServices,
    tg_transport: MockTelegramTransport,
) -> None:
    # Quiet hours (02:30 MSK) via service DI -> queued, not sent
    r1 = services.tg.send_push(
        text="Утренний дайджест",
        urgent=False,
        idempotency_key="digest-2026-12-20",
        now_iso="2026-12-20T02:30:00+03:00",
        actor="test",
    )
    assert r1["queued"] is True
    assert r1["sent"] is False
    assert len(tg_transport.sent_messages) == 0

    # Duplicate idempotency_key is ignored
    r_dup = services.tg.send_push(
        text="Утренний дайджест",
        urgent=True,
        idempotency_key="digest-2026-12-20",
        now_iso="2026-12-20T10:00:00+03:00",
        actor="test",
    )
    assert r_dup["duplicate"] is True
    assert len(tg_transport.sent_messages) == 0

    # Flush during daytime (10:00 MSK) delivers the queued push
    flushed = services.tg.flush_queued_pushes(now_iso="2026-12-20T10:00:00+03:00")
    assert flushed["flushed"] == 1
    assert len(tg_transport.sent_messages) == 1
    assert tg_transport.sent_messages[0]["text"] == "Утренний дайджест"


def test_tg_channel_publish_strictly_gated_by_one_time_approval(
    client: TestClient,
    auth_headers: dict[str, str],
    webhook_headers: dict[str, str],
    tg_transport: MockTelegramTransport,
) -> None:
    # Mirror a read-only channel post first
    client.post(
        "/tg/webhook",
        json={
            "channel_post": {
                "message_id": 77,
                "chat": {"id": -100123456, "username": "example_channel"},
                "text": "Старый пост в канале",
            }
        },
        headers=webhook_headers,
    )
    feed = client.get("/tg/channel/feed", headers=auth_headers).json()
    assert feed["count"] == 1
    assert feed["channel"] == "@example_channel"

    # Stage draft -> zero external channel posts
    draft = client.post(
        "/tg/channel/draft",
        json={"text": "Новый анонс релиза мода"},
        headers=auth_headers,
    ).json()
    draft_id = draft["draft_id"]
    approval_id = draft["approval_id"]
    assert len(tg_transport.channel_posts) == 0

    # Publish without approval_id -> 403
    r_missing = client.post(
        "/tg/channel/publish",
        json={"draft_id": draft_id},
        headers=auth_headers,
    )
    assert r_missing.status_code == 403
    assert len(tg_transport.channel_posts) == 0

    # Publish with unconfirmed (pending) approval_id -> 403
    r_pending = client.post(
        "/tg/channel/publish",
        json={"draft_id": draft_id, "approval_id": approval_id},
        headers=auth_headers,
    )
    assert r_pending.status_code == 403
    assert len(tg_transport.channel_posts) == 0

    # Foreign user trying to click inline approve callback -> ignored
    client.post(
        "/tg/webhook",
        json={
            "callback_query": {
                "from": {"id": 999999999},
                "data": f"approve:{approval_id}",
            }
        },
        headers=webhook_headers,
    )
    r_still_pending = client.post(
        "/tg/channel/publish",
        json={"draft_id": draft_id, "approval_id": approval_id},
        headers=auth_headers,
    )
    assert r_still_pending.status_code == 403

    # Owner approves via inline callback -> publish succeeds ONCE
    cb_ok = client.post(
        "/tg/webhook",
        json={
            "callback_query": {
                "from": {"id": TEST_OWNER_TG_ID},
                "data": f"approve:{approval_id}",
            }
        },
        headers=webhook_headers,
    )
    assert cb_ok.json()["action"] == "approved"

    r_pub = client.post(
        "/tg/channel/publish",
        json={"draft_id": draft_id, "approval_id": approval_id},
        headers=auth_headers,
    )
    assert r_pub.status_code == 200
    assert r_pub.json()["status"] == "published"
    assert len(tg_transport.channel_posts) == 1

    # Re-using the same approval_id cannot publish again
    r_replay = client.post(
        "/tg/channel/publish",
        json={"draft_id": draft_id, "approval_id": approval_id},
        headers=auth_headers,
    )
    assert r_replay.status_code in {403, 422}
    assert len(tg_transport.channel_posts) == 1


def test_tg_local_long_polling_advances_offset_and_answers_owner_callbacks(
    services: HubServices,
    tg_transport: MockTelegramTransport,
) -> None:
    draft = services.tg.create_channel_draft(text="Пост из локального бота", actor="api")
    approval_id = draft["approval_id"]

    tg_transport.pending_updates.extend(
        [
            {
                "update_id": 500,
                "message": {
                    "message_id": 701,
                    "from": {"id": TEST_OWNER_TG_ID},
                    "chat": {"id": TEST_OWNER_TG_ID},
                    "text": "Заметка с телефона #идея",
                },
            },
            {
                "update_id": 501,
                "callback_query": {
                    "id": "cbq_owner_1",
                    "from": {"id": TEST_OWNER_TG_ID},
                    "data": f"approve:{approval_id}",
                },
            },
        ]
    )

    next_offset, results = services.tg.poll_once(offset=None, timeout=1)
    assert next_offset == 502
    assert len(results) == 2
    assert results[0]["created"] is True
    assert results[1]["action"] == "approved"
    assert len(tg_transport.answered_callbacks) == 1
    assert tg_transport.answered_callbacks[0]["callback_query_id"] == "cbq_owner_1"

    # Subsequent poll with next_offset returns nothing (no re-processing)
    next_offset_2, results_2 = services.tg.poll_once(offset=next_offset, timeout=1)
    assert next_offset_2 == 502
    assert results_2 == []

    # Owner approval received via polling now unlocks gated channel publish
    pub = services.tg.publish_channel_draft(draft_id=draft["draft_id"], approval_id=approval_id)
    assert pub["status"] == "published"
