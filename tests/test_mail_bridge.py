"""Tests for Unified Mail Bridge: allowlist blocking, noise/signal classifier, dedup, isolation."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from hub.modules.mail_bridge import (
    MailBridgeService,
    RawMailMessage,
    classify_email,
    sanitize_email_body,
)
from hub.services import HubServices
from tests.conftest import TEST_ALLOWED_ACCOUNTS, TEST_BLOCKED_ACCOUNTS


@pytest.mark.parametrize(
    "forbidden_account",
    [
        *TEST_BLOCKED_ACCOUNTS,
        "someone.else@example.com",
    ],
)
def test_non_allowlisted_mailbox_returns_403_and_audits(
    client: TestClient,
    auth_headers: dict[str, str],
    services: HubServices,
    forbidden_account: str,
) -> None:
    resp_list = client.get(
        "/mail/messages",
        params={"accounts": [forbidden_account]},
        headers=auth_headers,
    )
    assert resp_list.status_code == 403
    assert resp_list.json()["code"] == "mail_account_forbidden"

    resp_sync = client.post(
        "/mail/sync",
        json={"accounts": [forbidden_account]},
        headers=auth_headers,
    )
    assert resp_sync.status_code == 403

    audits = services.security.list_audit(limit=10)
    domain = forbidden_account.split("@", 1)[1]
    assert any(
        "***@" + domain in a["target"]
        and forbidden_account not in a["target"]
        and "mail_account_not_in_allowlist" in a["result"]
        for a in audits
    )


def test_classifier_separates_twitch_receipt_ticket_billing_terms_and_uni() -> None:
    muted = ["no-reply@twitch.tv"]

    cat_twitch, conf_twitch, is_muted_twitch = classify_email(
        sender="Twitch <no-reply@twitch.tv>",
        subject="Streamer is live on Twitch!",
        body_text="Join the stream now.",
        muted_senders=muted,
    )
    assert cat_twitch == "noise"
    assert conf_twitch >= 0.9
    assert is_muted_twitch is True

    cat_receipt, _, is_muted_receipt = classify_email(
        sender="Платформа ОФД <noreply@platformaofd.ru>",
        subject="Кассовый чек №4821 из магазина Пятёрочка",
        body_text="Электронный чек №4821. Итого 412.50 руб. ФД №9911.",
        muted_senders=muted,
    )
    assert cat_receipt == "noise"
    assert is_muted_receipt is False

    cat_ticket, _, _ = classify_email(
        sender="Support <support@hosting.example>",
        subject="Ответ на ваше обращение №77412 (Ticket #77412)",
        body_text="Статус обращения обновлён службой поддержки.",
        muted_senders=muted,
    )
    assert cat_ticket == "ticket"

    cat_uni, _, _ = classify_email(
        sender="Деканат <dekanat@university.edu>",
        subject="Университет: расписание летней сессии",
        body_text="Экзамен по алгоритмам перенесён на 18 июня.",
        muted_senders=muted,
    )
    assert cat_uni == "uni"

    cat_uni_custom, _, _ = classify_email(
        sender="Portal <portal@mycampus.local>",
        subject="Обновление ведомости",
        body_text="Новое сообщение от портала mycampus.",
        muted_senders=muted,
        extra_uni_keywords=("mycampus",),
    )
    assert cat_uni_custom == "uni"

    cat_billing, _, _ = classify_email(
        sender="Billing <billing@cloud.example>",
        subject="Продление подписки Pro через 3 дня",
        body_text="Автопродление подписки на 1990 руб. запланировано на 25 число.",
        muted_senders=muted,
    )
    assert cat_billing == "billing"

    cat_terms, _, _ = classify_email(
        sender="Legal <legal@service.example>",
        subject="Обновление условий использования (Terms of Service)",
        body_text="Мы обновляем пользовательское соглашение и публичную оферту.",
        muted_senders=muted,
    )
    assert cat_terms == "terms"


def test_sanitize_email_body_strips_html_scripts_and_tracking_pixels() -> None:
    raw = (
        "<html><head><style>.x{color:red}</style></head>"
        "<body><script>alert(1)</script>"
        "<img width='1' height='1' src='https://track.example/pixel.gif'/>"
        "<p>Привет,&nbsp;коллега!\u200b</p><p>Экзамен завтра в 10:00.</p></body></html>"
    )
    clean = sanitize_email_body(raw)
    assert "alert(1)" not in clean
    assert "pixel.gif" not in clean
    assert "\u200b" not in clean
    assert "Привет, коллега!" in clean
    assert "Экзамен завтра в 10:00." in clean


def test_mail_sync_dedup_and_no_body_dump_in_audit(
    client: TestClient,
    auth_headers: dict[str, str],
    services: HubServices,
) -> None:
    first = client.post("/mail/sync", json={}, headers=auth_headers)
    assert first.status_code == 200
    body1 = first.json()
    assert body1["added"] == 6
    assert body1["partial"] is False

    # Second sync must not duplicate by UID / Message-ID
    second = client.post("/mail/sync", json={}, headers=auth_headers)
    assert second.status_code == 200
    assert second.json()["added"] == 0

    uni_msgs = client.get(
        "/mail/messages",
        params={"category": "uni"},
        headers=auth_headers,
    ).json()
    assert uni_msgs["count"] == 1
    msg_id = uni_msgs["items"][0]["id"]

    detail = client.get(f"/mail/messages/{msg_id}", headers=auth_headers).json()
    assert "расписание зачётов" in detail["body_text"]

    # Audit log must never contain email body text
    audits = services.security.list_audit(limit=50)
    for row in audits:
        assert "расписание зачётов" not in row["result"]
        assert "расписание зачётов" not in row["target"]


def test_mail_sync_isolates_single_mailbox_timeout(services: HubServices) -> None:
    failing_account = TEST_ALLOWED_ACCOUNTS[0]

    class FailingOneFetcher:
        def fetch_since(
            self,
            *,
            account: str,
            last_uid: int | None,
            last_uidvalidity: int | None,
        ) -> list[RawMailMessage]:
            if account == failing_account:
                raise TimeoutError("IMAP timed out")
            return [
                RawMailMessage(
                    account=account,
                    msg_id=f"<ok-{account}@example.com>",
                    uid=1,
                    uidvalidity=42,
                    sender="dekanat@university.edu",
                    subject="Сессия в университете",
                    body_text="Экзамен в пятницу",
                    received_at=services.db.now_iso(),
                )
            ]

    bridge = MailBridgeService(
        services.settings,
        services.db,
        services.security,
        services.rules,
        fetcher=FailingOneFetcher(),
    )
    result = bridge.sync(actor="test")
    assert result["partial"] is True
    assert result["added"] == 2
    assert len(result["errors"]) == 1
    assert result["errors"][0]["account"] == failing_account


def test_mail_missing_password_reports_explicit_status_not_ok(services: HubServices) -> None:
    from hub.modules.mail_bridge import ImapMailFetcher

    cfg = services.settings.model_copy(update={"mail_mock_mode": False, "mail_passwords_json": None})
    bridge = MailBridgeService(
        cfg,
        services.db,
        services.security,
        services.rules,
        fetcher=ImapMailFetcher(cfg),
    )
    res = bridge.sync(accounts=[TEST_ALLOWED_ACCOUNTS[0]], actor="test")
    assert res["partial"] is True
    assert res["per_account"][TEST_ALLOWED_ACCOUNTS[0]]["status"] == "missing_password"
    assert res["errors"][0]["error"] == "missing_password"


def test_mail_sync_cursor_respects_uidvalidity_change(services: HubServices) -> None:
    account = TEST_ALLOWED_ACCOUNTS[0]
    with services.db.transaction() as conn:
        conn.execute(
            """
            INSERT INTO mail_messages (
                account, msg_id, uid, uidvalidity, sender, subject, snippet, body_text,
                category, confidence, is_muted, received_at, synced_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                account, "<old-uidv@example.com>", 500, 1000, "a@example.com", "old", "old", "old",
                "noise", 0.6, 0, "2026-12-18T10:00:00+03:00", "2026-12-18T10:00:00+03:00",
            ),
        )
        conn.execute(
            """
            INSERT INTO mail_messages (
                account, msg_id, uid, uidvalidity, sender, subject, snippet, body_text,
                category, confidence, is_muted, received_at, synced_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                account, "<new-uidv@example.com>", 7, 2000, "b@example.com", "new", "new", "new",
                "noise", 0.6, 0, "2026-12-19T10:00:00+03:00", "2026-12-19T10:00:00+03:00",
            ),
        )

    last_uid, last_uidvalidity = services.mail._get_sync_cursor(account)
    assert last_uidvalidity == 2000
    assert last_uid == 7


def test_mail_unmuting_sender_resets_cached_is_muted(
    client: TestClient,
    auth_headers: dict[str, str],
    owner_headers: dict[str, str],
) -> None:
    client.post("/mail/sync", json={}, headers=auth_headers)
    before = client.get("/mail/messages", headers=auth_headers).json()["items"]
    twitch = next(m for m in before if "twitch.tv" in m["from"].lower())
    assert twitch["is_muted"] is True

    # Owner approves clearing muted_senders
    apr = client.post(
        "/approvals/request",
        json={
            "action": "rules_set",
            "payload": {"key": "muted_senders", "scope": "mail", "mode": "deny", "value": []},
        },
        headers=auth_headers,
    ).json()
    assert client.post(f"/approvals/{apr['id']}/confirm", headers=owner_headers).status_code == 200
    res = client.post(
        "/rules/set",
        json={
            "key": "muted_senders",
            "scope": "mail",
            "mode": "deny",
            "value": [],
            "confirm_token": apr["id"],
        },
        headers=auth_headers,
    )
    assert res.status_code == 200

    after = client.get("/mail/messages", headers=auth_headers).json()["items"]
    twitch_after = next(m for m in after if m["id"] == twitch["id"])
    assert twitch_after["is_muted"] is False

    detail_after = client.get(f"/mail/messages/{twitch['id']}", headers=auth_headers).json()
    assert detail_after["is_muted"] is False
