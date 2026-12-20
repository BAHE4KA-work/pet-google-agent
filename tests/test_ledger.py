"""Tests for Personal Context & Commitments Ledger."""

from __future__ import annotations

from datetime import datetime, timedelta

from fastapi.testclient import TestClient

from hub.services import HubServices


def test_ledger_upsert_idempotency_and_moscow_tz_normalization(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    payload = {
        "title": "Экзамен по БД (Университет)",
        "type": "exam",
        "due_at": "2026-12-23T07:00:00Z",  # 10:00:00+03:00 MSK
        "project_tag": "uni",
        "source_ref": "mail:<uni-003@university.edu>",
        "notes": "Аудитория 205",
    }
    r1 = client.post("/ledger/items", json=payload, headers=auth_headers)
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["created"] is True
    assert d1["item"]["due_at"].endswith("+03:00")
    assert "T10:00:00+03:00" in d1["item"]["due_at"]

    # Re-importing the exact same email must be idempotent (created=False, same ID)
    r2 = client.post("/ledger/items", json=payload, headers=auth_headers)
    assert r2.status_code == 200
    d2 = r2.json()
    assert d2["created"] is False
    assert d2["item"]["id"] == d1["item"]["id"]


def test_ledger_prevents_duplicate_subscriptions(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    sub = {
        "title": "Cloud Pro Subscription",
        "type": "subscription",
        "due_at": "2026-12-25",
        "project_tag": "personal",
        "recurrence": "monthly",
    }
    first = client.post("/ledger/items", json=sub, headers=auth_headers).json()
    second = client.post(
        "/ledger/items",
        json={**sub, "due_at": "2027-01-25"},
        headers=auth_headers,
    ).json()
    assert first["created"] is True
    assert second["created"] is False
    assert first["item"]["id"] == second["item"]["id"]


def test_ledger_enforces_banned_project_mashups(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    resp = client.post(
        "/ledger/items",
        json={
            "title": "Подключить local-llm прямо в gamedev билд",
            "type": "milestone",
            "project_tag": "gamedev",
        },
        headers=auth_headers,
    )
    assert resp.status_code == 403
    assert resp.json()["code"] == "rule_denied"


def test_ledger_overdue_and_next_7d_counts(
    client: TestClient,
    auth_headers: dict[str, str],
    services: HubServices,
) -> None:
    now = datetime.now(services.settings.tz)
    past = (now - timedelta(days=2)).isoformat(timespec="seconds")
    soon = (now + timedelta(days=3)).isoformat(timespec="seconds")
    later = (now + timedelta(days=20)).isoformat(timespec="seconds")

    client.post(
        "/ledger/items",
        json={"title": "Просроченная лаба", "type": "deadline", "due_at": past, "project_tag": "uni"},
        headers=auth_headers,
    )
    client.post(
        "/ledger/items",
        json={"title": "Сдать курсовую", "type": "deadline", "due_at": soon, "project_tag": "uni"},
        headers=auth_headers,
    )
    client.post(
        "/ledger/items",
        json={"title": "Дальний этап", "type": "milestone", "due_at": later, "project_tag": "hub"},
        headers=auth_headers,
    )

    q = client.get("/ledger/items", headers=auth_headers).json()
    assert q["overdue_count"] == 1
    assert q["next_7d_count"] == 1
    assert len(q["items"]) == 3


def test_ledger_soft_delete_requires_confirmed_one_time_token(
    client: TestClient,
    auth_headers: dict[str, str],
    owner_headers: dict[str, str],
) -> None:
    created = client.post(
        "/ledger/items",
        json={"title": "Временный тикет", "type": "ticket", "project_tag": "ops"},
        headers=auth_headers,
    ).json()
    item_id = created["item"]["id"]

    # Without token -> 403
    r_no_token = client.patch(
        f"/ledger/items/{item_id}",
        json={"status": "deleted"},
        headers=auth_headers,
    )
    assert r_no_token.status_code == 403

    # Request approval token
    apr = client.post(
        "/approvals/request",
        json={"action": "ledger_delete", "payload": {"item_id": item_id}},
        headers=auth_headers,
    ).json()
    token = apr["id"]

    # Unconfirmed token -> 403
    r_pending = client.patch(
        f"/ledger/items/{item_id}",
        json={"status": "deleted", "confirm_token": token},
        headers=auth_headers,
    )
    assert r_pending.status_code == 403

    # Confirm by owner -> soft-delete succeeds ONCE
    assert client.post(f"/approvals/{token}/confirm", headers=owner_headers).status_code == 200
    r_ok = client.patch(
        f"/ledger/items/{item_id}",
        json={"status": "deleted", "confirm_token": token},
        headers=auth_headers,
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "deleted"
    assert r_ok.json()["deleted_at"] is not None

    # Excluded from default query
    listed = client.get("/ledger/items", headers=auth_headers).json()
    assert all(i["id"] != item_id for i in listed["items"])

    # Token replay fails
    r_replay = client.patch(
        f"/ledger/items/{item_id}",
        json={"status": "deleted", "confirm_token": token},
        headers=auth_headers,
    )
    assert r_replay.status_code == 403
