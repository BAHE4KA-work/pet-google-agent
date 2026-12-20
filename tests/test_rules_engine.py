"""Tests for Preference & Feedback Memory Endpoint (rules-engine)."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_rules_effective_contains_all_core_keys(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    resp = client.get("/rules/effective", headers=auth_headers)
    assert resp.status_code == 200
    data = resp.json()
    for key in ("quiet_hours", "muted_senders", "priority_topics", "autonomy_mode", "banned_mashups"):
        assert key in data
    assert data["autonomy_mode"]["allow_auto_post"] is False
    assert data["autonomy_mode"]["allow_auto_deploy"] is False


def test_rules_evaluate_strictest_precedence_wins(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    # Quiet hours (queue) + gated action (require_confirm) + blocked mailbox (deny) -> deny wins
    res = client.post(
        "/rules/evaluate",
        json={
            "action": "tg_channel_publish",
            "payload_meta": {
                "account": "secondary1@example.com",
                "now_iso": "2026-12-20T02:00:00+03:00",
            },
        },
        headers=auth_headers,
    ).json()
    assert res["decision"] == "deny"

    # Gated publish alone -> require_confirm
    res_confirm = client.post(
        "/rules/evaluate",
        json={"action": "tg_channel_publish", "payload_meta": {}},
        headers=auth_headers,
    ).json()
    assert res_confirm["decision"] == "require_confirm"

    # Push during quiet hours (02:00 MSK) -> queue; urgent=True -> allow; daytime (14:00 MSK) -> allow
    res_quiet = client.post(
        "/rules/evaluate",
        json={
            "action": "tg_send_push",
            "payload_meta": {"urgent": False, "now_iso": "2026-12-20T02:00:00+03:00"},
        },
        headers=auth_headers,
    ).json()
    assert res_quiet["decision"] == "queue"

    res_urgent = client.post(
        "/rules/evaluate",
        json={
            "action": "tg_send_push",
            "payload_meta": {"urgent": True, "now_iso": "2026-12-20T02:00:00+03:00"},
        },
        headers=auth_headers,
    ).json()
    assert res_urgent["decision"] == "allow"

    res_day = client.post(
        "/rules/evaluate",
        json={
            "action": "tg_send_push",
            "payload_meta": {"urgent": False, "now_iso": "2026-12-20T14:00:00+03:00"},
        },
        headers=auth_headers,
    ).json()
    assert res_day["decision"] == "allow"


def test_lowering_rule_protection_requires_confirm_token(
    client: TestClient,
    auth_headers: dict[str, str],
    owner_headers: dict[str, str],
) -> None:
    # Tightening / adding a muted sender works without confirm_token
    eff = client.get("/rules/effective", headers=auth_headers).json()
    more_muted = [*eff["muted_senders"], "spam@promo.example"]
    ok_add = client.post(
        "/rules/set",
        json={"key": "muted_senders", "value": more_muted, "scope": "mail", "mode": "deny"},
        headers=auth_headers,
    )
    assert ok_add.status_code == 200

    # Enabling auto-post without confirm_token -> 403
    weak_autonomy = {**eff["autonomy_mode"], "allow_auto_post": True}
    denied = client.post(
        "/rules/set",
        json={"key": "autonomy_mode", "value": weak_autonomy, "scope": "security", "mode": "require_confirm"},
        headers=auth_headers,
    )
    assert denied.status_code == 403

    # Touching allowlist without confirm_token -> 403
    denied_allowlist = client.post(
        "/rules/set",
        json={"key": "mail_allowlist_note", "value": ["test"], "scope": "mail", "mode": "allow"},
        headers=auth_headers,
    )
    assert denied_allowlist.status_code == 403

    # With owner-confirmed token -> allowed
    apr = client.post(
        "/approvals/request",
        json={
            "action": "rules_set",
            "payload": {
                "key": "autonomy_mode",
                "scope": "security",
                "mode": "require_confirm",
                "value": weak_autonomy,
            },
        },
        headers=auth_headers,
    ).json()
    assert client.post(f"/approvals/{apr['id']}/confirm", headers=owner_headers).status_code == 200

    allowed = client.post(
        "/rules/set",
        json={
            "key": "autonomy_mode",
            "value": weak_autonomy,
            "scope": "security",
            "mode": "require_confirm",
            "confirm_token": apr["id"],
        },
        headers=auth_headers,
    )
    assert allowed.status_code == 200
    assert allowed.json()["value"]["allow_auto_post"] is True
