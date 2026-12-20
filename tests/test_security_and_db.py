"""Tests for SQLite WAL schema, auth, fail-closed allowlist/blocklist, and one-time approvals."""

from __future__ import annotations

import time
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from hub.config import Settings
from hub.security import ApprovalRequiredError
from hub.services import HubServices
from tests.conftest import TEST_ALLOWED_ACCOUNTS, TEST_BLOCKED_ACCOUNTS

EXPECTED_TABLES = {
    "mail_messages",
    "ledger_items",
    "tg_inbox",
    "channel_posts",
    "pulse_snapshots",
    "rules",
    "tool_requests",
    "approvals",
    "audit_log",
}


def test_sqlite_schema_exact_9_tables_and_wal_mode(services: HubServices) -> None:
    health = services.db.health_check()
    assert health["ok"] is True
    assert health["journal_mode"] == "wal"
    assert health["schema_version"] == 1
    assert set(health["tables"]) == EXPECTED_TABLES
    assert health["table_count"] == 9
    # Migrations are idempotent on repeated startup
    assert services.db.migrate() == 1


def test_health_endpoint_fast_and_unauthenticated(client: TestClient) -> None:
    started = time.perf_counter()
    resp = client.get("/health")
    elapsed = time.perf_counter() - started
    assert resp.status_code == 200
    assert elapsed < 2.0
    body = resp.json()
    assert body["status"] == "ok"
    assert body["db"]["journal_mode"] == "wal"
    assert body["db"]["table_count"] == 9


def test_bearer_auth_required_and_logged_on_failure(
    client: TestClient,
    services: HubServices,
) -> None:
    resp_missing = client.get("/rules/effective")
    assert resp_missing.status_code == 401

    resp_wrong = client.get(
        "/rules/effective",
        headers={"Authorization": "Bearer wrong-key"},
    )
    assert resp_wrong.status_code == 401

    audits = services.security.list_audit(limit=10)
    results = [a["result"] for a in audits]
    assert "deny:missing_bearer" in results
    assert "deny:invalid_bearer" in results


def test_config_fail_closed_when_allowlist_empty() -> None:
    cfg = Settings(_env_file=None)
    assert cfg.mail_allowlist == ()
    assert cfg.is_mail_account_allowed("anyone@example.com") is False


@pytest.mark.parametrize("blocked_email", TEST_BLOCKED_ACCOUNTS)
def test_config_rejects_overlap_between_allowlist_and_blocklist(blocked_email: str) -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            mail_allowlist=f"{TEST_ALLOWED_ACCOUNTS[0]},{blocked_email}",
            mail_blocklist=",".join(TEST_BLOCKED_ACCOUNTS),
        )


def test_config_mail_passwords_json_and_positional_slots() -> None:
    cfg = Settings(
        _env_file=None,
        mail_allowlist="primary@example.com,study@example.com",
        mail_blocklist="secondary1@example.com",
        mail_account_1_password=SecretStr("slot-pass-123456"),
        mail_passwords_json=SecretStr('{"study@example.com": "json-pass-654321"}'),
    )
    assert cfg.get_mail_password("primary@example.com") == "slot-pass-123456"
    assert cfg.get_mail_password("study@example.com") == "json-pass-654321"
    assert cfg.get_mail_password("secondary1@example.com") is None


def test_config_rejects_non_localhost_local_bridge_url() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, local_bridge_url="https://evil.example.com/hook")

    cfg = Settings(_env_file=None, local_bridge_url="http://127.0.0.1:9999/dispatch")
    assert cfg.local_bridge_url == "http://127.0.0.1:9999/dispatch"


def test_one_time_approval_lifecycle_and_edge_cases(services: HubServices) -> None:
    payload = {"draft_id": 42, "text": "hello"}
    approval = services.security.create_approval(
        action="tg_channel_publish",
        payload=payload,
        actor="mcp-client",
    )
    token = approval["id"]

    # 1. Pending (unconfirmed) token MUST fail
    with pytest.raises(ApprovalRequiredError):
        services.security.consume_approval(
            token,
            expected_action="tg_channel_publish",
            payload=payload,
            actor="mcp-client",
            target="draft:42",
        )

    # 2. Owner confirms token
    confirmed = services.security.confirm_approval(token, actor="owner")
    assert confirmed["status"] == "confirmed"
    assert confirmed["confirmed_at"] is not None

    # 3. Payload mismatch MUST fail without consuming valid token
    with pytest.raises(ApprovalRequiredError):
        services.security.consume_approval(
            token,
            expected_action="tg_channel_publish",
            payload={"draft_id": 42, "text": "tampered"},
            actor="mcp-client",
            target="draft:42",
        )

    # 4. Exact payload succeeds ONCE
    consumed = services.security.consume_approval(
        token,
        expected_action="tg_channel_publish",
        payload=payload,
        actor="mcp-client",
        target="draft:42",
    )
    assert consumed["status"] == "consumed"

    # 5. Replay MUST fail
    with pytest.raises(ApprovalRequiredError):
        services.security.consume_approval(
            token,
            expected_action="tg_channel_publish",
            payload=payload,
            actor="mcp-client",
            target="draft:42",
        )


def test_expired_approval_is_rejected(services: HubServices) -> None:
    payload = {"item_id": 7}
    approval = services.security.create_approval(
        action="ledger_delete",
        payload=payload,
        actor="api",
    )
    token = approval["id"]
    services.security.confirm_approval(token, actor="owner")

    # Force expiry into the past in SQLite
    past_iso = (datetime.now(services.settings.tz) - timedelta(minutes=11)).isoformat(timespec="seconds")
    with services.db.transaction() as conn:
        conn.execute("UPDATE approvals SET expires_at = ? WHERE id = ?", (past_iso, token))

    with pytest.raises(ApprovalRequiredError, match="expired"):
        services.security.consume_approval(
            token,
            expected_action="ledger_delete",
            payload=payload,
            actor="api",
            target="ledger:7",
        )
