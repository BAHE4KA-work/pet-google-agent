"""Tests for SQLite WAL schema, auth, P0 hardening, fail-closed allowlist/blocklist, and approvals."""

from __future__ import annotations

import sqlite3
import time
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError

from hub.config import Settings
from hub.main import create_app
from hub.security import ApprovalRequiredError, ConflictError, _sanitize_audit_text
from hub.services import HubServices, build_services
from tests.conftest import (
    TEST_ALLOWED_ACCOUNTS,
    TEST_API_KEY,
    TEST_BLOCKED_ACCOUNTS,
)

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


def test_sqlite_schema_exact_9_tables_wal_and_immutable_audit_triggers(
    services: HubServices,
) -> None:
    health = services.db.health_check()
    assert health["ok"] is True
    assert health["journal_mode"] == "wal"
    assert health["schema_version"] == 2
    assert set(health["tables"]) == EXPECTED_TABLES
    assert health["table_count"] == 9
    # Migrations are idempotent on repeated startup
    assert services.db.migrate() == 2

    row_id = services.security.record_audit(
        actor="tester",
        tool="audit_immutability",
        access_level="read-only",
        target="test",
        result="ok",
    )
    with pytest.raises(sqlite3.IntegrityError, match="UPDATE forbidden"):
        with services.db.transaction() as conn:
            conn.execute("UPDATE audit_log SET result = 'tampered' WHERE id = ?", (row_id,))

    with pytest.raises(sqlite3.IntegrityError, match="DELETE forbidden"):
        with services.db.transaction() as conn:
            conn.execute("DELETE FROM audit_log WHERE id = ?", (row_id,))


def test_sanitize_audit_text_masks_tokens_passwords_and_emails() -> None:
    raw = (
        "Bearer abcdefghijklmnop1234567890 password=mySuperSecret99 "
        "ghp_1234567890abcdef123456 123456789:AABBCCDDEEFFGGHHIIJJKKLLMMNN "
        "target=alice.smith@example.com"
    )
    sanitized = _sanitize_audit_text(raw)
    assert "abcdefghijklmnop" not in sanitized
    assert "mySuperSecret99" not in sanitized
    assert "ghp_1234567890" not in sanitized
    assert "AABBCCDDEEFF" not in sanitized
    assert "alice.smith@example.com" not in sanitized
    assert "al***@example.com" in sanitized
    assert "[REDACTED]" in sanitized
    assert "[REDACTED_TOKEN]" in sanitized


def test_health_endpoint_fast_minimal_and_details_authenticated(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    started = time.perf_counter()
    resp = client.get("/health")
    elapsed = time.perf_counter() - started
    assert resp.status_code == 200
    assert elapsed < 2.0
    body = resp.json()
    assert body["status"] == "ok"
    # Public /health MUST NOT leak DB table names or internal topology
    assert "db" not in body
    assert "tables" not in body

    # Detailed diagnostics require Bearer auth
    assert client.get("/health/details").status_code == 401
    det = client.get("/health/details", headers=auth_headers)
    assert det.status_code == 200
    assert det.json()["db"]["journal_mode"] == "wal"
    assert det.json()["db"]["table_count"] == 9


def test_online_sqlite_wal_backup_and_checkpoint(services: HubServices, tmp_path) -> None:
    from scripts.backup_db import run_backup

    services.ledger.upsert_item(
        title="Backup verification item",
        item_type="milestone",
        project_tag="ops",
        actor="test",
    )
    backup_dir = tmp_path / "backups"
    res = run_backup(db_path=services.db.db_path, out_dir=backup_dir, keep=3, checkpoint=True)
    assert res["integrity"] == "ok"
    assert res["size_bytes"] > 0
    assert res["checkpoint"] is not None
    backup_file = tmp_path / "backups" / res["backup_path"].split("\\")[-1].split("/")[-1]
    assert backup_file.exists()

    with sqlite3.connect(str(backup_file)) as conn:
        count = conn.execute("SELECT COUNT(*) FROM ledger_items").fetchone()[0]
    assert count == 1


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


@pytest.mark.parametrize(
    "bad_key",
    [
        "",
        "short-key",
        "change-me-generate-a-long-random-secret",
        "my-placeholder-key-0123456789abcdef0123456789",
    ],
)
def test_config_fail_closed_rejects_weak_or_placeholder_hub_api_key(bad_key: str) -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, hub_api_key=SecretStr(bad_key))


def test_config_rejects_identical_owner_confirm_token_and_hub_api_key() -> None:
    with pytest.raises(ValidationError, match="distinct"):
        Settings(
            _env_file=None,
            hub_api_key=SecretStr(TEST_API_KEY),
            owner_confirm_token=SecretStr(TEST_API_KEY),
        )


def test_config_fail_closed_when_allowlist_empty() -> None:
    cfg = Settings(_env_file=None, hub_api_key=SecretStr(TEST_API_KEY))
    assert cfg.mail_allowlist == ()
    assert cfg.is_mail_account_allowed("anyone@example.com") is False


@pytest.mark.parametrize("blocked_email", TEST_BLOCKED_ACCOUNTS)
def test_config_rejects_overlap_between_allowlist_and_blocklist(blocked_email: str) -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            hub_api_key=SecretStr(TEST_API_KEY),
            mail_allowlist=f"{TEST_ALLOWED_ACCOUNTS[0]},{blocked_email}",
            mail_blocklist=",".join(TEST_BLOCKED_ACCOUNTS),
        )


def test_config_mail_passwords_json_validation() -> None:
    cfg = Settings(
        _env_file=None,
        hub_api_key=SecretStr(TEST_API_KEY),
        mail_allowlist="primary@example.com,study@example.com",
        mail_blocklist="secondary1@example.com",
        mail_passwords_json=SecretStr(
            '{"primary@example.com": "pass-one-123456", "study@example.com": "pass-two-654321"}'
        ),
    )
    assert cfg.get_mail_password("primary@example.com") == "pass-one-123456"
    assert cfg.get_mail_password("study@example.com") == "pass-two-654321"
    assert cfg.get_mail_password("secondary1@example.com") is None

    # Invalid JSON fails fast at config load time
    with pytest.raises(ValidationError, match="MAIL_PASSWORDS_JSON"):
        Settings(
            _env_file=None,
            hub_api_key=SecretStr(TEST_API_KEY),
            mail_passwords_json=SecretStr("{broken-json"),
        )

    # Blocked account inside MAIL_PASSWORDS_JSON fails fast
    with pytest.raises(ValidationError, match="blocked"):
        Settings(
            _env_file=None,
            hub_api_key=SecretStr(TEST_API_KEY),
            mail_allowlist="primary@example.com",
            mail_blocklist="secondary1@example.com",
            mail_passwords_json=SecretStr('{"secondary1@example.com": "secret-pass"}'),
        )


@pytest.mark.parametrize("bad_repo", ["only-one-part", "a/b/c", "../evil/repo", "bad space/repo"])
def test_config_rejects_invalid_github_dispatch_repo(bad_repo: str) -> None:
    with pytest.raises(ValidationError, match="GITHUB_DISPATCH_REPO"):
        Settings(
            _env_file=None,
            hub_api_key=SecretStr(TEST_API_KEY),
            github_dispatch_repo=bad_repo,
        )


def test_config_rejects_non_localhost_local_bridge_url() -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,
            hub_api_key=SecretStr(TEST_API_KEY),
            local_bridge_url="https://evil.example.com/hook",
        )

    cfg = Settings(
        _env_file=None,
        hub_api_key=SecretStr(TEST_API_KEY),
        local_bridge_url="http://127.0.0.1:9999/dispatch",
    )
    assert cfg.local_bridge_url == "http://127.0.0.1:9999/dispatch"


def test_owner_confirm_token_separation_blocks_hub_api_key_from_self_approving(
    client: TestClient,
    auth_headers: dict[str, str],
    owner_headers: dict[str, str],
    test_settings: Settings,
) -> None:
    apr = client.post(
        "/approvals/request",
        json={"action": "ledger_delete", "payload": {"item_id": 1}},
        headers=auth_headers,
    ).json()
    token = apr["id"]

    # Regular HUB_API_KEY MUST NOT confirm or reject
    r_confirm_api = client.post(f"/approvals/{token}/confirm", headers=auth_headers)
    assert r_confirm_api.status_code == 403
    assert r_confirm_api.json()["code"] == "owner_token_required"

    r_reject_api = client.post(f"/approvals/{token}/reject", headers=auth_headers)
    assert r_reject_api.status_code == 403

    # Wrong bearer -> 401
    r_wrong = client.post(
        f"/approvals/{token}/confirm",
        headers={"Authorization": "Bearer totally-wrong-token-12345"},
    )
    assert r_wrong.status_code == 401

    # Dedicated OWNER_CONFIRM_TOKEN succeeds
    r_ok = client.post(f"/approvals/{token}/confirm", headers=owner_headers)
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "confirmed"

    # When OWNER_CONFIRM_TOKEN is not configured, HTTP confirm is disabled (403)
    cfg_no_owner = test_settings.model_copy(update={"owner_confirm_token": None})
    svc_no_owner = build_services(settings=cfg_no_owner, migrate=True)
    with TestClient(create_app(services=svc_no_owner), base_url="http://127.0.0.1:8787") as c2:
        apr2 = c2.post(
            "/approvals/request",
            json={"action": "ledger_delete", "payload": {"item_id": 2}},
            headers=auth_headers,
        ).json()
        r_disabled = c2.post(f"/approvals/{apr2['id']}/confirm", headers=auth_headers)
        assert r_disabled.status_code == 403


def test_confirm_and_reject_expired_approval_no_deadlock_and_persists_expired_status(
    services: HubServices,
) -> None:
    apr1 = services.security.create_approval(
        action="ledger_delete",
        payload={"item_id": 10},
        actor="api",
    )
    apr2 = services.security.create_approval(
        action="ledger_delete",
        payload={"item_id": 11},
        actor="api",
    )
    past_iso = (datetime.now(services.settings.tz) - timedelta(minutes=11)).isoformat(timespec="seconds")
    with services.db.transaction() as conn:
        conn.execute(
            "UPDATE approvals SET expires_at = ? WHERE id IN (?, ?)",
            (past_iso, apr1["id"], apr2["id"]),
        )

    # Confirming expired token must NOT deadlock (completes immediately) and MUST persist status='expired'
    t0 = time.perf_counter()
    with pytest.raises(ApprovalRequiredError, match="expired"):
        services.security.confirm_approval(apr1["id"], actor="owner")
    assert time.perf_counter() - t0 < 1.0
    assert services.security.get_approval(apr1["id"])["status"] == "expired"

    # Rejecting expired token must also enforce TTL and persist status='expired'
    t1 = time.perf_counter()
    with pytest.raises(ApprovalRequiredError, match="expired"):
        services.security.reject_approval(apr2["id"], actor="owner")
    assert time.perf_counter() - t1 < 1.0
    assert services.security.get_approval(apr2["id"])["status"] == "expired"


def test_reconfirming_confirmed_approval_no_deadlock_and_raises_conflict(
    services: HubServices,
) -> None:
    apr = services.security.create_approval(
        action="ledger_delete",
        payload={"item_id": 12},
        actor="api",
    )
    services.security.confirm_approval(apr["id"], actor="owner")

    t0 = time.perf_counter()
    with pytest.raises(ConflictError):
        services.security.confirm_approval(apr["id"], actor="owner")
    assert time.perf_counter() - t0 < 1.0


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


def test_expired_approval_is_rejected_on_consume(services: HubServices) -> None:
    payload = {"item_id": 7}
    approval = services.security.create_approval(
        action="ledger_delete",
        payload=payload,
        actor="api",
    )
    token = approval["id"]
    services.security.confirm_approval(token, actor="owner")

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
    assert services.security.get_approval(token)["status"] == "expired"
