"""Tests for Antigravity Dispatch Queue (antigravity-dispatch)."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from hub.modules.antigravity_dispatch import validate_feature_branch
from hub.modules.tg_gateway import MockTelegramTransport
from hub.security import ValidationHubError
from hub.services import HubServices
from tests.conftest import TEST_API_KEY


def test_stage_tool_request_is_local_draft_only_with_zero_external_io(
    client: TestClient,
    auth_headers: dict[str, str],
    services: HubServices,
    tg_transport: MockTelegramTransport,
) -> None:
    specs_dir = Path(services.settings.dispatch_specs_dir)
    resp = client.post(
        "/dispatch/requests",
        json={
            "title": "Добавить календарь пар университета",
            "problem": f"Нужно парсить расписание (случайно попал ключ {TEST_API_KEY})",
            "target_module": "ledger",
            "proposed_mcp_tools": ["uni_schedule_sync"],
            "acceptance_criteria": ["Учёт чётной/нечётной недели", "Покрытие pytest"],
            "priority": "high",
            "channel": "github_spec",
        },
        headers=auth_headers,
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "draft"
    assert data["branch_name"].startswith("feat/")
    assert data["approval_token"].startswith("apr_")

    # Anti-footgun: secrets are scrubbed from stored spec
    assert TEST_API_KEY not in data["spec_markdown"]
    assert "[REDACTED_SECRET]" in data["spec_markdown"]

    # Zero external IO on stage (no files written, no Telegram sent)
    assert not specs_dir.exists() or list(specs_dir.glob("*.md")) == []
    assert len(tg_transport.sent_messages) == 0


def test_dispatch_requires_confirmed_one_time_approval_and_writes_spec(
    client: TestClient,
    auth_headers: dict[str, str],
    owner_headers: dict[str, str],
    services: HubServices,
) -> None:
    staged = client.post(
        "/dispatch/requests",
        json={
            "title": "RSS digest connector",
            "problem": "Collect tech blog updates cleanly.",
            "target_module": "dev_pulse",
            "proposed_mcp_tools": ["rss_list_updates"],
            "acceptance_criteria": ["ETag support", "Unit tests"],
            "priority": "medium",
            "channel": "github_spec",
        },
        headers=auth_headers,
    ).json()
    req_id = staged["id"]
    token = staged["approval_token"]

    # 1. Dispatch without token -> 403
    r_no_tok = client.post(f"/dispatch/requests/{req_id}/send", json={}, headers=auth_headers)
    assert r_no_tok.status_code == 403

    # 2. Dispatch with unconfirmed (pending) token -> 403
    r_pending = client.post(
        f"/dispatch/requests/{req_id}/send",
        json={"approval_token": token},
        headers=auth_headers,
    )
    assert r_pending.status_code == 403

    # Still draft and no file created
    cur = client.get(f"/dispatch/requests/{req_id}", headers=auth_headers).json()
    assert cur["status"] == "draft"

    # 3. Owner confirms approval with dedicated OWNER_CONFIRM_TOKEN -> status becomes approved
    conf = client.post(f"/approvals/{token}/confirm", headers=owner_headers)
    assert conf.status_code == 200
    approved = client.get(f"/dispatch/requests/{req_id}", headers=auth_headers).json()
    assert approved["status"] == "approved"

    # 3b. Attempting to swap channel after approval MUST fail (channel is hashed in approval payload)
    r_swap = client.post(
        f"/dispatch/requests/{req_id}/send",
        json={"approval_token": token, "channel": "local_bridge"},
        headers=auth_headers,
    )
    assert r_swap.status_code == 403

    # 4. Dispatch succeeds ONCE -> writes docs/specs/<slug>.md
    sent = client.post(
        f"/dispatch/requests/{req_id}/send",
        json={"approval_token": token},
        headers=auth_headers,
    )
    assert sent.status_code == 200
    body = sent.json()
    assert body["request"]["status"] == "dispatched"
    spec_file = Path(body["delivery"]["spec_file"])
    assert spec_file.exists()
    assert spec_file.parent == Path(services.settings.dispatch_specs_dir).resolve()
    content = spec_file.read_text(encoding="utf-8")
    assert "feat/rss-digest-connector" in content
    assert "never commit directly to `main`" in content

    # 5. Replay dispatch fails (status already dispatched & token consumed)
    r_replay = client.post(
        f"/dispatch/requests/{req_id}/send",
        json={"approval_token": token},
        headers=auth_headers,
    )
    assert r_replay.status_code in {403, 409}

    # 6. Mark done returns PR URL and summary into assistant context
    done = client.post(
        f"/dispatch/requests/{req_id}/done",
        json={
            "pr_url": "https://github.com/dev-user/assistant-hub/pull/12",
            "summary": "Implemented rss_list_updates in feat/rss-digest-connector",
        },
        headers=auth_headers,
    )
    assert done.status_code == 200
    assert done.json()["status"] == "done"
    assert done.json()["pr_url"].endswith("/pull/12")


def test_dispatch_draft_review_card_and_configured_repo(
    client: TestClient,
    auth_headers: dict[str, str],
    services: HubServices,
    tg_transport: MockTelegramTransport,
) -> None:
    assert services.settings.github_dispatch_repo == "dev-user/assistant-hub"
    staged = client.post(
        "/dispatch/requests",
        json={
            "title": "Local notes sync",
            "problem": "Sync local markdown notes.",
            "target_module": "ledger",
            "proposed_mcp_tools": ["notes_sync"],
            "acceptance_criteria": ["Read-only"],
            "channel": "mock",
        },
        headers=auth_headers,
    ).json()

    # Explicitly send draft review card to Telegram (note: respects quiet hours, so test daytime or force)
    # Set quiet hours disabled? Better: check queued or sent cleanly, and verify approval flow.
    rev = client.post(
        f"/dispatch/requests/{staged['id']}/review",
        headers=auth_headers,
    )
    assert rev.status_code == 200
    body = rev.json()
    assert body["approval_token"] == staged["approval_token"]
    assert body["push"]["sent"] is True or body["push"]["queued"] is True


def test_dispatch_telegram_prompt_and_mock_adapters(
    client: TestClient,
    auth_headers: dict[str, str],
    owner_headers: dict[str, str],
    tg_transport: MockTelegramTransport,
) -> None:
    staged = client.post(
        "/dispatch/requests",
        json={
            "title": "Steam wishlist tracker",
            "problem": "Track discounts cleanly.",
            "target_module": "dev_pulse",
            "proposed_mcp_tools": ["steam_wishlist_check"],
            "acceptance_criteria": ["Read-only API"],
            "channel": "telegram_prompt",
        },
        headers=auth_headers,
    ).json()
    assert client.post(f"/approvals/{staged['approval_token']}/confirm", headers=owner_headers).status_code == 200
    res = client.post(
        f"/dispatch/requests/{staged['id']}/send",
        json={"approval_token": staged["approval_token"], "channel": "telegram_prompt"},
        headers=auth_headers,
    )
    assert res.status_code == 200
    assert len(tg_transport.sent_messages) == 1
    assert "feat/steam-wishlist-tracker" in tg_transport.sent_messages[0]["text"]


@pytest.mark.parametrize("bad_branch", ["main", "master", "feat/../main", "release/v1", "feat/"])
def test_validate_feature_branch_blocks_non_feat_branches(bad_branch: str) -> None:
    with pytest.raises(ValidationHubError):
        validate_feature_branch(bad_branch)


def test_dispatch_delivery_failure_preserves_confirmed_approval_token(
    services: HubServices,
) -> None:
    import httpx

    from hub.modules.antigravity_dispatch import AntigravityDispatchService

    attempts = {"n": 0}

    def bridge_handler(_request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return httpx.Response(503, text="Bridge temporarily unavailable")
        return httpx.Response(200, json={"accepted": True})

    cfg = services.settings.model_copy(update={"local_bridge_url": "http://127.0.0.1:19999/hook"})
    dispatch = AntigravityDispatchService(
        cfg,
        services.db,
        services.security,
        tg_gateway=services.tg,
        http_client=httpx.Client(transport=httpx.MockTransport(bridge_handler)),
    )
    staged = dispatch.stage_tool_request(
        title="Local bridge retry test",
        problem="Verify token rollback on transient bridge error.",
        target_module="dev_pulse",
        channel="local_bridge",
    )
    token = staged["approval_token"]
    services.security.confirm_approval(token, actor="owner")

    # First attempt fails with 503 -> token MUST NOT be burned
    with pytest.raises(httpx.HTTPStatusError):
        dispatch.dispatch_tool_request(request_id=staged["id"], approval_token=token)
    assert services.security.get_approval(token)["status"] == "confirmed"
    assert dispatch.get_tool_request(staged["id"])["status"] == "approved"

    # Second attempt succeeds -> token is now consumed and status is dispatched
    ok = dispatch.dispatch_tool_request(request_id=staged["id"], approval_token=token)
    assert ok["request"]["status"] == "dispatched"
    assert services.security.get_approval(token)["status"] == "consumed"


def test_scrub_secrets_redacts_base64_and_urlencoded_variants(services: HubServices) -> None:
    import base64
    from urllib.parse import quote

    b64_key = base64.b64encode(TEST_API_KEY.encode("utf-8")).decode("ascii")
    url_key = quote(TEST_API_KEY, safe="")
    raw = f"raw={TEST_API_KEY} b64={b64_key} url={url_key} gh=ghp_1234567890abcdef123456"
    scrubbed = services.dispatch._scrub_secrets(raw)
    assert TEST_API_KEY not in scrubbed
    assert b64_key not in scrubbed
    assert url_key not in scrubbed
    assert "ghp_1234567890" not in scrubbed


@pytest.mark.parametrize(
    "bad_pr_url",
    [
        "http://github.com/dev-user/assistant-hub/pull/1",
        "https://evil.example/dev-user/assistant-hub/pull/1",
        "https://github.com/dev-user/assistant-hub/issues/1",
        "javascript:alert(1)",
    ],
)
def test_mark_done_rejects_invalid_pr_url(
    client: TestClient,
    auth_headers: dict[str, str],
    owner_headers: dict[str, str],
    bad_pr_url: str,
) -> None:
    staged = client.post(
        "/dispatch/requests",
        json={
            "title": f"PR URL validation {abs(hash(bad_pr_url)) % 10000}",
            "problem": "Validate strict GitHub PR URL.",
            "target_module": "ledger",
            "channel": "mock",
        },
        headers=auth_headers,
    ).json()
    client.post(f"/approvals/{staged['approval_token']}/confirm", headers=owner_headers)
    client.post(
        f"/dispatch/requests/{staged['id']}/send",
        json={"approval_token": staged["approval_token"]},
        headers=auth_headers,
    )
    resp = client.post(
        f"/dispatch/requests/{staged['id']}/done",
        json={"pr_url": bad_pr_url, "summary": "test"},
        headers=auth_headers,
    )
    assert resp.status_code == 422
