"""End-to-end tests for Streamable HTTP MCP endpoint and cross-module assistant workflows."""

from __future__ import annotations

import json
from typing import Any

from fastapi.testclient import TestClient

MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


def _mcp_rpc(
    client: TestClient,
    auth_headers: dict[str, str],
    method: str,
    params: dict[str, Any] | None = None,
    req_id: int = 1,
) -> dict[str, Any]:
    resp = client.post(
        "/mcp",
        headers={**auth_headers, **MCP_HEADERS},
        json={
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params or {},
        },
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _extract_tool_json(rpc_response: dict[str, Any]) -> dict[str, Any]:
    result = rpc_response["result"]
    assert not result.get("isError", False), f"Unexpected MCP tool error: {result}"
    if "structuredContent" in result and isinstance(result["structuredContent"], dict):
        return result["structuredContent"]
    text = result["content"][0]["text"]
    return json.loads(text)


def test_mcp_http_requires_bearer_auth(client: TestClient) -> None:
    resp = client.post(
        "/mcp",
        headers=MCP_HEADERS,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    )
    assert resp.status_code == 401


def test_mcp_tools_list_exposes_modules_and_hides_owner_confirm(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    data = _mcp_rpc(client, auth_headers, "tools/list")
    tool_names = {t["name"] for t in data["result"]["tools"]}

    expected_tools = {
        "mail_list_signals",
        "mail_get_message",
        "mail_sync",
        "ledger_query",
        "ledger_upsert",
        "ledger_update_status",
        "tg_list_inbox",
        "tg_channel_feed",
        "tg_send_push",
        "tg_create_channel_draft",
        "tg_publish_channel_draft",
        "pulse_get_snapshot",
        "pulse_get_diff",
        "pulse_sync",
        "pulse_record_quota",
        "rules_get_effective",
        "rules_upsert",
        "rules_check_action",
        "stage_tool_request",
        "list_tool_requests",
        "dispatch_tool_request",
        "mark_tool_request_done",
    }
    assert expected_tools.issubset(tool_names)
    # Critical security invariant: AI client cannot self-confirm gated actions via MCP
    assert "confirm_approval" not in tool_names
    assert "approve_tool_request" not in tool_names


def test_mcp_end_to_end_mail_to_ledger_and_gated_dispatch(
    client: TestClient,
    auth_headers: dict[str, str],
    owner_headers: dict[str, str],
) -> None:
    # 1. MCP syncs mock mail and reads university signal
    sync_res = _extract_tool_json(
        _mcp_rpc(client, auth_headers, "tools/call", {"name": "mail_sync", "arguments": {}}, req_id=1)
    )
    assert sync_res["added"] == 6

    signals = _extract_tool_json(
        _mcp_rpc(
            client,
            auth_headers,
            "tools/call",
            {"name": "mail_list_signals", "arguments": {"category": "uni"}},
            req_id=2,
        )
    )
    assert signals["count"] == 1
    uni_mail = signals["items"][0]

    # 2. MCP writes to ledger idempotently (twice -> second returns created=False)
    upsert_args = {
        "title": uni_mail["subject"],
        "type": "exam",
        "due_at": "2026-12-26T09:00:00+03:00",
        "project_tag": "uni",
        "source_ref": f"mail:{uni_mail['id']}",
    }
    u1 = _extract_tool_json(
        _mcp_rpc(
            client,
            auth_headers,
            "tools/call",
            {"name": "ledger_upsert", "arguments": upsert_args},
            req_id=3,
        )
    )
    u2 = _extract_tool_json(
        _mcp_rpc(
            client,
            auth_headers,
            "tools/call",
            {"name": "ledger_upsert", "arguments": upsert_args},
            req_id=4,
        )
    )
    assert u1["created"] is True
    assert u2["created"] is False
    assert u1["item"]["id"] == u2["item"]["id"]

    # 3. MCP requesting blocked mailbox fails with error
    blocked_rpc = _mcp_rpc(
        client,
        auth_headers,
        "tools/call",
        {
            "name": "mail_list_signals",
            "arguments": {"accounts": ["secondary1@example.com"]},
        },
        req_id=5,
    )
    assert blocked_rpc["result"].get("isError") is True

    # 4. MCP stages Antigravity tool request (safe draft), dispatch fails before owner confirms
    staged = _extract_tool_json(
        _mcp_rpc(
            client,
            auth_headers,
            "tools/call",
            {
                "name": "stage_tool_request",
                "arguments": {
                    "title": "University grades notifier",
                    "problem": "Track grades from portal",
                    "target_module": "ledger",
                    "proposed_mcp_tools": ["uni_grades_check"],
                    "acceptance_criteria": ["Read-only", "pytest"],
                    "channel": "mock",
                },
            },
            req_id=6,
        )
    )
    assert staged["status"] == "draft"
    req_id = staged["id"]
    token = staged["approval_token"]

    denied_dispatch = _mcp_rpc(
        client,
        auth_headers,
        "tools/call",
        {
            "name": "dispatch_tool_request",
            "arguments": {"request_id": req_id, "approval_token": token},
        },
        req_id=7,
    )
    assert denied_dispatch["result"].get("isError") is True

    # 5. Owner confirms via REST using OWNER_CONFIRM_TOKEN -> MCP dispatch now succeeds ONCE
    assert client.post(f"/approvals/{token}/confirm", headers=owner_headers).status_code == 200
    ok_dispatch = _extract_tool_json(
        _mcp_rpc(
            client,
            auth_headers,
            "tools/call",
            {
                "name": "dispatch_tool_request",
                "arguments": {"request_id": req_id, "approval_token": token},
            },
            req_id=8,
        )
    )
    assert ok_dispatch["request"]["status"] == "dispatched"
    assert ok_dispatch["delivery"]["adapter"] == "mock"
