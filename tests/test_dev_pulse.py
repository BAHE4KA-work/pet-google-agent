"""Tests for Project & Quota Pulse (dev-pulse): ETag, 429 backoff, offline cache, diffs."""

from __future__ import annotations

import httpx
from fastapi.testclient import TestClient

from hub.config import Settings
from hub.modules.dev_pulse import DevPulseService
from hub.services import HubServices


def test_pulse_mock_sync_quotas_and_diff(
    client: TestClient,
    auth_headers: dict[str, str],
) -> None:
    sync_resp = client.post("/pulse/sync", json={}, headers=auth_headers)
    assert sync_resp.status_code == 200
    assert sync_resp.json()["partial"] is False

    snap = client.get("/pulse/snapshot", headers=auth_headers).json()
    assert "dev-user" in snap["snapshots"]["github"]
    assert "mod-author" in snap["snapshots"]["modrinth"]
    assert "hf-author" in snap["snapshots"]["hf"]

    # Record two manual quota snapshots to verify field-level diff
    q1 = client.post(
        "/pulse/quotas",
        json={"tool_name": "gemini-pro", "remaining": 100, "limit_total": 100, "unit": "prompts"},
        headers=auth_headers,
    ).json()
    q2 = client.post(
        "/pulse/quotas",
        json={"tool_name": "gemini-pro", "remaining": 72, "limit_total": 100, "unit": "prompts"},
        headers=auth_headers,
    ).json()
    assert q2["id"] > q1["id"]

    diff = client.get(
        "/pulse/diff",
        params={"sources": ["quotas"]},
        headers=auth_headers,
    ).json()
    assert diff["count"] == 1
    change = diff["changes"][0]
    assert change["source"] == "quotas"
    assert change["target"] == "gemini-pro"
    assert change["field"] == "remaining"
    assert change["prev"] == 100
    assert change["curr"] == 72


def test_pulse_etag_304_429_backoff_and_offline_preservation(
    services: HubServices,
    test_settings: Settings,
) -> None:
    calls: list[dict[str, str]] = []
    sleeps: list[float] = []
    state = {"mode": "v1", "attempt": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append({"url": str(request.url), "if_none_match": request.headers.get("If-None-Match", "")})
        if state["mode"] == "v1":
            return httpx.Response(
                200,
                headers={"ETag": 'W/"etag-v1"'},
                json=[{"name": "assistant-hub", "stargazers_count": 3, "open_issues_count": 1, "forks_count": 0, "pushed_at": "2026-12-19T10:00:00Z"}],
            )
        if state["mode"] == "304":
            assert request.headers.get("If-None-Match") == 'W/"etag-v1"'
            return httpx.Response(304, headers={"ETag": 'W/"etag-v1"'})
        if state["mode"] == "429_then_v2":
            state["attempt"] += 1
            if state["attempt"] == 1:
                return httpx.Response(429, headers={"Retry-After": "1"})
            return httpx.Response(
                200,
                headers={"ETag": 'W/"etag-v2"'},
                json=[{"name": "assistant-hub", "stargazers_count": 5, "open_issues_count": 0, "forks_count": 1, "pushed_at": "2026-12-20T01:00:00Z"}],
            )
        raise httpx.ConnectError("network down")

    cfg = test_settings.model_copy(update={"pulse_mock_mode": False})
    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    pulse = DevPulseService(
        cfg,
        services.db,
        services.security,
        http_client=http_client,
        sleep_fn=sleeps.append,
    )

    # 1. Initial sync -> stores v1 + ETag
    r1 = pulse.sync(sources=["github"], actor="test")
    assert r1["results"]["github"]["status"] == "updated"

    # 2. Second sync sends If-None-Match and receives 304 Not Modified
    state["mode"] = "304"
    r2 = pulse.sync(sources=["github"], actor="test")
    assert r2["results"]["github"]["status"] == "not_modified"

    # 3. Third sync hits 429, backs off, retries, gets v2 -> diff shows stars 3 -> 5
    state["mode"] = "429_then_v2"
    r3 = pulse.sync(sources=["github"], actor="test")
    assert r3["results"]["github"]["status"] == "updated"
    assert len(sleeps) == 1

    diff = pulse.get_diff(sources=["github"], actor="test")
    fields = {c["field"]: (c["prev"], c["curr"]) for c in diff["changes"]}
    assert fields["repos[assistant-hub].stars"] == (3, 5)
    assert fields["repos[assistant-hub].open_issues"] == (1, 0)

    # 4. Offline error preserves last valid cached snapshot (v2) and sanitizes raw exception text
    state["mode"] = "offline"
    r4 = pulse.sync(sources=["github"], actor="test")
    assert r4["partial"] is True
    assert r4["results"]["github"]["status"] == "stale_cached"
    assert r4["results"]["github"]["error"] == "upstream_network_error"
    assert "network down" not in r4["errors"][0]["error"]
    snap = pulse.get_snapshot(sources=["github"], actor="test")
    assert snap["snapshots"]["github"]["dev-user"]["payload"]["repos"][0]["stars"] == 5


def test_pulse_url_quotes_usernames_safely(
    services: HubServices,
    test_settings: Settings,
) -> None:
    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        return httpx.Response(200, json=[])

    cfg = test_settings.model_copy(
        update={
            "pulse_mock_mode": False,
            "pulse_github_user": "user/../../evil?x=1",
            "pulse_modrinth_user": "mod user/1",
            "pulse_hf_user": "hf&author=bad",
        }
    )
    pulse = DevPulseService(
        cfg,
        services.db,
        services.security,
        http_client=httpx.Client(transport=httpx.MockTransport(handler)),
    )
    pulse.sync(sources=["github", "modrinth", "hf"], actor="test")
    assert any("user%2F..%2F..%2Fevil%3Fx%3D1" in u for u in requested_urls)
    assert any("mod%20user%2F1" in u for u in requested_urls)
    assert any("hf%26author%3Dbad" in u for u in requested_urls)
