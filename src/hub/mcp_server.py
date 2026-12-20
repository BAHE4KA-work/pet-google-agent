"""Thin MCP adapter (stdio + Streamable HTTP) over Personal Assistant Hub services."""

from __future__ import annotations

from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from hub.services import HubServices, build_services


def create_mcp_server(services: HubServices, *, actor: str = "mcp-client") -> FastMCP:
    """Create a FastMCP instance exposing read, draft, and explicitly gated tools.

    Security invariant: owner approval confirmation (`confirm_approval`) is intentionally
    NOT exposed as an MCP tool so an AI client cannot self-approve gated operations.
    """
    mcp = FastMCP(
        name="assistant-hub",
        instructions=(
            "Personal Assistant Hub MCP interface. Read mail signals from allowlisted accounts, "
            "track commitments in Europe/Moscow TZ, inspect Dev Pulse diffs, consult rules-engine, "
            "and stage Antigravity tool requests as drafts. Mutating/publishing/dispatching actions "
            "require an owner-confirmed one-time approval_token."
        ),
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=["127.0.0.1:*", "localhost:*", "[::1]:*"],
            allowed_origins=[
                "http://127.0.0.1:*",
                "http://localhost:*",
                "http://[::1]:*",
            ],
        ),
    )

    # === Mail Bridge (strictly read-only) ===
    @mcp.tool()
    def mail_list_signals(
        accounts: list[str] | None = None,
        since_hours: int = 48,
        category: str = "all",
        limit: int = 50,
    ) -> dict[str, Any]:
        """List mail signals from allowlisted mailboxes. Non-allowlisted accounts fail with 403."""
        return services.mail.list_signals(
            accounts=accounts,
            since_hours=since_hours,
            category=category,
            limit=limit,
            actor=actor,
        )

    @mcp.tool()
    def mail_get_message(message_id: int) -> dict[str, Any]:
        """Get a sanitized plain-text email message by ID without HTML or tracking pixels."""
        return services.mail.get_message(message_id, actor=actor)

    @mcp.tool()
    def mail_sync(accounts: list[str] | None = None) -> dict[str, Any]:
        """Run incremental read-only IMAP sync across allowlisted mailboxes."""
        return services.mail.sync(accounts=accounts, actor=actor)

    # === Ledger ===
    @mcp.tool()
    def ledger_query(
        type: str | None = None,
        status: str | None = None,
        project_tag: str | None = None,
        due_before: str | None = None,
    ) -> dict[str, Any]:
        """Query commitments (deadline|exam|subscription|ticket|milestone) with overdue/7d counts."""
        return services.ledger.query_items(
            item_type=type,
            status=status,
            project_tag=project_tag,
            due_before=due_before,
            actor=actor,
        )

    @mcp.tool()
    def ledger_upsert(
        title: str,
        type: str,
        due_at: str | None = None,
        project_tag: str = "general",
        source_ref: str | None = None,
        recurrence: str | None = None,
        notes: str = "",
        dedupe_key: str | None = None,
    ) -> dict[str, Any]:
        """Create or idempotently update a commitment normalized to Europe/Moscow TZ."""
        return services.ledger.upsert_item(
            title=title,
            item_type=type,
            due_at=due_at,
            project_tag=project_tag,
            source_ref=source_ref,
            recurrence=recurrence,
            notes=notes,
            dedupe_key=dedupe_key,
            actor=actor,
        )

    @mcp.tool()
    def ledger_update_status(
        item_id: int,
        status: str | None = None,
        due_at: str | None = None,
        notes: str | None = None,
        project_tag: str | None = None,
        recurrence: str | None = None,
        confirm_token: str | None = None,
    ) -> dict[str, Any]:
        """Update commitment status/deadline. Soft-delete (status='deleted') requires confirm_token."""
        return services.ledger.update_item(
            item_id,
            status=status,
            due_at=due_at,
            notes=notes,
            project_tag=project_tag,
            recurrence=recurrence,
            confirm_token=confirm_token,
            actor=actor,
        )

    # === Telegram Gateway ===
    @mcp.tool()
    def tg_list_inbox(status: str = "new", limit: int = 50) -> dict[str, Any]:
        """List incoming text/voice inbox notes from the owner."""
        return services.tg.list_inbox(status=status, limit=limit, actor=actor)

    @mcp.tool()
    def tg_channel_feed(limit: int = 20) -> dict[str, Any]:
        """Read-only JSON feed of cached posts from the configured Telegram channel."""
        return services.tg.get_channel_feed(limit=limit, actor=actor)

    @mcp.tool()
    def tg_send_push(
        text: str,
        urgent: bool = False,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        """Send a push notification to the owner (queued during quiet hours unless urgent=True)."""
        return services.tg.send_push(
            text=text,
            urgent=urgent,
            idempotency_key=idempotency_key,
            actor=actor,
        )

    @mcp.tool()
    def tg_create_channel_draft(text: str, media_kind: str = "text") -> dict[str, Any]:
        """Stage a draft post for the configured Telegram channel and issue a pending approval_id (no posting)."""
        return services.tg.create_channel_draft(text=text, media_kind=media_kind, actor=actor)

    @mcp.tool()
    def tg_publish_channel_draft(draft_id: int, approval_id: str) -> dict[str, Any]:
        """Gated: publish a channel draft using an owner-confirmed one-time approval_id."""
        return services.tg.publish_channel_draft(
            draft_id=draft_id,
            approval_id=approval_id,
            actor=actor,
        )

    # === Dev Pulse (read-only) ===
    @mcp.tool()
    def pulse_get_snapshot(sources: list[str] | None = None) -> dict[str, Any]:
        """Return latest cached snapshots for github, modrinth, hf, and quotas."""
        return services.pulse.get_snapshot(sources=sources, actor=actor)

    @mcp.tool()
    def pulse_get_diff(
        since: str | None = None,
        sources: list[str] | None = None,
    ) -> dict[str, Any]:
        """Return field-level changes since a timestamp or previous snapshot."""
        return services.pulse.get_diff(since=since, sources=sources, actor=actor)

    @mcp.tool()
    def pulse_sync(sources: list[str] | None = None) -> dict[str, Any]:
        """Refresh GitHub, Modrinth, and Hugging Face snapshots with ETag and 429 backoff."""
        return services.pulse.sync(sources=sources, actor=actor)

    @mcp.tool()
    def pulse_record_quota(
        tool_name: str,
        remaining: float,
        limit_total: float | None = None,
        unit: str = "requests",
        reset_at: str | None = None,
        notes: str = "",
    ) -> dict[str, Any]:
        """Record manual quota balance and reset date for tools without a public API."""
        return services.pulse.record_quota(
            tool_name=tool_name,
            remaining=remaining,
            limit_total=limit_total,
            unit=unit,
            reset_at=reset_at,
            notes=notes,
            actor=actor,
        )

    # === Rules Engine ===
    @mcp.tool()
    def rules_get_effective() -> dict[str, Any]:
        """Return the effective rules bundle (quiet_hours, muted_senders, priority_topics, autonomy_mode, banned_mashups)."""
        return services.rules.get_effective(actor=actor)

    @mcp.tool()
    def rules_upsert(
        key: str,
        value: Any,
        scope: str = "global",
        mode: str = "allow",
        confirm_token: str | None = None,
    ) -> dict[str, Any]:
        """Create or update a behavioral rule. Lowering protection or touching allowlist requires confirm_token."""
        return services.rules.set_rule(
            key=key,
            value=value,
            scope=scope,
            mode=mode,
            confirm_token=confirm_token,
            actor=actor,
        )

    @mcp.tool()
    def rules_check_action(
        action: str,
        payload_meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate an action against effective rules (deny > require_confirm > queue > allow)."""
        return services.rules.evaluate(action=action, payload_meta=payload_meta, actor=actor)

    # === Antigravity Dispatch ===
    @mcp.tool()
    def stage_tool_request(
        title: str,
        problem: str,
        target_module: str,
        proposed_mcp_tools: list[str] | None = None,
        acceptance_criteria: list[str] | None = None,
        priority: str = "medium",
        channel: str | None = None,
    ) -> dict[str, Any]:
        """Safely stage a new Antigravity tool request locally (status=draft, zero external calls)."""
        return services.dispatch.stage_tool_request(
            title=title,
            problem=problem,
            target_module=target_module,
            proposed_mcp_tools=proposed_mcp_tools,
            acceptance_criteria=acceptance_criteria,
            priority=priority,
            channel=channel,
            actor=actor,
        )

    @mcp.tool()
    def list_tool_requests(status: str = "all") -> dict[str, Any]:
        """List Antigravity dispatch queue items filtered by status (draft|approved|dispatched|done|rejected|all)."""
        return services.dispatch.list_tool_requests(status=status, actor=actor)

    @mcp.tool()
    def send_tool_request_review(request_id: int) -> dict[str, Any]:
        """Send a staged draft tool request card to owner's Telegram with approve/reject buttons."""
        return services.dispatch.send_draft_review_card(request_id, actor=actor)

    @mcp.tool()
    def dispatch_tool_request(
        request_id: int,
        approval_token: str,
        channel: str | None = None,
    ) -> dict[str, Any]:
        """Gated: dispatch an approved tool request via github_spec|telegram_prompt|local_bridge|mock using one-time approval_token."""
        return services.dispatch.dispatch_tool_request(
            request_id=request_id,
            approval_token=approval_token,
            channel=channel,
            actor=actor,
        )

    @mcp.tool()
    def mark_tool_request_done(
        request_id: int,
        pr_url: str,
        summary: str,
    ) -> dict[str, Any]:
        """Mark a dispatched Antigravity tool request as done with PR URL and summary."""
        return services.dispatch.mark_tool_request_done(
            request_id=request_id,
            pr_url=pr_url,
            summary=summary,
            actor=actor,
        )

    return mcp


def run_stdio() -> None:
    """Entrypoint for running the MCP server over stdio."""
    services = build_services()
    mcp = create_mcp_server(services, actor="mcp-stdio")
    mcp.run(transport="stdio")


if __name__ == "__main__":
    run_stdio()
