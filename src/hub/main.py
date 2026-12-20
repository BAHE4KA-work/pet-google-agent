"""FastAPI application, APScheduler background jobs, and mounted Streamable HTTP MCP endpoint."""

from __future__ import annotations

import asyncio
import hmac
import logging
from contextlib import asynccontextmanager, suppress
from typing import Any

import uvicorn
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from starlette.datastructures import Headers
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from hub import __version__
from hub.config import Settings
from hub.mcp_server import create_mcp_server
from hub.security import HubError, SecurityService, UnauthorizedError, ValidationHubError
from hub.services import HubServices, build_services

logger = logging.getLogger("assistant_hub")


# === Pydantic Request Schemas ===


class ApprovalCreateBody(BaseModel):
    action: str
    payload: dict[str, Any] = Field(default_factory=dict)
    ttl_minutes: int | None = Field(default=None, ge=1, le=120)


class MailSyncBody(BaseModel):
    accounts: list[str] | None = None


class LedgerUpsertBody(BaseModel):
    title: str
    type: str
    due_at: str | None = None
    project_tag: str = "general"
    source_ref: str | None = None
    recurrence: str | None = None
    notes: str = ""
    dedupe_key: str | None = None


class LedgerPatchBody(BaseModel):
    status: str | None = None
    due_at: str | None = None
    notes: str | None = None
    project_tag: str | None = None
    recurrence: str | None = None
    confirm_token: str | None = None


class TgNotifyBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str
    urgent: bool = False
    idempotency_key: str | None = None
    reply_markup: dict[str, Any] | None = None


class TelegramWebhookUpdate(BaseModel):
    model_config = ConfigDict(extra="allow")

    update_id: int | None = None
    message: dict[str, Any] | None = None
    channel_post: dict[str, Any] | None = None
    callback_query: dict[str, Any] | None = None


class TgChannelDraftBody(BaseModel):
    text: str
    media_kind: str = "text"


class TgChannelPublishBody(BaseModel):
    draft_id: int
    approval_id: str | None = None


class PulseSyncBody(BaseModel):
    sources: list[str] | None = None


class PulseQuotaBody(BaseModel):
    tool_name: str
    remaining: float
    limit_total: float | None = None
    unit: str = "requests"
    reset_at: str | None = None
    notes: str = ""


class RuleSetBody(BaseModel):
    key: str
    value: Any
    scope: str = "global"
    mode: str = "allow"
    confirm_token: str | None = None


class RuleEvaluateBody(BaseModel):
    action: str
    payload_meta: dict[str, Any] = Field(default_factory=dict)


class DispatchStageBody(BaseModel):
    title: str
    problem: str
    target_module: str
    proposed_mcp_tools: list[str] = Field(default_factory=list)
    acceptance_criteria: list[str] = Field(default_factory=list)
    priority: str = "medium"
    channel: str | None = None


class DispatchSendBody(BaseModel):
    approval_token: str | None = None
    channel: str | None = None


class DispatchDoneBody(BaseModel):
    pr_url: str
    summary: str


class _BearerProtectedASGI:
    """ASGI wrapper protecting Streamable HTTP /mcp with HUB_API_KEY Bearer auth."""

    def __init__(self, inner: ASGIApp, security: SecurityService) -> None:
        self.inner = inner
        self.security = security

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http":
            headers = Headers(scope=scope)
            try:
                self.security.verify_bearer_token(
                    headers.get("authorization"),
                    tool="mcp_streamable_http",
                    target=scope.get("path", "/mcp"),
                )
            except UnauthorizedError as exc:
                resp = JSONResponse({"detail": exc.detail, "code": exc.code}, status_code=401)
                await resp(scope, receive, send)
                return
        await self.inner(scope, receive, send)


def create_app(
    settings: Settings | None = None,
    *,
    services: HubServices | None = None,
) -> FastAPI:
    svc = services or build_services(settings=settings, migrate=True)
    mcp_server = create_mcp_server(svc, actor="mcp-http")
    mcp_http_app = mcp_server.streamable_http_app()

    scheduler = AsyncIOScheduler(timezone=svc.settings.tz)

    def _job_mail_sync() -> None:
        try:
            svc.mail.sync(actor="scheduler")
        except Exception:
            logger.exception("Scheduled mail_sync failed")

    def _job_pulse_sync() -> None:
        try:
            svc.pulse.sync(actor="scheduler")
        except Exception:
            logger.exception("Scheduled pulse_sync failed")

    def _job_tg_flush() -> None:
        try:
            svc.tg.flush_queued_pushes(actor="scheduler")
        except Exception:
            logger.exception("Scheduled tg_flush_queue failed")

    def _job_wal_checkpoint() -> None:
        try:
            svc.db.checkpoint_wal("TRUNCATE")
        except Exception:
            logger.exception("Scheduled SQLite WAL checkpoint failed")

    polling_stop = asyncio.Event()
    polling_task: asyncio.Task[None] | None = None

    async def _tg_polling_loop() -> None:
        offset: int | None = None
        backoff = 1.0
        logger.info("Starting local Telegram long-polling loop (getUpdates)")
        while not polling_stop.is_set():
            try:
                offset, _ = await asyncio.to_thread(
                    svc.tg.poll_once,
                    offset,
                    timeout=svc.settings.tg_polling_timeout_seconds,
                    actor="tg_polling",
                )
                backoff = 1.0
            except asyncio.CancelledError:
                break
            except Exception:
                logger.exception("Telegram long-polling error; retrying in %.1fs", backoff)
                try:
                    await asyncio.wait_for(polling_stop.wait(), timeout=backoff)
                except TimeoutError:
                    pass
                backoff = min(backoff * 2.0, 30.0)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        nonlocal polling_task
        svc.db.migrate()
        if svc.settings.scheduler_enabled:
            scheduler.add_job(
                _job_mail_sync,
                trigger="interval",
                minutes=svc.settings.mail_sync_interval_minutes,
                id="mail_sync",
                replace_existing=True,
            )
            scheduler.add_job(
                _job_pulse_sync,
                trigger="interval",
                minutes=svc.settings.pulse_sync_interval_minutes,
                id="pulse_sync",
                replace_existing=True,
            )
            scheduler.add_job(
                _job_tg_flush,
                trigger="interval",
                minutes=5,
                id="tg_flush_queue",
                replace_existing=True,
            )
            scheduler.add_job(
                _job_wal_checkpoint,
                trigger="interval",
                hours=6,
                id="wal_checkpoint",
                replace_existing=True,
            )
            scheduler.start()
        if svc.tg.should_run_polling():
            polling_task = asyncio.create_task(_tg_polling_loop(), name="tg-long-polling")
        async with mcp_server.session_manager.run():
            yield
        polling_stop.set()
        if polling_task is not None:
            polling_task.cancel()
            with suppress(asyncio.CancelledError):
                await polling_task
        if scheduler.running:
            scheduler.shutdown(wait=True)

    app = FastAPI(
        title="Personal Assistant Hub",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.services = svc
    app.state.mcp_server = mcp_server

    @app.exception_handler(HubError)
    async def _hub_error_handler(_request: Request, exc: HubError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail, "code": exc.code},
        )

    def require_auth(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> str:
        return svc.security.verify_bearer_token(
            authorization,
            tool=f"{request.method} {request.url.path}",
            target=request.url.path,
        )

    def require_owner_auth(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> str:
        return svc.security.verify_owner_confirm_token(
            authorization,
            tool=f"{request.method} {request.url.path}",
            target=request.url.path,
        )

    # === Health & Audit ===

    @app.get("/health")
    def health() -> dict[str, Any]:
        """Minimal public health probe (intentionally hides DB table list & internal details)."""
        db_status = svc.db.health_check()
        ok = bool(db_status["ok"]) and db_status["journal_mode"] == "wal"
        return {
            "status": "ok" if ok else "degraded",
            "version": __version__,
        }

    @app.get("/health/details")
    def health_details(_actor: str = Depends(require_auth)) -> dict[str, Any]:
        """Authenticated diagnostic health view."""
        db_status = svc.db.health_check()
        return {
            "status": "ok" if db_status["ok"] else "degraded",
            "version": __version__,
            "timezone": svc.settings.hub_timezone,
            "db": db_status,
            "scheduler_enabled": svc.settings.scheduler_enabled,
            "tg_polling_active": polling_task is not None and not polling_task.done(),
        }

    @app.get("/audit")
    def list_audit(
        limit: int = Query(default=100, ge=1, le=500),
        _actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        items = svc.security.list_audit(limit=limit)
        return {"items": items, "count": len(items)}

    # === Approvals (one-time confirm-gate, 10m TTL) ===

    @app.post("/approvals/request")
    def request_approval(
        body: ApprovalCreateBody,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.security.create_approval(
            action=body.action,
            payload=body.payload,
            actor=actor,
            ttl_minutes=body.ttl_minutes,
        )

    @app.get("/approvals/{approval_id}")
    def get_approval(
        approval_id: str,
        _actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.security.get_approval(approval_id)

    @app.post("/approvals/{approval_id}/confirm")
    def confirm_approval(
        approval_id: str,
        actor: str = Depends(require_owner_auth),
    ) -> dict[str, Any]:
        return svc.security.confirm_approval(approval_id, actor=actor)

    @app.post("/approvals/{approval_id}/reject")
    def reject_approval(
        approval_id: str,
        actor: str = Depends(require_owner_auth),
    ) -> dict[str, Any]:
        return svc.security.reject_approval(approval_id, actor=actor)

    # === Module 1: Mail Bridge (strictly read-only) ===

    @app.get("/mail/messages")
    def mail_list_messages(
        accounts: list[str] | None = Query(default=None),
        since_hours: int = Query(default=48, ge=1, le=24 * 90),
        category: str = Query(default="all"),
        limit: int = Query(default=50, ge=1, le=200),
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.mail.list_signals(
            accounts=accounts,
            since_hours=since_hours,
            category=category,
            limit=limit,
            actor=actor,
        )

    @app.get("/mail/messages/{message_id}")
    def mail_get_message(
        message_id: int,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.mail.get_message(message_id, actor=actor)

    @app.post("/mail/sync")
    def mail_sync(
        body: MailSyncBody | None = None,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.mail.sync(accounts=body.accounts if body else None, actor=actor)

    # === Module 2: Ledger ===

    @app.get("/ledger/items")
    def ledger_list(
        type: str | None = Query(default=None),
        status: str | None = Query(default=None),
        project_tag: str | None = Query(default=None),
        due_before: str | None = Query(default=None),
        include_deleted: bool = Query(default=False),
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.ledger.query_items(
            item_type=type,
            status=status,
            project_tag=project_tag,
            due_before=due_before,
            include_deleted=include_deleted,
            actor=actor,
        )

    @app.post("/ledger/items")
    def ledger_upsert(
        body: LedgerUpsertBody,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.ledger.upsert_item(
            title=body.title,
            item_type=body.type,
            due_at=body.due_at,
            project_tag=body.project_tag,
            source_ref=body.source_ref,
            recurrence=body.recurrence,
            notes=body.notes,
            dedupe_key=body.dedupe_key,
            actor=actor,
        )

    @app.patch("/ledger/items/{item_id}")
    def ledger_patch(
        item_id: int,
        body: LedgerPatchBody,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.ledger.update_item(
            item_id,
            status=body.status,
            due_at=body.due_at,
            notes=body.notes,
            project_tag=body.project_tag,
            recurrence=body.recurrence,
            confirm_token=body.confirm_token,
            actor=actor,
        )

    # === Module 3: Telegram Gateway ===

    @app.post("/tg/webhook")
    async def tg_webhook(
        request: Request,
        authorization: str | None = Header(default=None),
        x_telegram_bot_api_secret_token: str | None = Header(default=None),
    ) -> dict[str, Any]:
        webhook_secret = (
            svc.settings.tg_webhook_secret.get_secret_value().strip()
            if svc.settings.tg_webhook_secret
            else ""
        )
        if webhook_secret:
            # Strict mode: NEVER fall back to Bearer HUB_API_KEY when TG_WEBHOOK_SECRET is configured
            if not x_telegram_bot_api_secret_token or not hmac.compare_digest(
                x_telegram_bot_api_secret_token, webhook_secret
            ):
                svc.security.record_audit(
                    actor="tg_webhook",
                    tool="POST /tg/webhook",
                    access_level="auth",
                    target="/tg/webhook",
                    result="deny:invalid_or_missing_webhook_secret",
                )
                raise UnauthorizedError("Missing or invalid X-Telegram-Bot-Api-Secret-Token.")
            actor = "tg_webhook"
        else:
            actor = svc.security.verify_bearer_token(
                authorization,
                tool="POST /tg/webhook",
                target="/tg/webhook",
            )

        try:
            raw_body = await request.json()
        except Exception as exc:
            raise ValidationHubError("Malformed JSON payload for Telegram webhook.") from exc
        if not isinstance(raw_body, dict):
            raise ValidationHubError("Telegram webhook payload must be a JSON object.")
        try:
            validated = TelegramWebhookUpdate.model_validate(raw_body)
        except ValidationError as exc:
            raise ValidationHubError(f"Invalid Telegram webhook update: {exc.errors()[0]['msg']}") from exc

        return svc.tg.ingest_update(validated.model_dump(exclude_none=True), actor=actor)

    @app.get("/tg/inbox")
    def tg_list_inbox(
        status: str = Query(default="new"),
        limit: int = Query(default=50, ge=1, le=200),
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.tg.list_inbox(status=status, limit=limit, actor=actor)

    @app.post("/tg/inbox/{item_id}/process")
    def tg_process_inbox(
        item_id: int,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.tg.mark_inbox_processed(item_id, actor=actor)

    @app.get("/tg/channel/feed")
    def tg_channel_feed(
        limit: int = Query(default=20, ge=1, le=100),
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.tg.get_channel_feed(limit=limit, actor=actor)

    @app.post("/tg/notify")
    def tg_notify(
        body: TgNotifyBody,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.tg.send_push(
            text=body.text,
            urgent=body.urgent,
            idempotency_key=body.idempotency_key,
            reply_markup=body.reply_markup,
            actor=actor,
        )

    @app.post("/tg/channel/draft")
    def tg_channel_draft(
        body: TgChannelDraftBody,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.tg.create_channel_draft(
            text=body.text,
            media_kind=body.media_kind,
            actor=actor,
        )

    @app.post("/tg/channel/publish")
    def tg_channel_publish(
        body: TgChannelPublishBody,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.tg.publish_channel_draft(
            draft_id=body.draft_id,
            approval_id=body.approval_id,
            actor=actor,
        )

    # === Module 4: Dev Pulse (read-only) ===

    @app.get("/pulse/snapshot")
    def pulse_snapshot(
        sources: list[str] | None = Query(default=None),
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.pulse.get_snapshot(sources=sources, actor=actor)

    @app.post("/pulse/sync")
    def pulse_sync(
        body: PulseSyncBody | None = None,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.pulse.sync(sources=body.sources if body else None, actor=actor)

    @app.get("/pulse/diff")
    def pulse_diff(
        since: str | None = Query(default=None),
        sources: list[str] | None = Query(default=None),
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.pulse.get_diff(since=since, sources=sources, actor=actor)

    @app.post("/pulse/quotas")
    def pulse_quotas(
        body: PulseQuotaBody,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.pulse.record_quota(
            tool_name=body.tool_name,
            remaining=body.remaining,
            limit_total=body.limit_total,
            unit=body.unit,
            reset_at=body.reset_at,
            notes=body.notes,
            actor=actor,
        )

    # === Module 5: Rules Engine ===

    @app.get("/rules/effective")
    def rules_effective(actor: str = Depends(require_auth)) -> dict[str, Any]:
        return svc.rules.get_effective(actor=actor)

    @app.post("/rules/set")
    def rules_set(
        body: RuleSetBody,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.rules.set_rule(
            key=body.key,
            value=body.value,
            scope=body.scope,
            mode=body.mode,
            confirm_token=body.confirm_token,
            actor=actor,
        )

    @app.post("/rules/evaluate")
    def rules_evaluate(
        body: RuleEvaluateBody,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.rules.evaluate(
            action=body.action,
            payload_meta=body.payload_meta,
            actor=actor,
        )

    # === Module 6: Antigravity Dispatch ===

    @app.post("/dispatch/requests")
    def dispatch_stage(
        body: DispatchStageBody,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.dispatch.stage_tool_request(
            title=body.title,
            problem=body.problem,
            target_module=body.target_module,
            proposed_mcp_tools=body.proposed_mcp_tools,
            acceptance_criteria=body.acceptance_criteria,
            priority=body.priority,
            channel=body.channel,
            actor=actor,
        )

    @app.get("/dispatch/requests")
    def dispatch_list(
        status: str = Query(default="all"),
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.dispatch.list_tool_requests(status=status, actor=actor)

    @app.get("/dispatch/requests/{request_id}")
    def dispatch_get(
        request_id: int,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.dispatch.get_tool_request(request_id, actor=actor)

    @app.post("/dispatch/requests/{request_id}/review")
    def dispatch_send_review(
        request_id: int,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.dispatch.send_draft_review_card(request_id, actor=actor)

    @app.post("/dispatch/requests/{request_id}/send")
    def dispatch_send(
        request_id: int,
        body: DispatchSendBody,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.dispatch.dispatch_tool_request(
            request_id=request_id,
            approval_token=body.approval_token,
            channel=body.channel,
            actor=actor,
        )

    @app.post("/dispatch/requests/{request_id}/done")
    def dispatch_done(
        request_id: int,
        body: DispatchDoneBody,
        actor: str = Depends(require_auth),
    ) -> dict[str, Any]:
        return svc.dispatch.mark_tool_request_done(
            request_id=request_id,
            pr_url=body.pr_url,
            summary=body.summary,
            actor=actor,
        )

    # Mount Bearer-protected Streamable HTTP MCP directly at /mcp (no 307 trailing-slash redirect)
    app.router.routes.append(
        Route(
            "/mcp",
            endpoint=_BearerProtectedASGI(mcp_http_app, svc.security),
            methods=["GET", "POST", "DELETE"],
            include_in_schema=False,
        )
    )

    return app


_default_app: FastAPI | None = None


def __getattr__(name: str) -> Any:
    global _default_app
    if name == "app":
        if _default_app is None:
            _default_app = create_app()
        return _default_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def run_cli() -> None:
    cfg = Settings()
    uvicorn.run(
        "hub.main:create_app",
        factory=True,
        host=cfg.hub_host,
        port=cfg.hub_port,
        log_level=cfg.hub_log_level.lower(),
    )
