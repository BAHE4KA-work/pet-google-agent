"""Service wiring container shared by FastAPI and MCP adapters."""

from __future__ import annotations

from dataclasses import dataclass

import httpx

from hub.config import Settings
from hub.db import Database
from hub.modules.antigravity_dispatch import AntigravityDispatchService
from hub.modules.dev_pulse import DevPulseService
from hub.modules.ledger import LedgerService
from hub.modules.mail_bridge import MailBridgeService, MailFetcher
from hub.modules.rules_engine import RulesEngineService
from hub.modules.tg_gateway import TelegramGatewayService, TelegramTransport, TranscriberFn
from hub.security import SecurityService


@dataclass
class HubServices:
    settings: Settings
    db: Database
    security: SecurityService
    rules: RulesEngineService
    ledger: LedgerService
    mail: MailBridgeService
    tg: TelegramGatewayService
    pulse: DevPulseService
    dispatch: AntigravityDispatchService


def build_services(
    settings: Settings | None = None,
    *,
    mail_fetcher: MailFetcher | None = None,
    tg_transport: TelegramTransport | None = None,
    tg_transcriber: TranscriberFn | None = None,
    pulse_http_client: httpx.Client | None = None,
    dispatch_http_client: httpx.Client | None = None,
    migrate: bool = True,
) -> HubServices:
    cfg = settings or Settings()
    db = Database(cfg.hub_db_path, timezone_name=cfg.hub_timezone)
    if migrate:
        db.migrate()

    security = SecurityService(cfg, db)
    rules = RulesEngineService(cfg, db, security)
    ledger = LedgerService(cfg, db, security, rules)
    mail = MailBridgeService(cfg, db, security, rules, fetcher=mail_fetcher)
    tg = TelegramGatewayService(
        cfg,
        db,
        security,
        rules,
        transport=tg_transport,
        transcriber=tg_transcriber,
    )
    pulse = DevPulseService(cfg, db, security, http_client=pulse_http_client)
    dispatch = AntigravityDispatchService(
        cfg,
        db,
        security,
        tg_gateway=tg,
        http_client=dispatch_http_client,
    )
    return HubServices(
        settings=cfg,
        db=db,
        security=security,
        rules=rules,
        ledger=ledger,
        mail=mail,
        tg=tg,
        pulse=pulse,
        dispatch=dispatch,
    )
