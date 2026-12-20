"""Shared pytest fixtures for Personal Assistant Hub."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from hub.config import Settings
from hub.main import create_app
from hub.modules.tg_gateway import MockTelegramTransport
from hub.services import HubServices, build_services

TEST_API_KEY = "test-hub-api-key-0123456789abcdef0123456789abcdef"
TEST_OWNER_CONFIRM_TOKEN = "owner-confirm-token-fedcba9876543210fedcba9876543210"
TEST_TG_WEBHOOK_SECRET = "test-tg-webhook-secret-9876543210"
TEST_OWNER_TG_ID = 555123456
TEST_ALLOWED_ACCOUNTS = (
    "primary@example.com",
    "study@example.com",
    "work@example.com",
)
TEST_BLOCKED_ACCOUNTS = (
    "secondary1@example.com",
    "secondary2@example.com",
)


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,
        hub_db_path=tmp_path / "data" / "hub.db",
        hub_timezone="Europe/Moscow",
        hub_api_key=SecretStr(TEST_API_KEY),
        owner_confirm_token=SecretStr(TEST_OWNER_CONFIRM_TOKEN),
        approval_ttl_minutes=10,
        scheduler_enabled=False,
        mail_allowlist=TEST_ALLOWED_ACCOUNTS,
        mail_blocklist=TEST_BLOCKED_ACCOUNTS,
        mail_mock_mode=True,
        tg_mock_mode=True,
        owner_telegram_id=TEST_OWNER_TG_ID,
        tg_channel_username="example_channel",
        tg_webhook_secret=SecretStr(TEST_TG_WEBHOOK_SECRET),
        pulse_github_user="dev-user",
        pulse_modrinth_user="mod-author",
        pulse_hf_user="hf-author",
        pulse_mock_mode=True,
        dispatch_specs_dir=tmp_path / "specs",
        dispatch_default_channel="github_spec",
        github_dispatch_repo="dev-user/assistant-hub",
    )


@pytest.fixture()
def tg_transport() -> MockTelegramTransport:
    return MockTelegramTransport()


@pytest.fixture()
def services(test_settings: Settings, tg_transport: MockTelegramTransport) -> HubServices:
    return build_services(
        settings=test_settings,
        tg_transport=tg_transport,
        migrate=True,
    )


@pytest.fixture()
def auth_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {TEST_API_KEY}"}


@pytest.fixture()
def owner_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {TEST_OWNER_CONFIRM_TOKEN}"}


@pytest.fixture()
def webhook_headers() -> dict[str, str]:
    return {"X-Telegram-Bot-Api-Secret-Token": TEST_TG_WEBHOOK_SECRET}


@pytest.fixture()
def client(services: HubServices) -> Iterator[TestClient]:
    app = create_app(services=services)
    with TestClient(app, base_url="http://127.0.0.1:8787") as test_client:
        yield test_client
