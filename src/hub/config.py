"""Configuration and fail-closed allowlist/blocklist guards for Personal Assistant Hub."""

from __future__ import annotations

import hmac
import json
import re
from pathlib import Path
from typing import Annotated
from urllib.parse import urlparse
from zoneinfo import ZoneInfo

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def normalize_email(address: str) -> str:
    return address.strip().lower()


def _parse_csv_emails(value: object, *, field_name: str) -> tuple[str, ...]:
    if value is None or value == "":
        return ()
    if isinstance(value, str):
        raw_items = [item.strip() for item in value.split(",") if item.strip()]
    elif isinstance(value, (list, tuple, set, frozenset)):
        raw_items = [str(item).strip() for item in value if str(item).strip()]
    else:
        raise ValueError(f"{field_name} must be a comma-separated string or sequence")

    normalized: list[str] = []
    for item in raw_items:
        email = normalize_email(item)
        if email and email not in normalized:
            normalized.append(email)
    return tuple(normalized)


def _parse_csv_strings(value: object) -> tuple[str, ...]:
    if value is None or value == "":
        return ()
    if isinstance(value, str):
        items = [item.strip().lower() for item in value.split(",") if item.strip()]
    elif isinstance(value, (list, tuple, set, frozenset)):
        items = [str(item).strip().lower() for item in value if str(item).strip()]
    else:
        raise ValueError("Expected comma-separated string or sequence")
    return tuple(dict.fromkeys(items))


_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "change-me",
    "changeme",
    "placeholder",
    "your-secret",
    "replace-me",
    "insecure",
)


def _validate_strong_secret(value: str, *, name: str) -> None:
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{name} must be set (cannot be empty).")
    low = stripped.lower()
    if any(marker in low for marker in _PLACEHOLDER_MARKERS):
        raise ValueError(f"{name} cannot use a placeholder value.")
    if len(stripped) < 32:
        raise ValueError(f"{name} must be at least 32 characters long.")


class Settings(BaseSettings):
    """Application settings loaded strictly from environment / .env (zero personal data in code)."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Core
    hub_host: str = Field(default="127.0.0.1")
    hub_port: int = Field(default=8787, ge=1, le=65535)
    hub_db_path: Path = Field(default=Path("./data/hub.db"))
    hub_timezone: str = Field(default="Europe/Moscow")
    hub_log_level: str = Field(default="INFO")
    hub_api_key: SecretStr = Field(default=SecretStr(""))
    owner_confirm_token: SecretStr | None = Field(default=None)
    hub_allow_insecure_dev_key: bool = Field(default=False)
    approval_ttl_minutes: int = Field(default=10, ge=1, le=120)
    scheduler_enabled: bool = Field(default=True)

    # Mail Bridge (strictly read-only IMAP, fail-closed allowlist + explicit blocklist)
    mail_allowlist: Annotated[tuple[str, ...], NoDecode] = Field(default=())
    mail_blocklist: Annotated[tuple[str, ...], NoDecode] = Field(default=())
    mail_uni_keywords: Annotated[tuple[str, ...], NoDecode] = Field(default=())
    mail_imap_host: str = Field(default="imap.gmail.com")
    mail_imap_port: int = Field(default=993, ge=1, le=65535)
    mail_timeout_seconds: float = Field(default=15.0, gt=0.5, le=120.0)
    mail_sync_interval_minutes: int = Field(default=15, ge=1, le=1440)
    mail_mock_mode: bool = Field(default=False)

    mail_passwords_json: SecretStr | None = Field(default=None)

    # Telegram Gateway
    tg_bot_token: SecretStr | None = Field(default=None)
    owner_telegram_id: int = Field(default=0)
    tg_channel_username: str = Field(default="")
    tg_channel_id: str | None = Field(default=None)
    tg_webhook_secret: SecretStr | None = Field(default=None)
    tg_polling_enabled: bool = Field(default=True)
    tg_polling_timeout_seconds: int = Field(default=25, ge=1, le=50)
    tg_mock_mode: bool = Field(default=False)

    # Whisper Voice Transcription (optional Stage 3 faster-whisper-server)
    whisper_enabled: bool = Field(default=False)
    whisper_base_url: str = Field(default="http://whisper:8000")
    whisper_model: str = Field(default="Systran/faster-whisper-small")
    whisper_timeout_seconds: float = Field(default=60.0, gt=1.0, le=300.0)

    # Dev Pulse (read-only)
    pulse_github_user: str = Field(default="")
    pulse_modrinth_user: str = Field(default="")
    pulse_hf_user: str = Field(default="")
    pulse_github_token: SecretStr | None = Field(default=None)
    pulse_hf_token: SecretStr | None = Field(default=None)
    pulse_sync_interval_minutes: int = Field(default=60, ge=1, le=1440)
    pulse_mock_mode: bool = Field(default=False)

    # Antigravity Dispatch
    dispatch_specs_dir: Path = Field(default=Path("./docs/specs"))
    dispatch_default_channel: str = Field(default="github_spec")
    github_dispatch_token: SecretStr | None = Field(default=None)
    github_dispatch_repo: str = Field(default="")
    local_bridge_url: str | None = Field(default=None)

    @field_validator("hub_timezone")
    @classmethod
    def _validate_timezone(cls, value: str) -> str:
        ZoneInfo(value)
        return value

    @field_validator("mail_allowlist", mode="before")
    @classmethod
    def _parse_allowlist(cls, value: object) -> tuple[str, ...]:
        return _parse_csv_emails(value, field_name="MAIL_ALLOWLIST")

    @field_validator("mail_blocklist", mode="before")
    @classmethod
    def _parse_blocklist(cls, value: object) -> tuple[str, ...]:
        return _parse_csv_emails(value, field_name="MAIL_BLOCKLIST")

    @field_validator("mail_uni_keywords", mode="before")
    @classmethod
    def _parse_uni_keywords(cls, value: object) -> tuple[str, ...]:
        return _parse_csv_strings(value)

    @model_validator(mode="after")
    def _enforce_security_invariants(self) -> Settings:
        if not self.hub_allow_insecure_dev_key:
            _validate_strong_secret(self.hub_api_key.get_secret_value(), name="HUB_API_KEY")

        if self.owner_confirm_token is not None:
            owner_raw = self.owner_confirm_token.get_secret_value().strip()
            if owner_raw:
                if not self.hub_allow_insecure_dev_key:
                    _validate_strong_secret(owner_raw, name="OWNER_CONFIRM_TOKEN")
                api_raw = self.hub_api_key.get_secret_value().strip()
                if api_raw and hmac.compare_digest(owner_raw, api_raw):
                    raise ValueError("OWNER_CONFIRM_TOKEN must be distinct from HUB_API_KEY.")

        overlap = set(self.mail_allowlist) & set(self.mail_blocklist)
        if overlap:
            blocked = ", ".join(sorted(overlap))
            raise ValueError(
                f"Mail account(s) [{blocked}] are in MAIL_BLOCKLIST and cannot be enabled in MAIL_ALLOWLIST."
            )

        # Fail-fast validation of MAIL_PASSWORDS_JSON (no silent runtime JSONDecodeError)
        password_map = self._parse_mail_passwords_json()
        blocked_pw = set(password_map.keys()) & set(self.mail_blocklist)
        if blocked_pw:
            raise ValueError(
                f"MAIL_PASSWORDS_JSON contains blocked account(s): {', '.join(sorted(blocked_pw))}."
            )
        return self

    @field_validator("github_dispatch_repo")
    @classmethod
    def _validate_github_dispatch_repo(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            return ""
        if not GITHUB_REPO_RE.fullmatch(cleaned):
            raise ValueError(
                "GITHUB_DISPATCH_REPO must match 'owner/repo' (alphanumeric, '.', '_', '-')."
            )
        return cleaned

    @field_validator("whisper_base_url")
    @classmethod
    def _validate_whisper_base_url(cls, value: str) -> str:
        cleaned = value.strip().rstrip("/")
        parsed = urlparse(cleaned)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("WHISPER_BASE_URL must be a valid http(s) URL")
        return cleaned

    @field_validator("local_bridge_url")
    @classmethod
    def _validate_local_bridge_url(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        parsed = urlparse(value.strip())
        if parsed.scheme not in {"http", "https"}:
            raise ValueError("LOCAL_BRIDGE_URL must use http or https scheme")
        if parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("LOCAL_BRIDGE_URL must point to localhost / 127.0.0.1 only")
        return value.strip()

    @property
    def tz(self) -> ZoneInfo:
        return ZoneInfo(self.hub_timezone)

    def is_mail_account_allowed(self, account: str) -> bool:
        email = normalize_email(account)
        if not email or email in self.mail_blocklist:
            return False
        # Fail-closed: empty allowlist denies every account
        return email in self.mail_allowlist

    def _parse_mail_passwords_json(self) -> dict[str, str]:
        if self.mail_passwords_json is None:
            return {}
        raw_json = self.mail_passwords_json.get_secret_value().strip()
        if not raw_json:
            return {}
        try:
            parsed = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise ValueError(
                "MAIL_PASSWORDS_JSON must be valid JSON object mapping email -> app password."
            ) from exc
        if not isinstance(parsed, dict):
            raise ValueError("MAIL_PASSWORDS_JSON must be a JSON object mapping email -> password.")
        passwords: dict[str, str] = {}
        for k, v in parsed.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise ValueError("MAIL_PASSWORDS_JSON keys and values must be strings.")
            email = normalize_email(k)
            val = v.strip()
            if email and val:
                passwords[email] = val
        return passwords

    def _password_map(self) -> dict[str, str]:
        return self._parse_mail_passwords_json()

    def get_mail_password(self, account: str) -> str | None:
        email = normalize_email(account)
        if not self.is_mail_account_allowed(email):
            return None
        return self._password_map().get(email)

    def all_mail_password_secrets(self) -> list[str]:
        return [v for v in self._password_map().values() if len(v) >= 8]
