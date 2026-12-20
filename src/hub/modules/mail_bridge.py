"""Unified Mail Bridge (strictly read-only IMAP + mock mode + signal/noise filter)."""

from __future__ import annotations

import email
import html
import imaplib
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from email.header import decode_header
from email.message import Message
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any, Protocol
from zoneinfo import ZoneInfo

from hub.config import Settings
from hub.db import Database
from hub.modules.rules_engine import RulesEngineService
from hub.security import NotFoundError, SecurityService, ValidationHubError

VALID_MAIL_CATEGORIES: frozenset[str] = frozenset({"ticket", "billing", "uni", "terms", "noise", "all"})


class _HTMLStripper(HTMLParser):
    """Strip HTML tags, scripts, styles, and tracking pixels into clean text/plain."""

    _BLOCK_TAGS = {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "section"}
    _SKIP_TAGS = {"script", "style", "head", "noscript", "svg"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
        elif self._skip_depth == 0 and t in self._BLOCK_TAGS:
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif self._skip_depth == 0 and t in self._BLOCK_TAGS:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._parts.append(data)

    def get_text(self) -> str:
        return "".join(self._parts)


def sanitize_email_body(raw_body: str) -> str:
    """Convert raw HTML/plain email content into clean text/plain without tracking artifacts."""
    if not raw_body:
        return ""
    text = raw_body
    if "<" in text and ">" in text:
        stripper = _HTMLStripper()
        stripper.feed(text)
        stripper.close()
        text = stripper.get_text()
    text = html.unescape(text).replace("\xa0", " ")
    # Remove invisible zero-width / preheader filler characters
    text = re.sub(r"[\u200b\u200c\u200d\u034f\ufeff\xad]+", "", text)
    # Collapse excessive horizontal spaces and blank lines
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in text.splitlines()]
    cleaned_lines: list[str] = []
    blank_streak = 0
    for line in lines:
        if not line:
            blank_streak += 1
            if blank_streak <= 1 and cleaned_lines:
                cleaned_lines.append("")
        else:
            blank_streak = 0
            cleaned_lines.append(line)
    return "\n".join(cleaned_lines).strip()


def _decode_mime_header(value: str | None) -> str:
    if not value:
        return ""
    parts: list[str] = []
    for chunk, charset in decode_header(value):
        if isinstance(chunk, bytes):
            enc = charset or "utf-8"
            try:
                parts.append(chunk.decode(enc, errors="replace"))
            except LookupError:
                parts.append(chunk.decode("utf-8", errors="replace"))
        else:
            parts.append(str(chunk))
    return " ".join("".join(parts).split())


def _extract_body_from_mime(msg: Message) -> str:
    plain_parts: list[str] = []
    html_parts: list[str] = []
    if msg.is_multipart():
        for part in msg.walk():
            disposition = str(part.get("Content-Disposition") or "").lower()
            if "attachment" in disposition:
                continue
            ctype = part.get_content_type().lower()
            payload = part.get_payload(decode=True)
            if payload is None:
                continue
            charset = part.get_content_charset() or "utf-8"
            try:
                decoded = payload.decode(charset, errors="replace")
            except LookupError:
                decoded = payload.decode("utf-8", errors="replace")
            if ctype == "text/plain":
                plain_parts.append(decoded)
            elif ctype == "text/html":
                html_parts.append(decoded)
    else:
        payload = msg.get_payload(decode=True)
        if payload is not None:
            charset = msg.get_content_charset() or "utf-8"
            try:
                decoded = payload.decode(charset, errors="replace")
            except LookupError:
                decoded = payload.decode("utf-8", errors="replace")
            if msg.get_content_type().lower() == "text/html":
                html_parts.append(decoded)
            else:
                plain_parts.append(decoded)

    if plain_parts:
        return sanitize_email_body("\n".join(plain_parts))
    if html_parts:
        return sanitize_email_body("\n".join(html_parts))
    return ""


# Keyword sets for deterministic, auditable classification
_TWITCH_NOISE_PATTERNS = (
    "twitch.tv",
    "is live on twitch",
    "went live",
    "вышел в эфир",
    "вышла в эфир",
    "стрим начался",
    "now live:",
)

_UNI_PATTERNS = (
    "университет",
    "вуз",
    "деканат",
    "сессия",
    "экзамен",
    "зачёт",
    "зачет",
    "пересдача",
    "курсовая",
    "расписание занятий",
    "кафедра",
    "стипендия",
    "ведомость",
    "university",
    "faculty",
    ".edu",
)

_TICKET_PATTERNS = (
    "ticket #",
    "тикет",
    "обращение №",
    "обращение #",
    "запрос в поддержку",
    "ответ на ваше обращение",
    "статус обращения",
    "request #",
    "case #",
    "helpdesk",
    "zendesk",
    "freshdesk",
    "support@",
    "техподдержка",
    "служба поддержки",
)

_TERMS_PATTERNS = (
    "terms of service",
    "privacy policy",
    "user agreement",
    "updating our terms",
    "policy update",
    "изменение условий",
    "обновление условий",
    "пользовательское соглашение",
    "публичная оферта",
    "политика конфиденциальности",
    "изменения в тарифах",
)

_BILLING_PATTERNS = (
    "подписка",
    "подписки",
    "продление подписки",
    "автопродление",
    "следующее списание",
    "списание за подписку",
    "оплата подписки",
    "не удалось списать",
    "пробный период заканчивается",
    "subscription",
    "auto-renew",
    "renewal",
    "recurring charge",
    "billing statement",
    "invoice due",
    "payment failed",
    "trial ending",
    "your plan will renew",
)

_RECEIPT_NOISE_PATTERNS = (
    "кассовый чек",
    "электронный чек",
    "чек №",
    "чек из магазина",
    "офд",
    "platformaofd",
    "ofd.ru",
    "taxcom",
    "фд №",
    "фп №",
    "пятёрочка",
    "пятерочка",
    "магнит",
    "самокат",
    "яндекс лавка",
    "вкусно — и точка",
    "receipt for your purchase",
    "order confirmation",
)


def classify_email(
    *,
    sender: str,
    subject: str,
    body_text: str,
    muted_senders: list[str] | None = None,
    extra_uni_keywords: tuple[str, ...] | list[str] | None = None,
) -> tuple[str, float, bool]:
    """Classify email into (category, confidence, is_muted)."""
    sender_l = sender.strip().lower()
    haystack = f"{sender_l}\n{subject.lower()}\n{body_text[:2000].lower()}"

    muted_list = [m.strip().lower() for m in (muted_senders or []) if m.strip()]
    is_muted = any(m in sender_l for m in muted_list)

    # 1. Explicit Twitch / broadcast noise
    if any(pat in haystack for pat in _TWITCH_NOISE_PATTERNS):
        return ("noise", 0.97, is_muted)

    # 2. University / academic signals (generic + optional MAIL_UNI_KEYWORDS from .env)
    uni_patterns = _UNI_PATTERNS + tuple(
        k.strip().lower() for k in (extra_uni_keywords or ()) if k.strip()
    )
    if any(pat in haystack for pat in uni_patterns):
        return ("uni", 0.94, is_muted)

    # 3. Support tickets
    if any(pat in haystack for pat in _TICKET_PATTERNS):
        return ("ticket", 0.92, is_muted)

    # 4. Terms / policy updates
    if any(pat in haystack for pat in _TERMS_PATTERNS):
        return ("terms", 0.91, is_muted)

    # 5. Subscription / recurring billing signals (takes precedence over generic receipt words)
    if any(pat in haystack for pat in _BILLING_PATTERNS):
        return ("billing", 0.90, is_muted)

    # 6. Routine store / OFD receipts -> noise
    if any(pat in haystack for pat in _RECEIPT_NOISE_PATTERNS):
        return ("noise", 0.92, is_muted)

    return ("noise", 0.60, is_muted)


@dataclass(frozen=True)
class RawMailMessage:
    account: str
    msg_id: str
    uid: int | None
    uidvalidity: int | None
    sender: str
    subject: str
    body_text: str
    received_at: str


class MissingMailPasswordError(RuntimeError):
    """Raised when an allowlisted mailbox has no IMAP password configured."""


class MailFetcher(Protocol):
    def fetch_since(
        self,
        *,
        account: str,
        last_uid: int | None,
        last_uidvalidity: int | None,
    ) -> list[RawMailMessage]: ...


class ImapMailFetcher:
    """Strictly read-only IMAP4_SSL fetcher (select readonly=True, BODY.PEEK[] only)."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def fetch_since(
        self,
        *,
        account: str,
        last_uid: int | None,
        last_uidvalidity: int | None,
    ) -> list[RawMailMessage]:
        if not self.settings.is_mail_account_allowed(account):
            raise PermissionError(f"Mailbox '{account}' is not in allowlist.")

        password = self.settings.get_mail_password(account)
        if not password:
            raise MissingMailPasswordError(f"IMAP password is not configured for '{account}'.")

        messages: list[RawMailMessage] = []
        imap = imaplib.IMAP4_SSL(
            host=self.settings.mail_imap_host,
            port=self.settings.mail_imap_port,
            timeout=self.settings.mail_timeout_seconds,
        )
        try:
            imap.login(account, password)
            # STRICTLY READ-ONLY: never STORE, never EXPUNGE, never touch flags
            status, _ = imap.select("INBOX", readonly=True)
            if status != "OK":
                raise RuntimeError(f"IMAP select INBOX (readonly) failed for {account}")

            uidvalidity_raw = imap.response("UIDVALIDITY")[1]
            uidvalidity = int(uidvalidity_raw[0]) if uidvalidity_raw and uidvalidity_raw[0] else None

            if last_uid and last_uidvalidity and uidvalidity == last_uidvalidity:
                criteria = f"UID {last_uid + 1}:*"
                typ, data = imap.uid("search", None, criteria)
            else:
                since_date = (datetime.now(self.settings.tz) - timedelta(days=7)).strftime(
                    "%d-%b-%Y"
                )
                typ, data = imap.uid("search", None, f"(SINCE {since_date})")

            if typ != "OK" or not data or not data[0]:
                return []

            uids = [int(u) for u in data[0].split() if u.isdigit()]
            # Cap single sync batch to last 100 messages to stay responsive
            uids = uids[-100:]
            for uid in uids:
                if last_uid and uidvalidity == last_uidvalidity and uid <= last_uid:
                    continue
                ftyp, fdata = imap.uid("fetch", str(uid), "(BODY.PEEK[])")
                if ftyp != "OK" or not fdata:
                    continue
                raw_bytes: bytes | None = None
                for item in fdata:
                    if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], bytes):
                        raw_bytes = item[1]
                        break
                if raw_bytes is None:
                    continue

                parsed = email.message_from_bytes(raw_bytes)
                msg_id = (
                    str(parsed.get("Message-ID") or "").strip()
                    or f"<{account}:{uidvalidity or 0}:{uid}>"
                )
                sender = _decode_mime_header(parsed.get("From"))
                subject = _decode_mime_header(parsed.get("Subject"))
                body = _extract_body_from_mime(parsed)

                date_header = parsed.get("Date")
                try:
                    dt = parsedate_to_datetime(date_header) if date_header else datetime.now(self.settings.tz)
                    if dt.tzinfo is None:
                        dt = dt.replace(tzinfo=self.settings.tz)
                    received_iso = dt.astimezone(self.settings.tz).isoformat(timespec="seconds")
                except Exception:
                    received_iso = datetime.now(self.settings.tz).isoformat(timespec="seconds")

                messages.append(
                    RawMailMessage(
                        account=account,
                        msg_id=msg_id,
                        uid=uid,
                        uidvalidity=uidvalidity,
                        sender=sender,
                        subject=subject,
                        body_text=body,
                        received_at=received_iso,
                    )
                )
        finally:
            try:
                imap.close()
            except Exception:
                pass
            try:
                imap.logout()
            except Exception:
                pass

        return messages


class MockMailFetcher:
    """Offline mock fetcher for tests and local development without IMAP credentials."""

    def __init__(
        self,
        tz: ZoneInfo,
        accounts: tuple[str, ...] = (),
        fixtures: list[RawMailMessage] | None = None,
    ) -> None:
        self.tz = tz
        self._accounts = accounts or (
            "primary@example.com",
            "study@example.com",
            "work@example.com",
        )
        self._fixtures = fixtures if fixtures is not None else self._default_fixtures()

    def _default_fixtures(self) -> list[RawMailMessage]:
        now = datetime.now(self.tz)
        t = lambda hours: (now - timedelta(hours=hours)).isoformat(timespec="seconds")  # noqa: E731
        acc0 = self._accounts[0]
        acc1 = self._accounts[1] if len(self._accounts) > 1 else acc0
        acc2 = self._accounts[2] if len(self._accounts) > 2 else acc0
        return [
            RawMailMessage(
                account=acc0,
                msg_id="<twitch-001@twitch.tv>",
                uid=101,
                uidvalidity=9001,
                sender="Twitch <no-reply@twitch.tv>",
                subject="StreamerX is live on Twitch!",
                body_text="<html><body><img width='1' height='1' src='https://track.twitch.tv/px.gif'/><p>StreamerX just went live!</p></body></html>",
                received_at=t(2),
            ),
            RawMailMessage(
                account=acc0,
                msg_id="<ofd-002@platformaofd.ru>",
                uid=102,
                uidvalidity=9001,
                sender="Платформа ОФД <noreply@platformaofd.ru>",
                subject="Кассовый чек №4821 из магазина Пятёрочка",
                body_text="Электронный чек №4821. Итого: 345.00 руб. ФД №12345.",
                received_at=t(3),
            ),
            RawMailMessage(
                account=acc1,
                msg_id="<uni-003@university.edu>",
                uid=201,
                uidvalidity=9002,
                sender="Деканат <dekanat@university.edu>",
                subject="Университет: расписание экзаменов и летней сессии",
                body_text="Уважаемые студенты! Опубликовано расписание зачётов и экзаменов на сессию.",
                received_at=t(5),
            ),
            RawMailMessage(
                account=acc2,
                msg_id="<ticket-004@support.hosting.example>",
                uid=301,
                uidvalidity=9003,
                sender="Support <support@hosting.example>",
                subject="Ответ на ваше обращение №77412 (Ticket #77412)",
                body_text="Служба поддержки обновила статус вашего тикета #77412.",
                received_at=t(4),
            ),
            RawMailMessage(
                account=acc2,
                msg_id="<billing-005@cloud.example>",
                uid=302,
                uidvalidity=9003,
                sender="Billing <billing@cloud.example>",
                subject="Продление подписки Pro через 3 дня",
                body_text="Напоминаем: автопродление подписки на 1990 руб. произойдёт 25 числа.",
                received_at=t(6),
            ),
            RawMailMessage(
                account=acc2,
                msg_id="<terms-006@service.example>",
                uid=303,
                uidvalidity=9003,
                sender="Legal <legal@service.example>",
                subject="Обновление условий использования (Terms of Service)",
                body_text="Мы вносим изменение условий пользовательского соглашения с 1 числа.",
                received_at=t(8),
            ),
        ]

    def fetch_since(
        self,
        *,
        account: str,
        last_uid: int | None,
        last_uidvalidity: int | None,
    ) -> list[RawMailMessage]:
        out: list[RawMailMessage] = []
        for msg in self._fixtures:
            if msg.account != account:
                continue
            if (
                last_uid is not None
                and last_uidvalidity is not None
                and msg.uid is not None
                and msg.uidvalidity == last_uidvalidity
                and msg.uid <= last_uid
            ):
                continue
            out.append(msg)
        return out


class MailBridgeService:
    """Aggregates strictly read-only mail signals across the 3 allowlisted accounts."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        security: SecurityService,
        rules: RulesEngineService,
        fetcher: MailFetcher | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.security = security
        self.rules = rules
        if fetcher is not None:
            self.fetcher: MailFetcher = fetcher
        elif settings.mail_mock_mode:
            self.fetcher = MockMailFetcher(settings.tz, accounts=settings.mail_allowlist)
        else:
            self.fetcher = ImapMailFetcher(settings)

    def _resolve_accounts(self, accounts: list[str] | None, *, actor: str, tool: str) -> list[str]:
        if not accounts:
            return list(self.settings.mail_allowlist)
        validated: list[str] = []
        for acc in accounts:
            norm = self.security.validate_mail_account(acc, actor=actor, tool=tool)
            if norm not in validated:
                validated.append(norm)
        return validated

    def _get_sync_cursor(self, account: str) -> tuple[int | None, int | None]:
        with self.db.connection() as conn:
            latest = conn.execute(
                """
                SELECT uidvalidity
                FROM mail_messages
                WHERE account = ? AND uid IS NOT NULL
                ORDER BY synced_at DESC, id DESC
                LIMIT 1
                """,
                (account,),
            ).fetchone()
            if latest is None:
                return (None, None)
            uidvalidity = int(latest["uidvalidity"]) if latest["uidvalidity"] is not None else None
            if uidvalidity is not None:
                row = conn.execute(
                    """
                    SELECT MAX(uid) AS max_uid
                    FROM mail_messages
                    WHERE account = ? AND uidvalidity = ?
                    """,
                    (account, uidvalidity),
                ).fetchone()
            else:
                row = conn.execute(
                    """
                    SELECT MAX(uid) AS max_uid
                    FROM mail_messages
                    WHERE account = ? AND uidvalidity IS NULL
                    """,
                    (account,),
                ).fetchone()
        if row is None or row["max_uid"] is None:
            return (None, uidvalidity)
        return (int(row["max_uid"]), uidvalidity)

    def sync(self, *, accounts: list[str] | None = None, actor: str = "api") -> dict[str, Any]:
        target_accounts = self._resolve_accounts(accounts, actor=actor, tool="mail_sync")
        effective_rules = self.rules.get_effective(actor="system")
        muted_senders = [str(s) for s in effective_rules.get("muted_senders", [])]

        synced_count = 0
        deduped_count = 0
        per_account: dict[str, dict[str, Any]] = {}
        errors: list[dict[str, str]] = []
        now_iso = self.db.now_iso()

        for account in target_accounts:
            last_uid, last_uidvalidity = self._get_sync_cursor(account)
            try:
                raw_messages = self.fetcher.fetch_since(
                    account=account,
                    last_uid=last_uid,
                    last_uidvalidity=last_uidvalidity,
                )
            except MissingMailPasswordError:
                errors.append({"account": account, "error": "missing_password"})
                per_account[account] = {"status": "missing_password", "added": 0, "skipped_dups": 0}
                self.security.record_audit(
                    actor=actor,
                    tool="mail_sync",
                    access_level="read-only",
                    target=account,
                    result="error:missing_password",
                )
                continue
            except Exception as exc:
                err_code = type(exc).__name__
                errors.append({"account": account, "error": err_code})
                per_account[account] = {"status": "error", "added": 0, "skipped_dups": 0}
                self.security.record_audit(
                    actor=actor,
                    tool="mail_sync",
                    access_level="read-only",
                    target=account,
                    result=f"error:{err_code}",
                )
                continue

            added = 0
            skipped = 0
            with self.db.transaction() as conn:
                for raw in raw_messages:
                    clean_body = sanitize_email_body(raw.body_text)
                    snippet = " ".join(clean_body.split())[:240]
                    category, confidence, is_muted = classify_email(
                        sender=raw.sender,
                        subject=raw.subject,
                        body_text=clean_body,
                        muted_senders=muted_senders,
                        extra_uni_keywords=self.settings.mail_uni_keywords,
                    )
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO mail_messages (
                            account, msg_id, uid, uidvalidity, sender, subject,
                            snippet, body_text, category, confidence, is_muted,
                            received_at, synced_at
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            account,
                            raw.msg_id,
                            raw.uid,
                            raw.uidvalidity,
                            raw.sender,
                            raw.subject,
                            snippet,
                            clean_body,
                            category,
                            confidence,
                            1 if is_muted else 0,
                            raw.received_at,
                            now_iso,
                        ),
                    )
                    if cur.rowcount == 1:
                        added += 1
                    else:
                        skipped += 1

            synced_count += added
            deduped_count += skipped
            per_account[account] = {"status": "ok", "added": added, "skipped_dups": skipped}

        partial = len(errors) > 0
        self.security.record_audit(
            actor=actor,
            tool="mail_sync",
            access_level="read-only",
            target=",".join(target_accounts),
            result=f"ok:added={synced_count},dups={deduped_count},partial={partial}",
        )
        return {
            "synced_accounts": target_accounts,
            "added": synced_count,
            "skipped_duplicates": deduped_count,
            "partial": partial,
            "per_account": per_account,
            "errors": errors,
        }

    def list_signals(
        self,
        *,
        accounts: list[str] | None = None,
        since_hours: int = 48,
        category: str = "all",
        limit: int = 50,
        actor: str = "api",
    ) -> dict[str, Any]:
        if category not in VALID_MAIL_CATEGORIES:
            raise ValidationHubError(
                f"Invalid mail category '{category}'. Allowed: {sorted(VALID_MAIL_CATEGORIES)}"
            )
        target_accounts = self._resolve_accounts(accounts, actor=actor, tool="mail_list_signals")
        if not target_accounts:
            self.security.record_audit(
                actor=actor,
                tool="mail_list_signals",
                access_level="read-only",
                target="none",
                result="ok:empty_allowlist",
            )
            return {"items": [], "count": 0, "partial": False}
        safe_limit = max(1, min(limit, 200))
        since_iso = (datetime.now(self.settings.tz) - timedelta(hours=max(1, since_hours))).isoformat(
            timespec="seconds"
        )

        placeholders = ",".join("?" for _ in target_accounts)
        clauses = [f"account IN ({placeholders})", "received_at >= ?"]
        params: list[Any] = [*target_accounts, since_iso]
        if category != "all":
            clauses.append("category = ?")
            params.append(category)

        sql = f"""
            SELECT id, account, sender, subject, snippet, received_at,
                   category, confidence, is_muted
            FROM mail_messages
            WHERE {' AND '.join(clauses)}
            ORDER BY received_at DESC, id DESC
            LIMIT ?
        """
        params.append(safe_limit)

        with self.db.connection() as conn:
            rows = conn.execute(sql, params).fetchall()

        # Re-evaluate mute state dynamically against live rules
        muted_senders = [
            str(s).lower() for s in self.rules.get_effective(actor="system").get("muted_senders", [])
        ]

        items: list[dict[str, Any]] = []
        for row in rows:
            sender_l = str(row["sender"]).lower()
            is_muted = any(m in sender_l for m in muted_senders if m)
            items.append(
                {
                    "id": int(row["id"]),
                    "account": row["account"],
                    "from": row["sender"],
                    "subject": row["subject"],
                    "snippet": row["snippet"],
                    "received_at": row["received_at"],
                    "category": row["category"],
                    "confidence": float(row["confidence"]),
                    "is_muted": is_muted,
                }
            )

        self.security.record_audit(
            actor=actor,
            tool="mail_list_signals",
            access_level="read-only",
            target=f"{','.join(target_accounts)}:{category}",
            result=f"ok:count={len(items)}",
        )
        return {"items": items, "count": len(items), "partial": False}

    def get_message(self, message_id: int, *, actor: str = "api") -> dict[str, Any]:
        with self.db.connection() as conn:
            row = conn.execute(
                """
                SELECT id, account, msg_id, sender, subject, snippet, body_text,
                       received_at, category, confidence, is_muted
                FROM mail_messages
                WHERE id = ?
                """,
                (message_id,),
            ).fetchone()

        if row is None:
            raise NotFoundError(f"Mail message {message_id} not found.")

        # Defense-in-depth allowlist verification even on cached DB records
        self.security.validate_mail_account(row["account"], actor=actor, tool="mail_get_message")

        clean_text = sanitize_email_body(row["body_text"])
        muted_senders = [
            str(s).lower() for s in self.rules.get_effective(actor="system").get("muted_senders", [])
        ]
        live_muted = any(m in str(row["sender"]).lower() for m in muted_senders if m)
        self.security.record_audit(
            actor=actor,
            tool="mail_get_message",
            access_level="read-only",
            target=f"mail:{message_id}:{row['account']}",
            result=f"ok:category={row['category']}",
        )
        return {
            "id": int(row["id"]),
            "account": row["account"],
            "msg_id": row["msg_id"],
            "from": row["sender"],
            "subject": row["subject"],
            "snippet": row["snippet"],
            "body_text": clean_text,
            "received_at": row["received_at"],
            "category": row["category"],
            "confidence": float(row["confidence"]),
            "is_muted": live_muted,
        }
