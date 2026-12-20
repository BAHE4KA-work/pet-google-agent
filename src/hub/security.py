"""Authentication, immutable audit logging, and one-time approval confirm-gate."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta
from typing import Any

from hub.config import Settings, normalize_email
from hub.db import Database


class HubError(Exception):
    """Base structured domain error."""

    status_code: int = 400
    code: str = "hub_error"

    def __init__(self, detail: str, *, status_code: int | None = None, code: str | None = None):
        super().__init__(detail)
        self.detail = detail
        if status_code is not None:
            self.status_code = status_code
        if code is not None:
            self.code = code


class UnauthorizedError(HubError):
    status_code = 401
    code = "unauthorized"


class MailAccountForbiddenError(HubError):
    status_code = 403
    code = "mail_account_forbidden"


class ApprovalRequiredError(HubError):
    status_code = 403
    code = "approval_required"


class RuleDeniedError(HubError):
    status_code = 403
    code = "rule_denied"


class NotFoundError(HubError):
    status_code = 404
    code = "not_found"


class ConflictError(HubError):
    status_code = 409
    code = "conflict"


class ValidationHubError(HubError):
    status_code = 422
    code = "validation_error"


def canonical_payload_hash(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _sanitize_audit_text(value: str, max_len: int = 240) -> str:
    cleaned = " ".join(str(value).split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


class SecurityService:
    """Handles Bearer auth, allowlist checks, one-time approvals (10m TTL), and audit_log."""

    def __init__(self, settings: Settings, db: Database) -> None:
        self.settings = settings
        self.db = db

    def record_audit(
        self,
        *,
        actor: str,
        tool: str,
        access_level: str,
        target: str,
        result: str,
    ) -> int:
        ts = self.db.now_iso()
        with self.db.transaction() as conn:
            cursor = conn.execute(
                """
                INSERT INTO audit_log (actor, tool, access_level, target, result, ts)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    _sanitize_audit_text(actor, 80),
                    _sanitize_audit_text(tool, 80),
                    _sanitize_audit_text(access_level, 40),
                    _sanitize_audit_text(target, 160),
                    _sanitize_audit_text(result, 240),
                    ts,
                ),
            )
            return int(cursor.lastrowid or 0)

    def list_audit(self, limit: int = 100) -> list[dict[str, Any]]:
        safe_limit = max(1, min(limit, 500))
        with self.db.connection() as conn:
            rows = conn.execute(
                """
                SELECT id, actor, tool, access_level, target, result, ts
                FROM audit_log
                ORDER BY id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def verify_bearer_token(
        self,
        authorization_header: str | None,
        *,
        tool: str = "http_request",
        target: str = "",
    ) -> str:
        expected = self.settings.hub_api_key.get_secret_value()
        if not authorization_header or not authorization_header.startswith("Bearer "):
            self.record_audit(
                actor="anonymous",
                tool=tool,
                access_level="auth",
                target=target,
                result="deny:missing_bearer",
            )
            raise UnauthorizedError("Missing or malformed Authorization: Bearer token.")

        provided = authorization_header.removeprefix("Bearer ").strip()
        if not expected or not hmac.compare_digest(provided, expected):
            self.record_audit(
                actor="anonymous",
                tool=tool,
                access_level="auth",
                target=target,
                result="deny:invalid_bearer",
            )
            raise UnauthorizedError("Invalid API key.")
        return "api-client"

    def validate_mail_account(
        self,
        account: str,
        *,
        actor: str,
        tool: str,
    ) -> str:
        normalized = normalize_email(account)
        if not self.settings.is_mail_account_allowed(normalized):
            self.record_audit(
                actor=actor,
                tool=tool,
                access_level="read-only",
                target=normalized,
                result="deny:mail_account_not_in_allowlist",
            )
            raise MailAccountForbiddenError(
                f"Mailbox '{normalized}' is forbidden by the allowlist policy."
            )
        return normalized

    def create_approval(
        self,
        *,
        action: str,
        payload: dict[str, Any],
        actor: str,
        ttl_minutes: int | None = None,
    ) -> dict[str, Any]:
        ttl = ttl_minutes if ttl_minutes is not None else self.settings.approval_ttl_minutes
        now = datetime.now(self.settings.tz)
        expires = now + timedelta(minutes=ttl)
        approval_id = f"apr_{secrets.token_urlsafe(18)}"
        payload_hash = canonical_payload_hash(payload)

        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO approvals (id, action, payload_hash, status, expires_at, confirmed_at, created_at)
                VALUES (?, ?, ?, 'pending', ?, NULL, ?)
                """,
                (
                    approval_id,
                    action,
                    payload_hash,
                    expires.isoformat(timespec="seconds"),
                    now.isoformat(timespec="seconds"),
                ),
            )

        self.record_audit(
            actor=actor,
            tool="approval_create",
            access_level="gated",
            target=f"{action}:{approval_id}",
            result="ok:pending",
        )
        return {
            "id": approval_id,
            "action": action,
            "payload_hash": payload_hash,
            "status": "pending",
            "expires_at": expires.isoformat(timespec="seconds"),
            "confirmed_at": None,
            "created_at": now.isoformat(timespec="seconds"),
        }

    def get_approval(self, approval_id: str) -> dict[str, Any]:
        with self.db.connection() as conn:
            row = conn.execute(
                """
                SELECT id, action, payload_hash, status, expires_at, confirmed_at, created_at
                FROM approvals
                WHERE id = ?
                """,
                (approval_id,),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"Approval '{approval_id}' not found.")
        return dict(row)

    def confirm_approval(self, approval_id: str, *, actor: str = "owner") -> dict[str, Any]:
        now = datetime.now(self.settings.tz)
        now_iso = now.isoformat(timespec="seconds")

        with self.db.transaction() as conn:
            row = conn.execute(
                """
                SELECT id, action, payload_hash, status, expires_at, confirmed_at, created_at
                FROM approvals
                WHERE id = ?
                """,
                (approval_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"Approval '{approval_id}' not found.")

            expires_at = datetime.fromisoformat(row["expires_at"])
            if now >= expires_at:
                conn.execute(
                    "UPDATE approvals SET status = 'expired' WHERE id = ? AND status = 'pending'",
                    (approval_id,),
                )
                self.record_audit(
                    actor=actor,
                    tool="approval_confirm",
                    access_level="gated",
                    target=approval_id,
                    result="deny:expired",
                )
                raise ApprovalRequiredError(f"Approval '{approval_id}' has expired.")

            if row["status"] != "pending":
                self.record_audit(
                    actor=actor,
                    tool="approval_confirm",
                    access_level="gated",
                    target=approval_id,
                    result=f"deny:invalid_status:{row['status']}",
                )
                raise ConflictError(
                    f"Approval '{approval_id}' cannot be confirmed (status={row['status']})."
                )

            conn.execute(
                """
                UPDATE approvals
                SET status = 'confirmed', confirmed_at = ?
                WHERE id = ? AND status = 'pending'
                """,
                (now_iso, approval_id),
            )

            # If this approval belongs to a staged Antigravity tool_request, mark it approved too.
            if row["action"] == "dispatch_tool_request":
                conn.execute(
                    """
                    UPDATE tool_requests
                    SET status = 'approved', updated_at = ?
                    WHERE approval_token = ? AND status = 'draft'
                    """,
                    (now_iso, approval_id),
                )

            updated = dict(
                conn.execute(
                    """
                    SELECT id, action, payload_hash, status, expires_at, confirmed_at, created_at
                    FROM approvals
                    WHERE id = ?
                    """,
                    (approval_id,),
                ).fetchone()
            )

        self.record_audit(
            actor=actor,
            tool="approval_confirm",
            access_level="gated",
            target=f"{updated['action']}:{approval_id}",
            result="ok:confirmed",
        )
        return updated

    def reject_approval(self, approval_id: str, *, actor: str = "owner") -> dict[str, Any]:
        now_iso = self.db.now_iso()
        with self.db.transaction() as conn:
            row = conn.execute(
                "SELECT id, action, status FROM approvals WHERE id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise NotFoundError(f"Approval '{approval_id}' not found.")
            if row["status"] not in {"pending", "confirmed"}:
                raise ConflictError(
                    f"Approval '{approval_id}' cannot be rejected (status={row['status']})."
                )
            conn.execute(
                "UPDATE approvals SET status = 'rejected' WHERE id = ?",
                (approval_id,),
            )
            if row["action"] == "dispatch_tool_request":
                conn.execute(
                    """
                    UPDATE tool_requests
                    SET status = 'rejected', updated_at = ?
                    WHERE approval_token = ? AND status IN ('draft', 'approved')
                    """,
                    (now_iso, approval_id),
                )
            updated = dict(
                conn.execute(
                    """
                    SELECT id, action, payload_hash, status, expires_at, confirmed_at, created_at
                    FROM approvals
                    WHERE id = ?
                    """,
                    (approval_id,),
                ).fetchone()
            )

        self.record_audit(
            actor=actor,
            tool="approval_reject",
            access_level="gated",
            target=f"{updated['action']}:{approval_id}",
            result="ok:rejected",
        )
        return updated

    def consume_approval(
        self,
        approval_id: str | None,
        *,
        expected_action: str,
        payload: dict[str, Any],
        actor: str,
        target: str,
    ) -> dict[str, Any]:
        """Atomically verify and consume a confirmed one-time approval token."""
        if not approval_id or not approval_id.strip():
            self.record_audit(
                actor=actor,
                tool=expected_action,
                access_level="gated",
                target=target,
                result="deny:missing_approval_token",
            )
            raise ApprovalRequiredError(
                f"Action '{expected_action}' requires a confirmed one-time approval_token."
            )

        token = approval_id.strip()
        expected_hash = canonical_payload_hash(payload)
        now = datetime.now(self.settings.tz)

        with self.db.transaction() as conn:
            row = conn.execute(
                """
                SELECT id, action, payload_hash, status, expires_at, confirmed_at, created_at
                FROM approvals
                WHERE id = ?
                """,
                (token,),
            ).fetchone()

            if row is None:
                reason = "unknown_approval_token"
                msg = f"Approval token '{token}' does not exist."
            elif row["action"] != expected_action:
                reason = "action_mismatch"
                msg = f"Approval token is for '{row['action']}', not '{expected_action}'."
            elif row["payload_hash"] != expected_hash:
                reason = "payload_mismatch"
                msg = "Approval token payload does not match the requested operation."
            elif datetime.fromisoformat(row["expires_at"]) <= now:
                conn.execute(
                    "UPDATE approvals SET status = 'expired' WHERE id = ? AND status IN ('pending', 'confirmed')",
                    (token,),
                )
                reason = "expired_approval_token"
                msg = f"Approval token '{token}' has expired (TTL exceeded)."
            elif row["status"] != "confirmed":
                reason = f"approval_status_{row['status']}"
                msg = (
                    f"Approval token '{token}' is not confirmed (status='{row['status']}'). "
                    "Explicit owner confirmation is required."
                )
            else:
                updated = conn.execute(
                    """
                    UPDATE approvals
                    SET status = 'consumed'
                    WHERE id = ? AND status = 'confirmed'
                    """,
                    (token,),
                )
                if updated.rowcount != 1:
                    reason = "already_consumed"
                    msg = f"Approval token '{token}' has already been consumed."
                else:
                    consumed = dict(row)
                    consumed["status"] = "consumed"
                    reason = ""
                    msg = ""

        if reason:
            self.record_audit(
                actor=actor,
                tool=expected_action,
                access_level="gated",
                target=target,
                result=f"deny:{reason}",
            )
            raise ApprovalRequiredError(msg)

        self.record_audit(
            actor=actor,
            tool=expected_action,
            access_level="gated",
            target=target,
            result=f"ok:consumed:{token}",
        )
        return consumed
