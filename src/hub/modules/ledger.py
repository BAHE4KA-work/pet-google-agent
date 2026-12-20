"""Personal Context & Commitments Ledger (ledger)."""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any
from zoneinfo import ZoneInfo

from hub.config import Settings
from hub.db import Database
from hub.modules.rules_engine import RulesEngineService
from hub.security import NotFoundError, RuleDeniedError, SecurityService, ValidationHubError

VALID_LEDGER_TYPES: frozenset[str] = frozenset(
    {"deadline", "exam", "subscription", "ticket", "milestone"}
)
VALID_LEDGER_STATUSES: frozenset[str] = frozenset(
    {"open", "in_progress", "done", "archived", "deleted"}
)


def _slugify(value: str) -> str:
    cleaned = re.sub(r"[^\w\s-]", "", value.strip().lower())
    cleaned = re.sub(r"[-\s]+", "-", cleaned).strip("-")
    return cleaned[:80] or "item"


def normalize_due_at(value: str | None, tz: ZoneInfo) -> str | None:
    """Normalize any ISO datetime or YYYY-MM-DD date string to Europe/Moscow ISO-8601."""
    if value is None:
        return None
    raw = value.strip()
    if not raw:
        return None
    try:
        if len(raw) == 10 and re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
            dt = datetime.fromisoformat(f"{raw}T23:59:00").replace(tzinfo=tz)
        else:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=tz)
            else:
                dt = dt.astimezone(tz)
    except ValueError as exc:
        raise ValidationHubError(f"Invalid ISO datetime for due_at: '{value}'") from exc
    return dt.isoformat(timespec="seconds")


def compute_dedupe_key(
    *,
    item_type: str,
    title: str,
    project_tag: str,
    source_ref: str | None,
    due_at: str | None,
    explicit_key: str | None = None,
) -> str:
    if explicit_key and explicit_key.strip():
        return explicit_key.strip().lower()
    norm_tag = project_tag.strip().lower() or "general"
    if source_ref and source_ref.strip():
        return f"{item_type}:{norm_tag}:src:{source_ref.strip().lower()}"
    if item_type == "subscription":
        return f"subscription:{norm_tag}:{_slugify(title)}"
    date_part = (due_at or "nodate")[:10]
    return f"{item_type}:{norm_tag}:{_slugify(title)}:{date_part}"


class LedgerService:
    """Commitments ledger with Europe/Moscow TZ normalization, dedup, and gated soft-delete."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        security: SecurityService,
        rules: RulesEngineService,
    ) -> None:
        self.settings = settings
        self.db = db
        self.security = security
        self.rules = rules

    def query_items(
        self,
        *,
        item_type: str | None = None,
        status: str | None = None,
        project_tag: str | None = None,
        due_before: str | None = None,
        include_deleted: bool = False,
        actor: str = "api",
    ) -> dict[str, Any]:
        if item_type and item_type not in VALID_LEDGER_TYPES:
            raise ValidationHubError(
                f"Invalid ledger type '{item_type}'. Allowed: {sorted(VALID_LEDGER_TYPES)}"
            )
        if status and status not in VALID_LEDGER_STATUSES:
            raise ValidationHubError(
                f"Invalid ledger status '{status}'. Allowed: {sorted(VALID_LEDGER_STATUSES)}"
            )

        due_before_norm = normalize_due_at(due_before, self.settings.tz) if due_before else None

        clauses: list[str] = []
        params: list[Any] = []
        if not include_deleted and status != "deleted":
            clauses.append("status != 'deleted'")
        if item_type:
            clauses.append("type = ?")
            params.append(item_type)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if project_tag:
            clauses.append("project_tag = ?")
            params.append(project_tag.strip().lower())
        if due_before_norm:
            clauses.append("due_at IS NOT NULL AND due_at <= ?")
            params.append(due_before_norm)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT id, type, title, due_at, status, project_tag, source_ref,
                   recurrence, notes, dedupe_key, created_at, updated_at, deleted_at
            FROM ledger_items
            {where_sql}
            ORDER BY CASE WHEN due_at IS NULL THEN 1 ELSE 0 END, due_at ASC, id DESC
        """
        with self.db.connection() as conn:
            rows = [dict(row) for row in conn.execute(sql, params).fetchall()]

        now = datetime.now(self.settings.tz)
        in_7d = now + timedelta(days=7)
        overdue_count = 0
        next_7d_count = 0
        for item in rows:
            if item["status"] in {"open", "in_progress"} and item["due_at"]:
                due_dt = datetime.fromisoformat(item["due_at"])
                if due_dt < now:
                    overdue_count += 1
                elif due_dt <= in_7d:
                    next_7d_count += 1

        self.security.record_audit(
            actor=actor,
            tool="ledger_query",
            access_level="read-only",
            target=f"type={item_type or 'all'},project={project_tag or 'all'}",
            result=f"ok:count={len(rows)}",
        )
        return {
            "items": rows,
            "overdue_count": overdue_count,
            "next_7d_count": next_7d_count,
        }

    def upsert_item(
        self,
        *,
        title: str,
        item_type: str,
        due_at: str | None = None,
        project_tag: str = "general",
        source_ref: str | None = None,
        recurrence: str | None = None,
        notes: str = "",
        dedupe_key: str | None = None,
        actor: str = "api",
    ) -> dict[str, Any]:
        clean_title = title.strip()
        if not clean_title:
            raise ValidationHubError("Ledger item title cannot be empty.")
        if item_type not in VALID_LEDGER_TYPES:
            raise ValidationHubError(
                f"Invalid ledger type '{item_type}'. Allowed: {sorted(VALID_LEDGER_TYPES)}"
            )

        clean_tag = (project_tag or "general").strip().lower()
        due_norm = normalize_due_at(due_at, self.settings.tz)

        mashup_violation = self.rules.check_banned_mashup(
            project_tag=clean_tag,
            text=f"{clean_title} {notes}",
        )
        if mashup_violation:
            self.security.record_audit(
                actor=actor,
                tool="ledger_upsert",
                access_level="write",
                target=clean_tag,
                result=f"deny:{mashup_violation}",
            )
            raise RuleDeniedError(mashup_violation)

        key = compute_dedupe_key(
            item_type=item_type,
            title=clean_title,
            project_tag=clean_tag,
            source_ref=source_ref,
            due_at=due_norm,
            explicit_key=dedupe_key,
        )
        now_iso = self.db.now_iso()

        with self.db.transaction() as conn:
            existing = conn.execute(
                "SELECT id, status FROM ledger_items WHERE dedupe_key = ?",
                (key,),
            ).fetchone()

            if existing is not None:
                conn.execute(
                    """
                    UPDATE ledger_items
                    SET title = ?,
                        due_at = COALESCE(?, due_at),
                        project_tag = ?,
                        source_ref = COALESCE(?, source_ref),
                        recurrence = COALESCE(?, recurrence),
                        notes = CASE WHEN ? != '' THEN ? ELSE notes END,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        clean_title,
                        due_norm,
                        clean_tag,
                        source_ref,
                        recurrence,
                        notes,
                        notes,
                        now_iso,
                        existing["id"],
                    ),
                )
                item_id = int(existing["id"])
                created = False
            else:
                cursor = conn.execute(
                    """
                    INSERT INTO ledger_items (
                        type, title, due_at, status, project_tag, source_ref,
                        recurrence, notes, dedupe_key, created_at, updated_at, deleted_at
                    )
                    VALUES (?, ?, ?, 'open', ?, ?, ?, ?, ?, ?, ?, NULL)
                    """,
                    (
                        item_type,
                        clean_title,
                        due_norm,
                        clean_tag,
                        source_ref,
                        recurrence,
                        notes,
                        key,
                        now_iso,
                        now_iso,
                    ),
                )
                item_id = int(cursor.lastrowid or 0)
                created = True

            row = dict(
                conn.execute(
                    """
                    SELECT id, type, title, due_at, status, project_tag, source_ref,
                           recurrence, notes, dedupe_key, created_at, updated_at, deleted_at
                    FROM ledger_items
                    WHERE id = ?
                    """,
                    (item_id,),
                ).fetchone()
            )

        self.security.record_audit(
            actor=actor,
            tool="ledger_upsert",
            access_level="write",
            target=f"ledger:{item_id}:{clean_tag}",
            result=f"ok:created={created}",
        )
        return {"item": row, "created": created}

    def update_item(
        self,
        item_id: int,
        *,
        status: str | None = None,
        due_at: str | None = None,
        notes: str | None = None,
        project_tag: str | None = None,
        recurrence: str | None = None,
        confirm_token: str | None = None,
        actor: str = "api",
    ) -> dict[str, Any]:
        if status is not None and status not in VALID_LEDGER_STATUSES:
            raise ValidationHubError(
                f"Invalid ledger status '{status}'. Allowed: {sorted(VALID_LEDGER_STATUSES)}"
            )

        with self.db.connection() as conn:
            current = conn.execute(
                "SELECT * FROM ledger_items WHERE id = ?",
                (item_id,),
            ).fetchone()
        if current is None:
            raise NotFoundError(f"Ledger item {item_id} not found.")

        if status == "deleted":
            self.security.consume_approval(
                confirm_token,
                expected_action="ledger_delete",
                payload={"item_id": item_id},
                actor=actor,
                target=f"ledger:{item_id}",
            )

        new_tag = project_tag.strip().lower() if project_tag is not None else current["project_tag"]
        new_notes = notes if notes is not None else current["notes"]
        mashup_violation = self.rules.check_banned_mashup(
            project_tag=new_tag,
            text=f"{current['title']} {new_notes}",
        )
        if mashup_violation:
            raise RuleDeniedError(mashup_violation)

        new_due = normalize_due_at(due_at, self.settings.tz) if due_at is not None else current["due_at"]
        new_status = status if status is not None else current["status"]
        new_recurrence = recurrence if recurrence is not None else current["recurrence"]
        now_iso = self.db.now_iso()
        deleted_at = now_iso if new_status == "deleted" else current["deleted_at"]

        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE ledger_items
                SET status = ?,
                    due_at = ?,
                    project_tag = ?,
                    recurrence = ?,
                    notes = ?,
                    updated_at = ?,
                    deleted_at = ?
                WHERE id = ?
                """,
                (
                    new_status,
                    new_due,
                    new_tag,
                    new_recurrence,
                    new_notes,
                    now_iso,
                    deleted_at,
                    item_id,
                ),
            )
            updated = dict(
                conn.execute(
                    """
                    SELECT id, type, title, due_at, status, project_tag, source_ref,
                           recurrence, notes, dedupe_key, created_at, updated_at, deleted_at
                    FROM ledger_items
                    WHERE id = ?
                    """,
                    (item_id,),
                ).fetchone()
            )

        self.security.record_audit(
            actor=actor,
            tool="ledger_update_status",
            access_level="gated" if new_status == "deleted" else "write",
            target=f"ledger:{item_id}",
            result=f"ok:status={new_status}",
        )
        return updated
