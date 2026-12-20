"""SQLite (WAL) database layer and deterministic startup migrations."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

SCHEMA_VERSION = 2

DEFAULT_RULES_SEED: tuple[tuple[str, str, dict[str, Any] | list[Any], str], ...] = (
    (
        "quiet_hours",
        "notifications",
        {"start": "23:00", "end": "08:00", "tz": "Europe/Moscow"},
        "queue",
    ),
    (
        "muted_senders",
        "mail",
        ["no-reply@twitch.tv", "noreply@twitch.tv"],
        "deny",
    ),
    (
        "priority_topics",
        "global",
        [
            "университет",
            "деканат",
            "сессия",
            "экзамен",
            "зачет",
            "зачёт",
            "подписка",
            "списание",
            "тикет",
            "support",
            "billing",
        ],
        "allow",
    ),
    (
        "autonomy_mode",
        "security",
        {
            "level": "draft_only",
            "allow_auto_post": False,
            "allow_auto_mail_reply": False,
            "allow_auto_deploy": False,
            "allow_auto_delete": False,
        },
        "require_confirm",
    ),
    (
        "banned_mashups",
        "projects",
        [
            ["gamedev", "local-llm"],
        ],
        "deny",
    ),
)

MIGRATION_V1_SQL = """
CREATE TABLE IF NOT EXISTS mail_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account TEXT NOT NULL,
    msg_id TEXT NOT NULL UNIQUE,
    uid INTEGER,
    uidvalidity INTEGER,
    sender TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    snippet TEXT NOT NULL DEFAULT '',
    body_text TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'noise',
    confidence REAL NOT NULL DEFAULT 0.5,
    is_muted INTEGER NOT NULL DEFAULT 0,
    received_at TEXT NOT NULL,
    synced_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mail_account_received
    ON mail_messages (account, received_at DESC);
CREATE INDEX IF NOT EXISTS idx_mail_category
    ON mail_messages (category, is_muted);
CREATE INDEX IF NOT EXISTS idx_mail_account_uid
    ON mail_messages (account, uidvalidity, uid);

CREATE TABLE IF NOT EXISTS ledger_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    title TEXT NOT NULL,
    due_at TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    project_tag TEXT NOT NULL DEFAULT 'general',
    source_ref TEXT,
    recurrence TEXT,
    notes TEXT NOT NULL DEFAULT '',
    dedupe_key TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_ledger_status_due
    ON ledger_items (status, due_at);
CREATE INDEX IF NOT EXISTS idx_ledger_project
    ON ledger_items (project_tag, type);

CREATE TABLE IF NOT EXISTS tg_inbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tg_msg_id TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    raw_text TEXT NOT NULL DEFAULT '',
    voice_file_id TEXT,
    tags_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'new',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tg_inbox_kind_status
    ON tg_inbox (kind, status, created_at DESC);

CREATE TABLE IF NOT EXISTS channel_posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id TEXT NOT NULL UNIQUE,
    text TEXT NOT NULL,
    media_kind TEXT NOT NULL DEFAULT 'text',
    status TEXT NOT NULL DEFAULT 'synced',
    approval_id TEXT,
    published_at TEXT,
    synced_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_channel_posts_status_pub
    ON channel_posts (status, published_at DESC);

CREATE TABLE IF NOT EXISTS pulse_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    target TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    etag TEXT,
    fetched_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pulse_source_target_fetched
    ON pulse_snapshots (source, target, fetched_at DESC);

CREATE TABLE IF NOT EXISTS rules (
    key TEXT PRIMARY KEY,
    scope TEXT NOT NULL DEFAULT 'global',
    value_json TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'allow',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tool_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL,
    problem TEXT NOT NULL DEFAULT '',
    target_module TEXT NOT NULL DEFAULT '',
    proposed_mcp_tools_json TEXT NOT NULL DEFAULT '[]',
    acceptance_criteria_json TEXT NOT NULL DEFAULT '[]',
    priority TEXT NOT NULL DEFAULT 'medium',
    spec_markdown TEXT NOT NULL,
    spec_json TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT 'github_spec',
    status TEXT NOT NULL DEFAULT 'draft',
    approval_token TEXT,
    branch_name TEXT NOT NULL,
    pr_url TEXT,
    summary TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tool_requests_status
    ON tool_requests (status, updated_at DESC);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    action TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    expires_at TEXT NOT NULL,
    confirmed_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_approvals_status_expires
    ON approvals (status, expires_at);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    tool TEXT NOT NULL,
    access_level TEXT NOT NULL,
    target TEXT NOT NULL,
    result TEXT NOT NULL,
    ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_log_ts
    ON audit_log (ts DESC);
"""

MIGRATION_V2_SQL = """
CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_update
BEFORE UPDATE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only: UPDATE forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_audit_log_no_delete
BEFORE DELETE ON audit_log
BEGIN
    SELECT RAISE(ABORT, 'audit_log is append-only: DELETE forbidden');
END;
"""


class Database:
    """Thread-safe SQLite WAL database manager with startup migrations."""

    def __init__(self, db_path: Path, timezone_name: str = "Europe/Moscow") -> None:
        self.db_path = Path(db_path)
        self.tz = ZoneInfo(timezone_name)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    def now_iso(self) -> str:
        return datetime.now(self.tz).isoformat(timespec="seconds")

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            yield conn
            conn.execute("COMMIT;")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK;")
            raise
        finally:
            conn.close()

    def migrate(self) -> int:
        """Apply idempotent schema migrations using PRAGMA user_version."""
        with self.connection() as conn:
            current_version = int(conn.execute("PRAGMA user_version;").fetchone()[0])
            if current_version < 1:
                conn.executescript(MIGRATION_V1_SQL)
                now = self.now_iso()
                with self.transaction() as tx:
                    for key, scope, value, mode in DEFAULT_RULES_SEED:
                        tx.execute(
                            """
                            INSERT OR IGNORE INTO rules (key, scope, value_json, mode, updated_at)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (key, scope, json.dumps(value, ensure_ascii=False), mode, now),
                        )
                    tx.execute("PRAGMA user_version = 1;")
                current_version = 1
            if current_version < 2:
                conn.executescript(MIGRATION_V2_SQL)
                with self.transaction() as tx:
                    tx.execute(f"PRAGMA user_version = {SCHEMA_VERSION};")
                current_version = SCHEMA_VERSION
        return current_version

    def health_check(self) -> dict[str, Any]:
        with self.connection() as conn:
            ping = conn.execute("SELECT 1;").fetchone()[0]
            journal_mode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
            tables = [
                row["name"]
                for row in conn.execute(
                    """
                    SELECT name FROM sqlite_master
                    WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                    ORDER BY name
                    """
                ).fetchall()
            ]
            version = int(conn.execute("PRAGMA user_version;").fetchone()[0])
        return {
            "ok": ping == 1,
            "journal_mode": journal_mode,
            "schema_version": version,
            "tables": tables,
            "table_count": len(tables),
        }

    def checkpoint_wal(self, mode: str = "TRUNCATE") -> dict[str, int]:
        """Run a WAL checkpoint to keep -wal file bounded during long uptime."""
        safe_mode = mode.upper()
        if safe_mode not in {"PASSIVE", "FULL", "RESTART", "TRUNCATE"}:
            raise ValueError(f"Unsupported WAL checkpoint mode: {mode}")
        with self.connection() as conn:
            row = conn.execute(f"PRAGMA wal_checkpoint({safe_mode});").fetchone()
        return {
            "busy": int(row[0]) if row else 0,
            "log_frames": int(row[1]) if row else 0,
            "checkpointed_frames": int(row[2]) if row else 0,
        }

    def backup_to(self, dest_path: Path, *, checkpoint: bool = True) -> dict[str, Any]:
        """Create an online WAL-consistent SQLite backup and verify PRAGMA integrity_check."""
        target = Path(dest_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            target.unlink()

        with self.connection() as src_conn:
            dst_conn = sqlite3.connect(str(target), timeout=10.0)
            try:
                src_conn.backup(dst_conn)
                integrity = str(dst_conn.execute("PRAGMA integrity_check;").fetchone()[0])
            finally:
                dst_conn.close()

        checkpoint_stats = self.checkpoint_wal("TRUNCATE") if checkpoint else None
        if integrity.lower() != "ok":
            raise RuntimeError(f"Backup integrity check failed: {integrity}")
        return {
            "backup_path": str(target),
            "size_bytes": target.stat().st_size,
            "integrity": integrity,
            "checkpoint": checkpoint_stats,
        }
