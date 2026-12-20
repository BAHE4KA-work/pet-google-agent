"""Antigravity Dispatch Queue (antigravity-dispatch) — safe draft staging & gated dispatch."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

import httpx

from hub.config import GITHUB_REPO_RE, Settings
from hub.db import Database
from hub.modules.tg_gateway import TelegramGatewayService
from hub.security import (
    ConflictError,
    NotFoundError,
    SecurityService,
    ValidationHubError,
)

VALID_DISPATCH_STATUSES: frozenset[str] = frozenset(
    {"draft", "approved", "dispatched", "done", "rejected", "all"}
)
VALID_DISPATCH_CHANNELS: frozenset[str] = frozenset(
    {"github_spec", "telegram_prompt", "local_bridge", "mock"}
)
VALID_PRIORITIES: frozenset[str] = frozenset({"low", "medium", "high", "critical"})

_BRANCH_PATTERN = re.compile(r"^feat/[a-z0-9][a-z0-9\-_]{1,60}$")
_PR_PATH_PATTERN = re.compile(r"^/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/pull/[0-9]+/?$")
_GENERIC_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,}|hf_[A-Za-z0-9]{10,}|"
    r"AIza[A-Za-z0-9_\-]{20,}|\d{8,12}:[A-Za-z0-9_\-]{20,})\b"
)


def validate_pr_url(pr_url: str) -> str:
    """Validate that pr_url is a strict HTTPS GitHub pull request URL."""
    cleaned = pr_url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme != "https":
        raise ValidationHubError("pr_url must use the https:// scheme.")
    if (parsed.hostname or "").lower() not in {"github.com", "www.github.com"}:
        raise ValidationHubError("pr_url must point to github.com.")
    if not _PR_PATH_PATTERN.fullmatch(parsed.path):
        raise ValidationHubError("pr_url path must match '/<owner>/<repo>/pull/<number>'.")
    return cleaned

# Basic Cyrillic -> Latin transliteration for readable git branch & spec file slugs
_CYRILLIC_MAP: dict[str, str] = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e",
    "ж": "zh", "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m",
    "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
    "ф": "f", "х": "h", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "sch",
    "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
}


def make_safe_slug(title: str) -> str:
    translit = "".join(_CYRILLIC_MAP.get(ch, ch) for ch in title.strip().lower())
    cleaned = re.sub(r"[^a-z0-9]+", "-", translit).strip("-")
    slug = cleaned[:48].strip("-") or "tool-request"
    if len(slug) < 2:
        slug = f"task-{slug}"
    return slug


def validate_feature_branch(branch_name: str) -> str:
    """Anti-footgun guard: generated code MUST target feat/<slug>, never main/master."""
    if not _BRANCH_PATTERN.fullmatch(branch_name):
        raise ValidationHubError(
            f"Unsafe target branch '{branch_name}'. Only 'feat/<slug>' branches are permitted."
        )
    return branch_name


def _render_spec_markdown(spec: dict[str, Any]) -> str:
    tools_lines = "\n".join(f"- `{tool}`" for tool in spec["proposed_mcp_tools"]) or "- (none specified)"
    criteria_lines = "\n".join(f"- [ ] {c}" for c in spec["acceptance_criteria"]) or "- [ ] Add pytest coverage"
    return (
        f"# Tool Request: {spec['title']}\n\n"
        f"- **Slug:** `{spec['slug']}`\n"
        f"- **Target Branch:** `{spec['branch_name']}` (strictly `feat/*`, never `main`)\n"
        f"- **Target Module:** `{spec['target_module']}`\n"
        f"- **Priority:** `{spec['priority']}`\n\n"
        f"## Problem\n\n{spec['problem']}\n\n"
        f"## Proposed MCP Tools\n\n{tools_lines}\n\n"
        f"## Acceptance Criteria\n\n{criteria_lines}\n\n"
        "## Security & Isolation Boundaries\n\n"
        "- Implement strictly in branch `" + spec["branch_name"] + "` (never commit directly to `main`).\n"
        "- Do NOT read or embed `.env`, OAuth tokens, IMAP passwords, or Telegram Bot tokens.\n"
        "- Do NOT auto-register new MCP tools into the live container; activation requires diff review and manual restart.\n"
    )


def _spec_hash(spec_json: str) -> str:
    return hashlib.sha256(spec_json.encode("utf-8")).hexdigest()


class AntigravityDispatchService:
    """Staged queue for structured Antigravity tool requests with strict confirm-gate & isolation."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        security: SecurityService,
        tg_gateway: TelegramGatewayService | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self.security = security
        self.tg_gateway = tg_gateway
        self._http_client = http_client

    def _active_secret_values(self) -> list[str]:
        """Collect configured secret values to guarantee zero secret leakage in dispatched payloads."""
        candidates = [
            self.settings.hub_api_key,
            self.settings.owner_confirm_token,
            self.settings.tg_bot_token,
            self.settings.tg_webhook_secret,
            self.settings.pulse_github_token,
            self.settings.pulse_hf_token,
            self.settings.github_dispatch_token,
        ]
        secrets_list: list[str] = list(self.settings.all_mail_password_secrets())
        for item in candidates:
            if item is None:
                continue
            val = item.get_secret_value().strip()
            if len(val) >= 8 and val != "change-me-generate-a-long-random-secret":
                secrets_list.append(val)
        return secrets_list

    def _scrub_secrets(self, text: str) -> str:
        scrubbed = text
        for secret in self._active_secret_values():
            variants = {
                secret,
                quote(secret, safe=""),
                base64.b64encode(secret.encode("utf-8")).decode("ascii"),
                base64.b64encode(secret.encode("utf-8")).decode("ascii").rstrip("="),
                base64.urlsafe_b64encode(secret.encode("utf-8")).decode("ascii"),
                base64.urlsafe_b64encode(secret.encode("utf-8")).decode("ascii").rstrip("="),
            }
            for variant in sorted(variants, key=len, reverse=True):
                if len(variant) >= 8 and variant in scrubbed:
                    scrubbed = scrubbed.replace(variant, "[REDACTED_SECRET]")
        scrubbed = _GENERIC_TOKEN_RE.sub("[REDACTED_SECRET]", scrubbed)
        return scrubbed

    def _unique_slug(self, base_slug: str) -> str:
        with self.db.connection() as conn:
            exists = conn.execute(
                "SELECT 1 FROM tool_requests WHERE slug = ?",
                (base_slug,),
            ).fetchone()
            if exists is None:
                return base_slug
            for idx in range(2, 1000):
                candidate = f"{base_slug[:42]}-{idx}"
                row = conn.execute(
                    "SELECT 1 FROM tool_requests WHERE slug = ?",
                    (candidate,),
                ).fetchone()
                if row is None:
                    return candidate
        raise ConflictError("Unable to allocate unique slug for tool request.")

    def _row_to_dict(self, row: Any) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "slug": row["slug"],
            "title": row["title"],
            "problem": row["problem"],
            "target_module": row["target_module"],
            "proposed_mcp_tools": json.loads(row["proposed_mcp_tools_json"]),
            "acceptance_criteria": json.loads(row["acceptance_criteria_json"]),
            "priority": row["priority"],
            "spec_markdown": row["spec_markdown"],
            "spec_json": json.loads(row["spec_json"]),
            "channel": row["channel"],
            "status": row["status"],
            "approval_token": row["approval_token"],
            "branch_name": row["branch_name"],
            "pr_url": row["pr_url"],
            "summary": row["summary"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    def stage_tool_request(
        self,
        *,
        title: str,
        problem: str,
        target_module: str,
        proposed_mcp_tools: list[str] | None = None,
        acceptance_criteria: list[str] | None = None,
        priority: str = "medium",
        channel: str | None = None,
        actor: str = "api",
    ) -> dict[str, Any]:
        """Safely create a local status=draft tool request in SQLite with zero external calls."""
        clean_title = title.strip()
        clean_problem = problem.strip()
        clean_module = target_module.strip()
        if not clean_title:
            raise ValidationHubError("Tool request title cannot be empty.")
        if not clean_problem:
            raise ValidationHubError("Tool request problem description cannot be empty.")

        clean_priority = priority.strip().lower() or "medium"
        if clean_priority not in VALID_PRIORITIES:
            raise ValidationHubError(
                f"Invalid priority '{priority}'. Allowed: {sorted(VALID_PRIORITIES)}"
            )

        selected_channel = (channel or self.settings.dispatch_default_channel).strip().lower()
        if selected_channel not in VALID_DISPATCH_CHANNELS:
            raise ValidationHubError(
                f"Invalid dispatch channel '{selected_channel}'. Allowed: {sorted(VALID_DISPATCH_CHANNELS)}"
            )

        slug = self._unique_slug(make_safe_slug(clean_title))
        branch_name = validate_feature_branch(f"feat/{slug}")

        tools_clean = [str(t).strip() for t in (proposed_mcp_tools or []) if str(t).strip()]
        criteria_clean = [str(c).strip() for c in (acceptance_criteria or []) if str(c).strip()]

        spec_obj = {
            "slug": slug,
            "title": self._scrub_secrets(clean_title),
            "problem": self._scrub_secrets(clean_problem),
            "target_module": clean_module,
            "proposed_mcp_tools": tools_clean,
            "acceptance_criteria": [self._scrub_secrets(c) for c in criteria_clean],
            "priority": clean_priority,
            "branch_name": branch_name,
            "isolation": {
                "env_access": False,
                "auto_register_mcp": False,
                "branch_prefix": "feat/",
            },
        }
        spec_json = json.dumps(spec_obj, ensure_ascii=False, sort_keys=True)
        spec_markdown = self._scrub_secrets(_render_spec_markdown(spec_obj))

        approval = self.security.create_approval(
            action="dispatch_tool_request",
            payload={
                "slug": slug,
                "branch_name": branch_name,
                "channel": selected_channel,
                "spec_hash": _spec_hash(spec_json),
            },
            actor=actor,
        )

        now_iso = self.db.now_iso()
        with self.db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO tool_requests (
                    slug, title, problem, target_module, proposed_mcp_tools_json,
                    acceptance_criteria_json, priority, spec_markdown, spec_json,
                    channel, status, approval_token, branch_name, pr_url, summary,
                    created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?, NULL, NULL, ?, ?)
                """,
                (
                    slug,
                    spec_obj["title"],
                    spec_obj["problem"],
                    clean_module,
                    json.dumps(tools_clean, ensure_ascii=False),
                    json.dumps(spec_obj["acceptance_criteria"], ensure_ascii=False),
                    clean_priority,
                    spec_markdown,
                    spec_json,
                    selected_channel,
                    approval["id"],
                    branch_name,
                    now_iso,
                    now_iso,
                ),
            )
            req_id = int(cur.lastrowid or 0)
            row = conn.execute("SELECT * FROM tool_requests WHERE id = ?", (req_id,)).fetchone()

        self.security.record_audit(
            actor=actor,
            tool="stage_tool_request",
            access_level="draft",
            target=f"dispatch:{req_id}:{slug}",
            result=f"ok:draft,branch={branch_name}",
        )
        result = self._row_to_dict(row)
        result["approval_expires_at"] = approval["expires_at"]
        return result

    def list_tool_requests(
        self,
        *,
        status: str = "all",
        actor: str = "api",
    ) -> dict[str, Any]:
        clean_status = status.strip().lower() or "all"
        if clean_status not in VALID_DISPATCH_STATUSES:
            raise ValidationHubError(
                f"Invalid status '{status}'. Allowed: {sorted(VALID_DISPATCH_STATUSES)}"
            )

        with self.db.connection() as conn:
            if clean_status == "all":
                rows = conn.execute(
                    "SELECT * FROM tool_requests ORDER BY updated_at DESC, id DESC"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM tool_requests WHERE status = ? ORDER BY updated_at DESC, id DESC",
                    (clean_status,),
                ).fetchall()

        items = [self._row_to_dict(r) for r in rows]
        self.security.record_audit(
            actor=actor,
            tool="list_tool_requests",
            access_level="read-only",
            target=f"status={clean_status}",
            result=f"ok:count={len(items)}",
        )
        return {"items": items, "count": len(items)}

    def get_tool_request(self, request_id: int, *, actor: str = "api") -> dict[str, Any]:
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM tool_requests WHERE id = ?",
                (request_id,),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"Tool request {request_id} not found.")
        return self._row_to_dict(row)

    def send_draft_review_card(self, request_id: int, *, actor: str = "api") -> dict[str, Any]:
        """Send a Telegram review card for a staged draft with owner approve/reject inline buttons."""
        if self.tg_gateway is None:
            raise ValidationHubError("Telegram gateway is not attached.")
        item = self.get_tool_request(request_id, actor=actor)
        if item["status"] != "draft":
            raise ConflictError(
                f"Review card can only be sent for draft requests (status={item['status']})."
            )
        token = item["approval_token"]
        card_text = (
            f"Черновик задачи для Antigravity (#{item['id']})\n"
            f"Название: {item['title']}\n"
            f"Ветка: {item['branch_name']} | Модуль: {item['target_module']} | Приоритет: {item['priority']}\n\n"
            f"{self._scrub_secrets(item['spec_markdown'])}"
        )
        reply_markup = {
            "inline_keyboard": [
                [
                    {"text": "Одобрить отправку", "callback_data": f"approve:{token}"},
                    {"text": "Отклонить", "callback_data": f"reject:{token}"},
                ]
            ]
        }
        push = self.tg_gateway.send_push(
            text=card_text[:3900],
            urgent=False,
            idempotency_key=f"review-draft-{item['id']}-{token}",
            reply_markup=reply_markup,
            actor=actor,
        )
        self.security.record_audit(
            actor=actor,
            tool="send_tool_request_review",
            access_level="draft",
            target=f"dispatch:{request_id}:{item['slug']}",
            result="ok:review_card_sent",
        )
        return {"request_id": request_id, "approval_token": token, "push": push}

    def _dispatch_github_spec(self, item: dict[str, Any]) -> dict[str, Any]:
        specs_dir = Path(self.settings.dispatch_specs_dir).resolve()
        specs_dir.mkdir(parents=True, exist_ok=True)
        target_path = (specs_dir / f"{item['slug']}.md").resolve()
        if target_path.parent != specs_dir:
            raise ValidationHubError("Spec path escapes configured DISPATCH_SPECS_DIR.")

        safe_markdown = self._scrub_secrets(item["spec_markdown"])
        target_path.write_text(safe_markdown, encoding="utf-8")
        delivery: dict[str, Any] = {
            "adapter": "github_spec",
            "spec_file": str(target_path),
            "issue_url": None,
        }

        token = (
            self.settings.github_dispatch_token.get_secret_value().strip()
            if self.settings.github_dispatch_token
            else ""
        )
        repo = self.settings.github_dispatch_repo.strip()
        if token and repo:
            if not GITHUB_REPO_RE.fullmatch(repo):
                raise ValidationHubError(
                    "GITHUB_DISPATCH_REPO must match 'owner/repo' format."
                )
            url = f"https://api.github.com/repos/{repo}/issues"
            headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "User-Agent": "assistant-hub/0.1",
            }
            payload = {
                "title": f"[antigravity] {item['title']}",
                "body": safe_markdown,
                "labels": ["antigravity-task"],
            }
            if self._http_client is not None:
                resp = self._http_client.post(url, headers=headers, json=payload, timeout=15.0)
            else:
                with httpx.Client(timeout=15.0) as client:
                    resp = client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            issue_data = resp.json()
            delivery["issue_url"] = issue_data.get("html_url")
            delivery["issue_number"] = issue_data.get("number")
        return delivery

    def _dispatch_telegram_prompt(self, item: dict[str, Any]) -> dict[str, Any]:
        if self.tg_gateway is None:
            raise ValidationHubError("Telegram gateway is not attached for telegram_prompt adapter.")
        card_text = (
            f"Antigravity Task Ready: {item['title']}\n"
            f"Branch: {item['branch_name']}\n"
            f"Module: {item['target_module']} | Priority: {item['priority']}\n\n"
            f"{self._scrub_secrets(item['spec_markdown'])}"
        )
        reply_markup = {
            "inline_keyboard": [
                [
                    {"text": "Готово / В работу", "callback_data": f"task_ack:{item['id']}"},
                ]
            ]
        }
        push_res = self.tg_gateway.send_push(
            text=card_text[:3900],
            urgent=True,
            idempotency_key=f"dispatch-{item['id']}-{item['slug']}",
            reply_markup=reply_markup,
            actor="antigravity_dispatch",
        )
        return {"adapter": "telegram_prompt", "push": push_res}

    def _dispatch_local_bridge(self, item: dict[str, Any]) -> dict[str, Any]:
        bridge_url = self.settings.local_bridge_url
        if not bridge_url:
            raise ValidationHubError("LOCAL_BRIDGE_URL is not configured.")
        parsed = urlparse(bridge_url)
        if parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
            raise ValidationHubError("LOCAL_BRIDGE_URL must point to localhost only.")

        # Strict worker isolation: transmit ONLY sanitized spec payload, never secrets
        safe_payload = {
            "request_id": item["id"],
            "slug": item["slug"],
            "branch_name": item["branch_name"],
            "spec_json": item["spec_json"],
            "spec_markdown": self._scrub_secrets(item["spec_markdown"]),
        }
        if self._http_client is not None:
            resp = self._http_client.post(bridge_url, json=safe_payload, timeout=10.0)
        else:
            with httpx.Client(timeout=10.0) as client:
                resp = client.post(bridge_url, json=safe_payload)
        resp.raise_for_status()
        return {"adapter": "local_bridge", "status_code": resp.status_code}

    def dispatch_tool_request(
        self,
        *,
        request_id: int,
        approval_token: str | None,
        channel: str | None = None,
        actor: str = "api",
    ) -> dict[str, Any]:
        """Gated dispatch: requires confirmed one-time approval_token before any external action."""
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT * FROM tool_requests WHERE id = ?",
                (request_id,),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"Tool request {request_id} not found.")

        if row["status"] not in {"draft", "approved"}:
            raise ConflictError(
                f"Tool request {request_id} cannot be dispatched from status '{row['status']}'."
            )

        branch_name = validate_feature_branch(row["branch_name"])
        selected_channel = (channel or row["channel"]).strip().lower()
        if selected_channel not in VALID_DISPATCH_CHANNELS:
            raise ValidationHubError(
                f"Invalid dispatch channel '{selected_channel}'. Allowed: {sorted(VALID_DISPATCH_CHANNELS)}"
            )

        item = self._row_to_dict(row)
        # Two-phase approval reservation: external failure rolls back inflight -> confirmed without burning token
        with self.security.approval_transaction(
            approval_token,
            expected_action="dispatch_tool_request",
            payload={
                "slug": row["slug"],
                "branch_name": branch_name,
                "channel": selected_channel,
                "spec_hash": _spec_hash(row["spec_json"]),
            },
            actor=actor,
            target=f"dispatch:{request_id}:{row['slug']}",
        ):
            if selected_channel == "github_spec":
                delivery = self._dispatch_github_spec(item)
            elif selected_channel == "telegram_prompt":
                delivery = self._dispatch_telegram_prompt(item)
            elif selected_channel == "local_bridge":
                delivery = self._dispatch_local_bridge(item)
            else:
                delivery = {
                    "adapter": "mock",
                    "slug": item["slug"],
                    "branch_name": branch_name,
                    "env_isolated": True,
                    "auto_registered_mcp": False,
                }

        now_iso = self.db.now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE tool_requests
                SET status = 'dispatched', channel = ?, updated_at = ?
                WHERE id = ?
                """,
                (selected_channel, now_iso, request_id),
            )
            updated = conn.execute(
                "SELECT * FROM tool_requests WHERE id = ?",
                (request_id,),
            ).fetchone()

        self.security.record_audit(
            actor=actor,
            tool="dispatch_tool_request",
            access_level="gated",
            target=f"dispatch:{request_id}:{row['slug']}:{selected_channel}",
            result=f"ok:dispatched:{branch_name}",
        )
        return {
            "request": self._row_to_dict(updated),
            "delivery": delivery,
        }

    def mark_tool_request_done(
        self,
        *,
        request_id: int,
        pr_url: str,
        summary: str,
        actor: str = "api",
    ) -> dict[str, Any]:
        valid_pr_url = validate_pr_url(pr_url)
        with self.db.connection() as conn:
            row = conn.execute(
                "SELECT id, slug, status FROM tool_requests WHERE id = ?",
                (request_id,),
            ).fetchone()
        if row is None:
            raise NotFoundError(f"Tool request {request_id} not found.")
        if row["status"] not in {"dispatched", "approved"}:
            raise ConflictError(
                f"Tool request {request_id} cannot be marked done from status '{row['status']}'."
            )

        now_iso = self.db.now_iso()
        with self.db.transaction() as conn:
            conn.execute(
                """
                UPDATE tool_requests
                SET status = 'done', pr_url = ?, summary = ?, updated_at = ?
                WHERE id = ?
                """,
                (valid_pr_url, summary.strip(), now_iso, request_id),
            )
            updated = conn.execute(
                "SELECT * FROM tool_requests WHERE id = ?",
                (request_id,),
            ).fetchone()

        self.security.record_audit(
            actor=actor,
            tool="mark_tool_request_done",
            access_level="write",
            target=f"dispatch:{request_id}:{row['slug']}",
            result="ok:done",
        )
        return self._row_to_dict(updated)
