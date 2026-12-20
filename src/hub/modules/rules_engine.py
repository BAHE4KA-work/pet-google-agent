"""Preference & Feedback Memory Endpoint (rules-engine)."""

from __future__ import annotations

import json
from datetime import datetime, time
from typing import Any
from zoneinfo import ZoneInfo

from hub.config import Settings, normalize_email
from hub.db import Database
from hub.security import SecurityService, ValidationHubError

DECISION_PRECEDENCE: dict[str, int] = {
    "allow": 0,
    "queue": 1,
    "require_confirm": 2,
    "deny": 3,
}

VALID_MODES: frozenset[str] = frozenset(DECISION_PRECEDENCE.keys())

GATED_ACTIONS: frozenset[str] = frozenset(
    {
        "tg_channel_publish",
        "dispatch_tool_request",
        "ledger_delete",
        "mail_reply",
        "auto_deploy",
        "rules_lower_protection",
    }
)


def _parse_hhmm(value: str) -> time:
    parts = value.strip().split(":")
    if len(parts) != 2:
        raise ValueError(f"Invalid HH:MM time string: {value!r}")
    return time(hour=int(parts[0]), minute=int(parts[1]))


def is_within_quiet_hours(quiet_hours: dict[str, Any], now: datetime | None = None) -> bool:
    """Return True if `now` falls inside configured quiet hours (handles midnight wrap)."""
    if not quiet_hours or quiet_hours.get("enabled") is False:
        return False
    start_str = quiet_hours.get("start")
    end_str = quiet_hours.get("end")
    if not start_str or not end_str:
        return False

    tz = ZoneInfo(str(quiet_hours.get("tz") or "Europe/Moscow"))
    current = (now or datetime.now(tz)).astimezone(tz).time()
    start = _parse_hhmm(str(start_str))
    end = _parse_hhmm(str(end_str))

    if start == end:
        return False
    if start < end:
        return start <= current < end
    # Wraps across midnight (e.g. 23:00 -> 08:00)
    return current >= start or current < end


def _stricter(current: str, candidate: str) -> str:
    return candidate if DECISION_PRECEDENCE[candidate] > DECISION_PRECEDENCE[current] else current


class RulesEngineService:
    """Single source of truth for behavioral rules, quiet hours, mutes, and boundaries."""

    def __init__(self, settings: Settings, db: Database, security: SecurityService) -> None:
        self.settings = settings
        self.db = db
        self.security = security

    def _load_all_rows(self) -> dict[str, dict[str, Any]]:
        with self.db.connection() as conn:
            rows = conn.execute(
                "SELECT key, scope, value_json, mode, updated_at FROM rules ORDER BY key"
            ).fetchall()
        result: dict[str, dict[str, Any]] = {}
        for row in rows:
            result[row["key"]] = {
                "key": row["key"],
                "scope": row["scope"],
                "value": json.loads(row["value_json"]),
                "mode": row["mode"],
                "updated_at": row["updated_at"],
            }
        return result

    def get_effective(self, *, actor: str = "system") -> dict[str, Any]:
        rows = self._load_all_rows()
        core_keys = {
            "quiet_hours",
            "muted_senders",
            "priority_topics",
            "autonomy_mode",
            "banned_mashups",
        }
        custom_rules = {k: v for k, v in rows.items() if k not in core_keys}
        latest_update = max((r["updated_at"] for r in rows.values()), default=None)

        effective = {
            "quiet_hours": rows.get("quiet_hours", {}).get(
                "value", {"start": "23:00", "end": "08:00", "tz": self.settings.hub_timezone}
            ),
            "muted_senders": rows.get("muted_senders", {}).get("value", []),
            "priority_topics": rows.get("priority_topics", {}).get("value", []),
            "autonomy_mode": rows.get("autonomy_mode", {}).get(
                "value",
                {
                    "level": "draft_only",
                    "allow_auto_post": False,
                    "allow_auto_mail_reply": False,
                    "allow_auto_deploy": False,
                    "allow_auto_delete": False,
                },
            ),
            "banned_mashups": rows.get("banned_mashups", {}).get("value", []),
            "custom_rules": custom_rules,
            "updated_at": latest_update,
        }
        self.security.record_audit(
            actor=actor,
            tool="rules_get_effective",
            access_level="read-only",
            target="rules",
            result="ok",
        )
        return effective

    def _is_lowering_protection(
        self,
        key: str,
        new_value: Any,
        new_mode: str,
        existing: dict[str, Any] | None,
    ) -> str | None:
        key_l = key.strip().lower()
        if "allowlist" in key_l:
            return "modifying allowlist requires confirm_token"

        if existing is not None:
            old_mode = str(existing["mode"])
            if DECISION_PRECEDENCE[new_mode] < DECISION_PRECEDENCE[old_mode]:
                return f"lowering rule mode ({old_mode} -> {new_mode}) requires confirm_token"

        if key_l == "autonomy_mode" and isinstance(new_value, dict):
            old_val = existing["value"] if existing and isinstance(existing["value"], dict) else {}
            for flag in (
                "allow_auto_post",
                "allow_auto_mail_reply",
                "allow_auto_deploy",
                "allow_auto_delete",
            ):
                if bool(new_value.get(flag)) and not bool(old_val.get(flag, False)):
                    return f"enabling {flag} lowers protection and requires confirm_token"
            if new_value.get("level") not in {None, "draft_only", "read_only"}:
                if old_val.get("level", "draft_only") in {"draft_only", "read_only"}:
                    return "elevating autonomy level requires confirm_token"

        if key_l == "muted_senders" and existing and isinstance(existing["value"], list):
            if isinstance(new_value, list):
                old_set = {str(x).lower() for x in existing["value"]}
                new_set = {str(x).lower() for x in new_value}
                if not old_set.issubset(new_set):
                    return "removing muted_senders lowers protection and requires confirm_token"

        if key_l == "banned_mashups" and existing and isinstance(existing["value"], list):
            if isinstance(new_value, list):
                old_pairs = {tuple(sorted(str(t).lower() for t in p)) for p in existing["value"]}
                new_pairs = {tuple(sorted(str(t).lower() for t in p)) for p in new_value}
                if not old_pairs.issubset(new_pairs):
                    return "removing banned_mashups lowers protection and requires confirm_token"

        if key_l == "quiet_hours" and isinstance(new_value, dict):
            if new_value.get("enabled") is False or not new_value.get("start") or not new_value.get("end"):
                return "disabling quiet_hours requires confirm_token"

        return None

    def set_rule(
        self,
        *,
        key: str,
        value: Any,
        scope: str = "global",
        mode: str = "allow",
        confirm_token: str | None = None,
        actor: str = "api",
    ) -> dict[str, Any]:
        clean_key = key.strip()
        if not clean_key:
            raise ValidationHubError("Rule key cannot be empty.")
        if mode not in VALID_MODES:
            raise ValidationHubError(f"Invalid rule mode '{mode}'. Allowed: {sorted(VALID_MODES)}")

        rows = self._load_all_rows()
        existing = rows.get(clean_key)

        lower_reason = self._is_lowering_protection(clean_key, value, mode, existing)
        if lower_reason is not None:
            self.security.consume_approval(
                confirm_token,
                expected_action="rules_set",
                payload={"key": clean_key, "scope": scope, "mode": mode, "value": value},
                actor=actor,
                target=f"rule:{clean_key}",
            )

        now_iso = self.db.now_iso()
        value_json = json.dumps(value, ensure_ascii=False)
        with self.db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO rules (key, scope, value_json, mode, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    scope = excluded.scope,
                    value_json = excluded.value_json,
                    mode = excluded.mode,
                    updated_at = excluded.updated_at
                """,
                (clean_key, scope.strip() or "global", value_json, mode, now_iso),
            )
            # Keep cached mail_messages.is_muted synchronized when muted_senders changes
            if clean_key == "muted_senders" and isinstance(value, list):
                muted_lower = [str(m).strip().lower() for m in value if str(m).strip()]
                mail_rows = conn.execute("SELECT id, sender FROM mail_messages").fetchall()
                for mr in mail_rows:
                    sender_l = str(mr["sender"]).lower()
                    flag = 1 if any(m in sender_l for m in muted_lower) else 0
                    conn.execute(
                        "UPDATE mail_messages SET is_muted = ? WHERE id = ?",
                        (flag, mr["id"]),
                    )

        self.security.record_audit(
            actor=actor,
            tool="rules_upsert",
            access_level="write",
            target=f"rule:{clean_key}",
            result=f"ok:mode={mode}",
        )
        return {
            "key": clean_key,
            "scope": scope.strip() or "global",
            "value": value,
            "mode": mode,
            "updated_at": now_iso,
        }

    def check_banned_mashup(
        self,
        *,
        project_tag: str | None = None,
        project_tags: list[str] | None = None,
        text: str = "",
    ) -> str | None:
        """Return violation message if incompatible projects are mixed together."""
        rows = self._load_all_rows()
        banned = rows.get("banned_mashups", {}).get("value", [])
        if not banned:
            return None

        tags: set[str] = set()
        if project_tag:
            tags.add(project_tag.strip().lower())
        if project_tags:
            tags.update(str(t).strip().lower() for t in project_tags if str(t).strip())

        text_l = text.lower()
        for pair in banned:
            if not isinstance(pair, list) or len(pair) < 2:
                continue
            a = str(pair[0]).strip().lower()
            b = str(pair[1]).strip().lower()
            has_a = a in tags or (a in text_l)
            has_b = b in tags or (b in text_l)
            if has_a and has_b:
                return f"Project boundary violation: cannot mix '{a}' with '{b}'."
        return None

    def evaluate(
        self,
        *,
        action: str,
        payload_meta: dict[str, Any] | None = None,
        actor: str = "api",
    ) -> dict[str, Any]:
        """Evaluate an action against all rules. Strictest wins: deny > require_confirm > queue > allow."""
        meta = payload_meta or {}
        rows = self._load_all_rows()

        decision = "allow"
        reasons: list[str] = []
        matched_rules: list[str] = []

        # 1. Mail account allowlist check
        accounts_to_check: list[str] = []
        if meta.get("account"):
            accounts_to_check.append(str(meta["account"]))
        if isinstance(meta.get("accounts"), list):
            accounts_to_check.extend(str(a) for a in meta["accounts"])
        for acc in accounts_to_check:
            if not self.settings.is_mail_account_allowed(acc):
                decision = _stricter(decision, "deny")
                reasons.append(f"Mailbox '{normalize_email(acc)}' is blocked by allowlist.")
                matched_rules.append("mail_allowlist")

        # 2. Muted sender check
        muted_senders = [str(s).lower() for s in rows.get("muted_senders", {}).get("value", [])]
        sender = str(meta.get("sender") or "").strip().lower()
        if sender and any(m in sender for m in muted_senders if m):
            decision = _stricter(decision, "deny")
            reasons.append(f"Sender '{sender}' is muted.")
            matched_rules.append("muted_senders")

        # 3. Project boundary / banned mashups check
        mashup_violation = self.check_banned_mashup(
            project_tag=meta.get("project_tag"),
            project_tags=meta.get("project_tags"),
            text=" ".join(
                str(meta.get(k) or "") for k in ("text", "title", "subject", "notes")
            ),
        )
        if mashup_violation:
            decision = _stricter(decision, "deny")
            reasons.append(mashup_violation)
            matched_rules.append("banned_mashups")

        # 4. Autonomy / confirmation gates
        autonomy = rows.get("autonomy_mode", {}).get("value", {})
        action_l = action.strip().lower()
        if action_l in GATED_ACTIONS:
            flag_map = {
                "tg_channel_publish": "allow_auto_post",
                "mail_reply": "allow_auto_mail_reply",
                "auto_deploy": "allow_auto_deploy",
                "ledger_delete": "allow_auto_delete",
            }
            flag_name = flag_map.get(action_l)
            if flag_name is None or not bool(autonomy.get(flag_name, False)):
                decision = _stricter(decision, "require_confirm")
                reasons.append(f"Action '{action_l}' requires explicit user confirmation.")
                matched_rules.append("autonomy_mode")

        # 5. Quiet hours check for push/notifications
        if action_l in {"tg_send_push", "notify", "push"}:
            quiet_hours = rows.get("quiet_hours", {}).get("value", {})
            urgent = bool(meta.get("urgent", False))
            now_dt: datetime | None = None
            if meta.get("now_iso"):
                now_dt = datetime.fromisoformat(str(meta["now_iso"]))
            if not urgent and is_within_quiet_hours(quiet_hours, now=now_dt):
                decision = _stricter(decision, "queue")
                reasons.append("Quiet hours active; defer notification until morning.")
                matched_rules.append("quiet_hours")

        # 6. Custom rules targeting this action or scope
        for key, rule in rows.items():
            if key in {
                "quiet_hours",
                "muted_senders",
                "priority_topics",
                "autonomy_mode",
                "banned_mashups",
            }:
                continue
            if rule["key"].lower() == action_l or rule["scope"].lower() == action_l:
                rule_mode = rule["mode"]
                if rule_mode in DECISION_PRECEDENCE:
                    decision = _stricter(decision, rule_mode)
                    reasons.append(f"Custom rule '{key}' enforced mode '{rule_mode}'.")
                    matched_rules.append(key)

        reason = "; ".join(reasons) if reasons else "Allowed by effective rules."
        self.security.record_audit(
            actor=actor,
            tool="rules_check_action",
            access_level="read-only",
            target=action_l,
            result=f"{decision}:{reason}",
        )
        return {
            "decision": decision,
            "reason": reason,
            "matched_rules": matched_rules,
        }
