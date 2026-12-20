"""Project & Quota Pulse (dev-pulse) — read-only snapshots, ETag caching, 429 backoff, and diffs."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import quote

import httpx

from hub.config import Settings
from hub.db import Database
from hub.security import SecurityService, ValidationHubError

VALID_PULSE_SOURCES: frozenset[str] = frozenset({"github", "modrinth", "hf", "quotas"})


def _safe_error_code(exc: Exception) -> str:
    """Map upstream exceptions to safe error codes without leaking raw URLs/tokens/tracebacks."""
    if isinstance(exc, httpx.HTTPStatusError):
        return f"upstream_http_{exc.response.status_code}"
    if isinstance(exc, httpx.TimeoutException):
        return "upstream_timeout"
    if isinstance(exc, httpx.HTTPError):
        return "upstream_network_error"
    return f"upstream_{type(exc).__name__}"


def _flatten_snapshot(obj: Any, prefix: str = "") -> dict[str, Any]:
    """Flatten structured snapshot payload into comparable field -> value map."""
    flat: dict[str, Any] = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, (dict, list)):
                flat.update(_flatten_snapshot(v, key))
            else:
                flat[key] = v
    elif isinstance(obj, list):
        # Index lists of dicts by stable identifier when present (name / slug / id)
        for idx, item in enumerate(obj):
            if isinstance(item, dict):
                ident = item.get("name") or item.get("slug") or item.get("id") or str(idx)
                key = f"{prefix}[{ident}]"
                flat.update(_flatten_snapshot(item, key))
            else:
                flat[f"{prefix}[{idx}]"] = item
    else:
        flat[prefix or "value"] = obj
    return flat


def compute_payload_diff(
    *,
    source: str,
    target: str,
    prev_payload: dict[str, Any],
    curr_payload: dict[str, Any],
) -> list[dict[str, Any]]:
    prev_flat = _flatten_snapshot(prev_payload)
    curr_flat = _flatten_snapshot(curr_payload)
    changes: list[dict[str, Any]] = []
    for field in sorted(set(prev_flat.keys()) | set(curr_flat.keys())):
        old_val = prev_flat.get(field)
        new_val = curr_flat.get(field)
        if old_val != new_val:
            changes.append(
                {
                    "source": source,
                    "target": target,
                    "field": field,
                    "prev": old_val,
                    "curr": new_val,
                }
            )
    return changes


class DevPulseService:
    """Read-only pulse aggregator for GitHub, Modrinth, Hugging Face, and manual quotas."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        security: SecurityService,
        http_client: httpx.Client | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.settings = settings
        self.db = db
        self.security = security
        self._http_client = http_client
        self._sleep = sleep_fn

    def _validate_sources(self, sources: list[str] | None) -> list[str]:
        if not sources:
            return ["github", "modrinth", "hf", "quotas"]
        out: list[str] = []
        for s in sources:
            clean = s.strip().lower()
            if clean not in VALID_PULSE_SOURCES:
                raise ValidationHubError(
                    f"Invalid pulse source '{s}'. Allowed: {sorted(VALID_PULSE_SOURCES)}"
                )
            if clean not in out:
                out.append(clean)
        return out

    def _get_latest_row(self, source: str, target: str) -> dict[str, Any] | None:
        with self.db.connection() as conn:
            row = conn.execute(
                """
                SELECT id, source, target, payload_json, etag, fetched_at
                FROM pulse_snapshots
                WHERE source = ? AND target = ?
                ORDER BY fetched_at DESC, id DESC
                LIMIT 1
                """,
                (source, target),
            ).fetchone()
        return dict(row) if row is not None else None

    def _request_with_backoff(
        self,
        url: str,
        *,
        headers: dict[str, str],
        max_retries: int = 3,
    ) -> httpx.Response:
        base_delay = 0.5
        last_exc: Exception | None = None
        for attempt in range(max_retries + 1):
            try:
                if self._http_client is not None:
                    resp = self._http_client.get(url, headers=headers, timeout=15.0)
                else:
                    with httpx.Client(timeout=15.0) as client:
                        resp = client.get(url, headers=headers)
            except httpx.HTTPError as exc:
                last_exc = exc
                if attempt < max_retries:
                    self._sleep(base_delay * (2**attempt))
                    continue
                raise

            if resp.status_code == 429 or (
                resp.status_code == 403 and resp.headers.get("X-RateLimit-Remaining") == "0"
            ):
                if attempt < max_retries:
                    retry_after = resp.headers.get("Retry-After")
                    delay = float(retry_after) if retry_after and retry_after.isdigit() else base_delay * (2**attempt)
                    self._sleep(min(delay, 10.0))
                    continue
                resp.raise_for_status()
            return resp
        if last_exc is not None:
            raise last_exc
        raise RuntimeError(f"Failed to fetch {url}")

    def _fetch_source(self, source: str, prev_etag: str | None) -> tuple[str, dict[str, Any] | None, str | None, bool]:
        """Return (target, payload_or_None_if_304, new_etag, not_modified)."""
        if self.settings.pulse_mock_mode:
            if source == "github":
                return (
                    self.settings.pulse_github_user,
                    {
                        "repos": [
                            {
                                "name": "assistant-hub",
                                "stars": 1,
                                "open_issues": 0,
                                "pushed_at": "2026-12-19T12:00:00Z",
                            }
                        ]
                    },
                    'W/"mock-gh-v1"',
                    False,
                )
            if source == "modrinth":
                return (
                    self.settings.pulse_modrinth_user,
                    {
                        "projects": [
                            {
                                "slug": "sample-mod",
                                "downloads": 1240,
                                "followers": 18,
                                "updated": "2026-12-18T10:00:00Z",
                            }
                        ]
                    },
                    'W/"mock-mr-v1"',
                    False,
                )
            if source == "hf":
                return (
                    self.settings.pulse_hf_user,
                    {
                        "models": [
                            {
                                "id": f"{self.settings.pulse_hf_user}/sample-model",
                                "downloads": 42,
                                "likes": 3,
                            }
                        ]
                    },
                    'W/"mock-hf-v1"',
                    False,
                )
            return ("manual", None, None, True)

        headers: dict[str, str] = {"User-Agent": "assistant-hub/0.1 (read-only)"}
        if prev_etag:
            headers["If-None-Match"] = prev_etag

        if source == "github":
            user = self.settings.pulse_github_user.strip()
            if self.settings.pulse_github_token:
                headers["Authorization"] = f"Bearer {self.settings.pulse_github_token.get_secret_value()}"
            headers["Accept"] = "application/vnd.github+json"
            url = f"https://api.github.com/users/{quote(user, safe='')}/repos?sort=updated&per_page=30"
            resp = self._request_with_backoff(url, headers=headers)
            if resp.status_code == 304:
                return (user, None, prev_etag, True)
            resp.raise_for_status()
            repos = [
                {
                    "name": r.get("name"),
                    "stars": r.get("stargazers_count", 0),
                    "open_issues": r.get("open_issues_count", 0),
                    "forks": r.get("forks_count", 0),
                    "pushed_at": r.get("pushed_at"),
                }
                for r in resp.json()
            ]
            return (user, {"repos": repos}, resp.headers.get("ETag"), False)

        if source == "modrinth":
            user = self.settings.pulse_modrinth_user.strip()
            url = f"https://api.modrinth.com/v2/user/{quote(user, safe='')}/projects"
            resp = self._request_with_backoff(url, headers=headers)
            if resp.status_code == 304:
                return (user, None, prev_etag, True)
            resp.raise_for_status()
            projects = [
                {
                    "slug": p.get("slug"),
                    "title": p.get("title"),
                    "downloads": p.get("downloads", 0),
                    "followers": p.get("followers", 0),
                    "updated": p.get("updated"),
                }
                for p in resp.json()
            ]
            return (user, {"projects": projects}, resp.headers.get("ETag"), False)

        if source == "hf":
            user = self.settings.pulse_hf_user.strip()
            if self.settings.pulse_hf_token:
                headers["Authorization"] = f"Bearer {self.settings.pulse_hf_token.get_secret_value()}"
            url = f"https://huggingface.co/api/models?author={quote(user, safe='')}&limit=30"
            resp = self._request_with_backoff(url, headers=headers)
            if resp.status_code == 304:
                return (user, None, prev_etag, True)
            resp.raise_for_status()
            models = [
                {
                    "id": m.get("id"),
                    "downloads": m.get("downloads", 0),
                    "likes": m.get("likes", 0),
                    "last_modified": m.get("lastModified"),
                }
                for m in resp.json()
            ]
            return (user, {"models": models}, resp.headers.get("ETag"), False)

        return ("manual", None, None, True)

    def sync(self, *, sources: list[str] | None = None, actor: str = "api") -> dict[str, Any]:
        selected = [s for s in self._validate_sources(sources) if s != "quotas"]
        now_iso = self.db.now_iso()
        results: dict[str, Any] = {}
        errors: list[dict[str, str]] = []

        target_map = {
            "github": self.settings.pulse_github_user,
            "modrinth": self.settings.pulse_modrinth_user,
            "hf": self.settings.pulse_hf_user,
        }

        for source in selected:
            target = target_map[source].strip()
            if not target:
                results[source] = {"status": "not_configured"}
                continue
            prev = self._get_latest_row(source, target)
            prev_etag = prev["etag"] if prev else None
            try:
                target, payload, new_etag, not_modified = self._fetch_source(source, prev_etag)
            except Exception as exc:
                # Preserve last valid cached snapshot when offline / 429 exhausted (no raw str(exc) leak)
                err_code = _safe_error_code(exc)
                errors.append({"source": source, "target": target, "error": err_code})
                results[source] = {
                    "status": "stale_cached" if prev else "error",
                    "has_cached_snapshot": prev is not None,
                    "error": err_code,
                }
                continue

            if not_modified or payload is None:
                results[source] = {"status": "not_modified", "target": target}
                continue

            payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True)
            # Only insert a new snapshot row when payload actually changed (or first fetch)
            if prev is not None and prev["payload_json"] == payload_json:
                if new_etag and new_etag != prev["etag"]:
                    with self.db.transaction() as conn:
                        conn.execute(
                            "UPDATE pulse_snapshots SET etag = ? WHERE id = ?",
                            (new_etag, prev["id"]),
                        )
                results[source] = {"status": "unchanged", "target": target}
            else:
                with self.db.transaction() as conn:
                    conn.execute(
                        """
                        INSERT INTO pulse_snapshots (source, target, payload_json, etag, fetched_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (source, target, payload_json, new_etag, now_iso),
                    )
                results[source] = {"status": "updated", "target": target, "fetched_at": now_iso}

        partial = len(errors) > 0
        self.security.record_audit(
            actor=actor,
            tool="pulse_sync",
            access_level="read-only",
            target=",".join(selected),
            result=f"ok:partial={partial}",
        )
        return {"results": results, "partial": partial, "errors": errors}

    def record_quota(
        self,
        *,
        tool_name: str,
        remaining: float,
        limit_total: float | None = None,
        unit: str = "requests",
        reset_at: str | None = None,
        notes: str = "",
        actor: str = "api",
    ) -> dict[str, Any]:
        target = tool_name.strip().lower()
        if not target:
            raise ValidationHubError("tool_name cannot be empty.")

        payload = {
            "tool_name": target,
            "remaining": remaining,
            "limit_total": limit_total,
            "unit": unit.strip() or "requests",
            "reset_at": reset_at,
            "notes": notes.strip(),
        }
        now_iso = self.db.now_iso()
        with self.db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO pulse_snapshots (source, target, payload_json, etag, fetched_at)
                VALUES ('quotas', ?, ?, NULL, ?)
                """,
                (target, json.dumps(payload, ensure_ascii=False, sort_keys=True), now_iso),
            )
            snap_id = int(cur.lastrowid or 0)

        self.security.record_audit(
            actor=actor,
            tool="pulse_record_quota",
            access_level="write",
            target=f"quota:{target}",
            result=f"ok:remaining={remaining}",
        )
        return {
            "id": snap_id,
            "source": "quotas",
            "target": target,
            "payload": payload,
            "fetched_at": now_iso,
        }

    def get_snapshot(
        self,
        *,
        sources: list[str] | None = None,
        actor: str = "api",
    ) -> dict[str, Any]:
        selected = self._validate_sources(sources)
        placeholders = ",".join("?" for _ in selected)
        with self.db.connection() as conn:
            rows = conn.execute(
                f"""
                SELECT p.id, p.source, p.target, p.payload_json, p.etag, p.fetched_at
                FROM pulse_snapshots p
                INNER JOIN (
                    SELECT source, target, MAX(id) AS max_id
                    FROM pulse_snapshots
                    WHERE source IN ({placeholders})
                    GROUP BY source, target
                ) latest ON p.id = latest.max_id
                ORDER BY p.source, p.target
                """,
                selected,
            ).fetchall()

        snapshots: dict[str, dict[str, Any]] = {}
        last_updated: str | None = None
        for row in rows:
            src = row["source"]
            snapshots.setdefault(src, {})[row["target"]] = {
                "payload": json.loads(row["payload_json"]),
                "etag": row["etag"],
                "fetched_at": row["fetched_at"],
            }
            if last_updated is None or row["fetched_at"] > last_updated:
                last_updated = row["fetched_at"]

        self.security.record_audit(
            actor=actor,
            tool="pulse_get_snapshot",
            access_level="read-only",
            target=",".join(selected),
            result=f"ok:targets={len(rows)}",
        )
        return {"snapshots": snapshots, "last_updated": last_updated}

    def get_diff(
        self,
        *,
        since: str | None = None,
        sources: list[str] | None = None,
        actor: str = "api",
    ) -> dict[str, Any]:
        selected = self._validate_sources(sources)
        placeholders = ",".join("?" for _ in selected)
        with self.db.connection() as conn:
            pairs = conn.execute(
                f"""
                SELECT DISTINCT source, target
                FROM pulse_snapshots
                WHERE source IN ({placeholders})
                ORDER BY source, target
                """,
                selected,
            ).fetchall()

            changes: list[dict[str, Any]] = []
            for pair in pairs:
                source = pair["source"]
                target = pair["target"]
                latest = conn.execute(
                    """
                    SELECT id, payload_json, fetched_at
                    FROM pulse_snapshots
                    WHERE source = ? AND target = ?
                    ORDER BY fetched_at DESC, id DESC
                    LIMIT 1
                    """,
                    (source, target),
                ).fetchone()
                if latest is None:
                    continue

                if since:
                    baseline = conn.execute(
                        """
                        SELECT id, payload_json, fetched_at
                        FROM pulse_snapshots
                        WHERE source = ? AND target = ? AND fetched_at <= ?
                        ORDER BY fetched_at DESC, id DESC
                        LIMIT 1
                        """,
                        (source, target, since),
                    ).fetchone()
                    if baseline is None:
                        # No snapshot at/before `since`; compare with earliest snapshot before latest
                        baseline = conn.execute(
                            """
                            SELECT id, payload_json, fetched_at
                            FROM pulse_snapshots
                            WHERE source = ? AND target = ? AND id < ?
                            ORDER BY id ASC
                            LIMIT 1
                            """,
                            (source, target, latest["id"]),
                        ).fetchone()
                else:
                    baseline = conn.execute(
                        """
                        SELECT id, payload_json, fetched_at
                        FROM pulse_snapshots
                        WHERE source = ? AND target = ? AND id < ?
                        ORDER BY id DESC
                        LIMIT 1
                        """,
                        (source, target, latest["id"]),
                    ).fetchone()

                if baseline is None or baseline["id"] == latest["id"]:
                    continue

                changes.extend(
                    compute_payload_diff(
                        source=source,
                        target=target,
                        prev_payload=json.loads(baseline["payload_json"]),
                        curr_payload=json.loads(latest["payload_json"]),
                    )
                )

        self.security.record_audit(
            actor=actor,
            tool="pulse_get_diff",
            access_level="read-only",
            target=f"{','.join(selected)}:since={since or 'prev'}",
            result=f"ok:changes={len(changes)}",
        )
        return {"changes": changes, "count": len(changes), "since": since}
