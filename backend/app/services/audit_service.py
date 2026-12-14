"""Security audit log persistence, alerting, client IP extraction, and safe error helpers."""
from __future__ import annotations

import json
import logging
from typing import Any

from fastapi import HTTPException, Request

from app.db import get_conn
from app.services.notification_crypto import sanitize_log_value

logger = logging.getLogger("sms.security")


def extract_client_ip(request: Request | None) -> str:
    if request is None:
        return ""
    xff = (request.headers.get("x-forwarded-for") or "").strip()
    if xff:
        return xff.split(",")[0].strip()[:64]
    xri = (request.headers.get("x-real-ip") or "").strip()
    if xri:
        return xri[:64]
    if request.client and request.client.host:
        return str(request.client.host)[:64]
    return ""


async def ensure_audit_table() -> None:
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                CREATE TABLE IF NOT EXISTS security_audit_log (
                    id bigserial PRIMARY KEY,
                    created_at timestamptz NOT NULL DEFAULT now(),
                    event_type varchar(64) NOT NULL,
                    severity varchar(16) NOT NULL DEFAULT 'info',
                    actor_user_id integer,
                    actor_username varchar(64) NOT NULL DEFAULT '',
                    client_ip varchar(64) NOT NULL DEFAULT '',
                    target varchar(128) NOT NULL DEFAULT '',
                    detail text NOT NULL DEFAULT '',
                    meta jsonb NOT NULL DEFAULT '{}'::jsonb
                );
                CREATE INDEX IF NOT EXISTS security_audit_log_created_idx
                    ON security_audit_log (created_at DESC, id DESC);
                CREATE INDEX IF NOT EXISTS security_audit_log_event_idx
                    ON security_audit_log (event_type, created_at DESC);
                """
            )
            await conn.commit()


async def record_security_event(
    event_type: str,
    *,
    severity: str = "info",
    actor_user_id: int | None = None,
    actor_username: str = "",
    client_ip: str = "",
    target: str = "",
    detail: str = "",
    meta: dict[str, Any] | None = None,
    alert_event: str | None = None,
) -> None:
    """Persist a security event into `security_audit_log` and optionally emit a notification alert."""
    safe_ev = sanitize_log_value(event_type, 64)
    safe_sev = severity if severity in ("info", "warn", "critical") else "info"
    safe_actor = sanitize_log_value(actor_username, 64)
    safe_ip = sanitize_log_value(client_ip, 64)
    safe_target = sanitize_log_value(target, 128)
    safe_detail = sanitize_log_value(detail, 500)
    meta_obj = meta if isinstance(meta, dict) else {}

    log_fn = logger.warning if safe_sev in ("warn", "critical") else logger.info
    log_fn(
        "AUDIT [%s/%s] actor=%s ip=%s target=%s detail=%s",
        safe_sev.upper(),
        safe_ev,
        safe_actor or "-",
        safe_ip or "-",
        safe_target or "-",
        safe_detail,
    )

    try:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO security_audit_log (
                        event_type, severity, actor_user_id, actor_username,
                        client_ip, target, detail, meta
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                    """,
                    (
                        safe_ev,
                        safe_sev,
                        actor_user_id,
                        safe_actor,
                        safe_ip,
                        safe_target,
                        safe_detail,
                        json.dumps(meta_obj),
                    ),
                )
                await conn.commit()
    except Exception as exc:
        logger.debug("Could not persist security_audit_log row: %s", exc)

    if alert_event:
        try:
            from app.services.notification_service import notification_service

            await notification_service.emit_event(
                alert_event,
                phone_id="",
                sim_label="Security",
                payload={
                    "status": safe_sev.upper(),
                    "sender": safe_actor or "system",
                    "text": f"[{safe_ev}] {safe_detail} (actor={safe_actor or '-'}, ip={safe_ip or '-'}, target={safe_target or '-'})",
                },
            )
        except Exception as exc:
            logger.debug("Could not emit security alert notification '%s': %s", alert_event, exc)


async def list_security_events(limit: int = 100) -> list[dict[str, Any]]:
    capped = max(1, min(500, int(limit)))
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT id, created_at, event_type, severity, actor_user_id,
                       actor_username, client_ip, target, detail, meta
                FROM security_audit_log
                ORDER BY created_at DESC, id DESC
                LIMIT %s
                """,
                (capped,),
            )
            rows = await cur.fetchall()
    out: list[dict[str, Any]] = []
    for r in rows:
        item = dict(r)
        if item.get("created_at") is not None:
            item["created_at"] = item["created_at"].isoformat()
        out.append(item)
    return out


def raise_safe_http_error(
    exc: Exception,
    public_message: str,
    *,
    status_code: int = 500,
    log: logging.Logger | None = None,
) -> None:
    """Log the internal exception server-side and raise a sanitized HTTPException to the client."""
    safe_pub = str(public_message or "").replace("\r", "").replace("\n", "")[:300]
    safe_exc = sanitize_log_value(exc, 300).replace("\r", "").replace("\n", "")
    (log or logger).warning("%s: %s", safe_pub, safe_exc)
    raise HTTPException(status_code=status_code, detail=public_message) from exc
