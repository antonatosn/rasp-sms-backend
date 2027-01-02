"""Notification channel registry, async event dispatcher, retry worker, and OAuth2 flow manager."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import secrets as py_secrets
from typing import Any

from app.db import get_conn
from app.services.sms_crypto import decrypt_sms_text_safe, encrypt_sms_text
from app.services.notification_crypto import (
    CHANNEL_TYPES,
    EMAIL_CHANNEL_TYPES,
    SECRET_FIELD_KEYS,
    SUPPORTED_FORWARDING_SERVICES,
    VALID_EVENT_IDS,
    WEBHOOK_PRESETS,
    decrypt_secrets,
    encrypt_secrets,
    evaluate_channel_readiness,
    matches_channel_filters,
    provider_short_label,
    redact_channel_row,
    sanitize_log_value,
    validate_external_url,
)
from app.services.notification_providers import (
    DeliveryResult,
    NotificationEvent,
    build_gmail_authorize_url,
    build_outlook_authorize_url,
    deliver_to_provider,
    exchange_gmail_code,
    exchange_outlook_code,
    send_email_gmail,
    send_email_outlook,
    send_email_smtp,
)

logger = logging.getLogger("sms.notifications")

# Exponential backoff delays (seconds) between retry attempts: 15s, 60s, 300s, 900s
RETRY_BACKOFF_SECONDS: tuple[int, ...] = (15, 60, 300, 900)
RETRY_POLL_INTERVAL_SECONDS = 10.0
OAUTH_STATE_TTL_MINUTES = 10
DELIVERY_RETENTION_DAYS = 30
_INTERNAL_EVENT_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {"_email_recipients_override", "_email_sender_override"}
)


def _serialize_event_payload_for_storage(event: NotificationEvent) -> str:
    """Serialize NotificationEvent for DB storage, encrypting SMS text & sender when SMS_ENCRYPTION_KEY is set (U9)."""
    stored_payload = dict(event.payload or {})
    for field in ("text", "sender", "_email_sender_override"):
        val = stored_payload.get(field)
        if isinstance(val, str) and val:
            stored_payload[field] = encrypt_sms_text(val, table="notification_delivery")
    recips = stored_payload.get("_email_recipients_override")
    if isinstance(recips, list) and recips:
        stored_payload["_email_recipients_override"] = [
            encrypt_sms_text(str(r), table="notification_delivery") for r in recips if str(r).strip()
        ]
    return json.dumps(
        {
            "event_type": event.event_type,
            "phone_id": event.phone_id,
            "sim_label": event.sim_label,
            "timestamp": event.timestamp,
            "payload": stored_payload,
        },
        default=str,
    )


def _deserialize_stored_event(
    blob: Any,
    *,
    fallback_event_type: str,
    fallback_phone_id: str | None,
) -> NotificationEvent:
    """Deserialize stored notification_delivery.event_payload, transparently decrypting SMS text & sender (U9)."""
    if isinstance(blob, str):
        blob = json.loads(blob)
    blob = blob if isinstance(blob, dict) else {}
    payload = dict(blob.get("payload") or {})
    for field in ("text", "sender", "_email_sender_override"):
        val = payload.get(field)
        if isinstance(val, str) and val:
            payload[field] = decrypt_sms_text_safe(val, table="notification_delivery")
    recips = payload.get("_email_recipients_override")
    if isinstance(recips, list) and recips:
        payload["_email_recipients_override"] = [
            decrypt_sms_text_safe(str(r), table="notification_delivery") for r in recips if str(r).strip()
        ]
    return NotificationEvent(
        event_type=str(blob.get("event_type") or fallback_event_type),
        phone_id=blob.get("phone_id") or fallback_phone_id,
        sim_label=str(blob.get("sim_label") or ""),
        payload=payload,
        timestamp=str(blob.get("timestamp") or datetime.now(timezone.utc).isoformat()),
    )


def _hash_oauth_state(raw_state: str) -> str:
    return hashlib.sha256(raw_state.encode("utf-8")).hexdigest()


def _summarize_delivery_error(channel_type: str, result: DeliveryResult, delivery_id: int) -> str | None:
    """Return a short PII-free error summary safe for notification_channel.last_error and logs (W2)."""
    if result.ok:
        return None
    if result.http_status is not None:
        return f"{channel_type} delivery failed (HTTP {result.http_status})"
    return f"{channel_type} delivery failed (see encrypted delivery #{delivery_id})"


def validate_channel_payload(
    channel_type: str,
    config: dict[str, Any],
    events: list[str],
    is_default_email: bool,
) -> tuple[dict[str, Any], list[str], bool]:
    """Validate and normalize channel config, events, and default-email flag."""
    if channel_type not in CHANNEL_TYPES:
        raise ValueError(f"Unsupported channel_type '{channel_type}'")

    clean_events = [e.strip() for e in (events or []) if e and e.strip()]
    if not clean_events:
        clean_events = ["sms.received"]
    invalid_ev = [e for e in clean_events if e not in VALID_EVENT_IDS]
    if invalid_ev:
        raise ValueError(f"Unsupported event types: {', '.join(invalid_ev)}")

    cfg = dict(config or {})
    # Strip any accidentally supplied secret keys from non-secret config
    for sk in SECRET_FIELD_KEYS.get(channel_type, ()):
        cfg.pop(sk, None)

    if channel_type == "webhook":
        allow_private = bool(cfg.get("allow_private_networks", True))
        cfg["url"] = validate_external_url(str(cfg.get("url") or ""), allow_private=allow_private)
        preset = str(cfg.get("preset") or "generic").strip().lower()
        if preset not in WEBHOOK_PRESETS:
            raise ValueError(f"Webhook preset must be one of: {', '.join(WEBHOOK_PRESETS)}")
        cfg["preset"] = preset
        method = str(cfg.get("method") or "POST").strip().upper()
        if method not in ("POST", "PUT"):
            raise ValueError("Webhook HTTP method must be POST or PUT")
        cfg["method"] = method
        cfg["max_attempts"] = max(1, min(6, int(cfg.get("max_attempts") or 3)))
    elif channel_type == "email_smtp":
        host = str(cfg.get("smtp_host") or "").strip()
        if not host:
            raise ValueError("SMTP host is required")
        cfg["smtp_host"] = host
        cfg["smtp_port"] = max(1, min(65535, int(cfg.get("smtp_port") or 587)))
        sec = str(cfg.get("security") or "starttls").strip().lower()
        if sec not in ("starttls", "ssl", "none"):
            raise ValueError("SMTP security must be starttls, ssl, or none")
        cfg["security"] = sec
        cfg["max_attempts"] = max(1, min(6, int(cfg.get("max_attempts") or 3)))
    elif channel_type == "email_gmail":
        if not str(cfg.get("client_id") or "").strip():
            raise ValueError("Gmail client_id is required")
        cfg["client_id"] = str(cfg["client_id"]).strip()
        cfg["max_attempts"] = max(1, min(6, int(cfg.get("max_attempts") or 3)))
    elif channel_type == "email_outlook":
        if not str(cfg.get("client_id") or "").strip():
            raise ValueError("Outlook client_id is required")
        cfg["client_id"] = str(cfg["client_id"]).strip()
        auth_mode = str(cfg.get("auth_mode") or "client_credentials").strip().lower()
        if auth_mode not in ("client_credentials", "oauth_delegated"):
            raise ValueError("Outlook auth_mode must be client_credentials or oauth_delegated")
        cfg["auth_mode"] = auth_mode
        cfg["tenant_id"] = str(cfg.get("tenant_id") or "common").strip() or "common"
        cfg["max_attempts"] = max(1, min(6, int(cfg.get("max_attempts") or 3)))
    elif channel_type == "telegram":
        if not str(cfg.get("chat_id") or "").strip():
            raise ValueError("Telegram chat_id is required")
        cfg["chat_id"] = str(cfg["chat_id"]).strip()
        cfg["max_attempts"] = max(1, min(6, int(cfg.get("max_attempts") or 3)))
    elif channel_type == "jira":
        allow_private = bool(cfg.get("allow_private_networks", True))
        cfg["base_url"] = validate_external_url(
            str(cfg.get("base_url") or ""), allow_private=allow_private
        ).rstrip("/")
        deployment = str(cfg.get("deployment") or "cloud").strip().lower()
        if deployment not in ("cloud", "server"):
            raise ValueError("Jira deployment must be cloud or server")
        cfg["deployment"] = deployment
        mode = str(cfg.get("mode") or "create_issue").strip().lower()
        if mode not in ("create_issue", "add_comment"):
            raise ValueError("Jira mode must be create_issue or add_comment")
        cfg["mode"] = mode
        if mode == "create_issue" and not str(cfg.get("project_key") or "").strip():
            raise ValueError("Jira project_key is required when mode is create_issue")
        if mode == "add_comment" and not str(cfg.get("issue_key") or "").strip():
            raise ValueError("Jira issue_key is required when mode is add_comment")
        cfg["max_attempts"] = max(1, min(6, int(cfg.get("max_attempts") or 3)))

    default_flag = bool(is_default_email) if channel_type in EMAIL_CHANNEL_TYPES else False
    return cfg, clean_events, default_flag


class NotificationService:
    def __init__(self) -> None:
        self._retry_task: asyncio.Task[None] | None = None
        self._stop_event: asyncio.Event | None = None
        self._inflight: set[asyncio.Task[Any]] = set()

    async def ensure_notification_tables(self) -> None:
        """Idempotently create notification tables so upgrades never require manual DDL."""
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS app_kv_secret (
                        key_name varchar(64) PRIMARY KEY,
                        key_value text NOT NULL,
                        created_at timestamptz NOT NULL DEFAULT now()
                    );

                    CREATE TABLE IF NOT EXISTS notification_channel (
                        id serial PRIMARY KEY,
                        name varchar(120) NOT NULL,
                        channel_type varchar(32) NOT NULL CHECK (
                            channel_type IN ('webhook', 'email_smtp', 'email_gmail', 'email_outlook', 'telegram', 'jira')
                        ),
                        enabled boolean NOT NULL DEFAULT true,
                        is_default_email boolean NOT NULL DEFAULT false,
                        events text[] NOT NULL DEFAULT ARRAY['sms.received']::text[],
                        sim_filter text[] NOT NULL DEFAULT '{}'::text[],
                        sender_filter varchar(256) NOT NULL DEFAULT '',
                        keyword_filter varchar(256) NOT NULL DEFAULT '',
                        config jsonb NOT NULL DEFAULT '{}'::jsonb,
                        secret_config_enc text NOT NULL DEFAULT '',
                        last_status varchar(32) NOT NULL DEFAULT '',
                        last_error text NULL,
                        last_sent_at timestamptz NULL,
                        created_by integer NULL REFERENCES app_user(id) ON DELETE SET NULL,
                        created_at timestamptz NOT NULL DEFAULT now(),
                        updated_at timestamptz NOT NULL DEFAULT now()
                    );
                    CREATE INDEX IF NOT EXISTS notification_channel_enabled_idx
                        ON notification_channel (enabled, channel_type);

                    CREATE TABLE IF NOT EXISTS notification_delivery (
                        id bigserial PRIMARY KEY,
                        channel_id integer NOT NULL REFERENCES notification_channel(id) ON DELETE CASCADE,
                        event_type varchar(64) NOT NULL,
                        phone_id varchar(32) NULL,
                        status varchar(24) NOT NULL DEFAULT 'pending' CHECK (
                            status IN ('pending', 'retrying', 'sent', 'failed')
                        ),
                        attempts integer NOT NULL DEFAULT 0,
                        max_attempts integer NOT NULL DEFAULT 3,
                        http_status integer NULL,
                        error_message text NULL,
                        response_snippet text NULL,
                        event_payload jsonb NOT NULL DEFAULT '{}'::jsonb,
                        next_retry_at timestamptz NULL,
                        created_at timestamptz NOT NULL DEFAULT now(),
                        sent_at timestamptz NULL
                    );
                    CREATE INDEX IF NOT EXISTS notification_delivery_channel_idx
                        ON notification_delivery (channel_id, created_at DESC);
                    CREATE INDEX IF NOT EXISTS notification_delivery_retry_idx
                        ON notification_delivery (status, next_retry_at)
                        WHERE status IN ('pending', 'retrying');
                    CREATE INDEX IF NOT EXISTS notification_delivery_created_idx
                        ON notification_delivery (created_at DESC);

                    CREATE TABLE IF NOT EXISTS notification_oauth_state (
                        state_token char(64) PRIMARY KEY,
                        provider varchar(32) NOT NULL CHECK (provider IN ('gmail', 'outlook')),
                        channel_id integer NOT NULL REFERENCES notification_channel(id) ON DELETE CASCADE,
                        user_id integer NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
                        redirect_uri text NOT NULL,
                        created_at timestamptz NOT NULL DEFAULT now(),
                        expires_at timestamptz NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS notification_oauth_state_exp_idx
                        ON notification_oauth_state (expires_at);

                    ALTER TABLE sim ADD COLUMN IF NOT EXISTS forward_channel_ids integer[] NULL;
                    """
                )
                await conn.commit()

    async def start(self) -> None:
        self._stop_event = asyncio.Event()
        if self._retry_task is None or self._retry_task.done():
            self._retry_task = asyncio.create_task(self._retry_loop())

    async def stop(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()
        if self._retry_task:
            self._retry_task.cancel()
            try:
                await self._retry_task
            except asyncio.CancelledError:
                pass
            self._retry_task = None
        for task in list(self._inflight):
            task.cancel()
        if self._inflight:
            await asyncio.gather(*list(self._inflight), return_exceptions=True)
            self._inflight.clear()

    def _spawn(self, coro: Any) -> asyncio.Task[Any]:
        task = asyncio.create_task(coro)
        self._inflight.add(task)
        task.add_done_callback(self._inflight.discard)
        return task

    async def _retry_loop(self) -> None:
        stop_ev = self._stop_event or asyncio.Event()
        prune_ticks = 0
        while not stop_ev.is_set():
            try:
                await self.process_due_retries()
                prune_ticks += 1
                if prune_ticks >= 360:  # ~hourly
                    prune_ticks = 0
                    await self.prune_expired_states_and_logs()
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("Notification retry worker error: %s", sanitize_log_value(exc))
            try:
                await asyncio.wait_for(stop_ev.wait(), timeout=RETRY_POLL_INTERVAL_SECONDS)
            except asyncio.TimeoutError:
                pass

    async def prune_expired_states_and_logs(self, older_than_days: int = DELIVERY_RETENTION_DAYS) -> int:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute("DELETE FROM notification_oauth_state WHERE expires_at < now()")
                await cur.execute(
                    "DELETE FROM esp32_sim_archive WHERE archived_at < now() - INTERVAL '90 days'"
                )
                await cur.execute(
                    "DELETE FROM notification_delivery WHERE created_at < now() - (%s * INTERVAL '1 day')",
                    (max(1, int(older_than_days)),),
                )
                deleted = cur.rowcount or 0
                await conn.commit()
                return deleted

    # ------------------------------------------------------------------
    # Channel CRUD
    # ------------------------------------------------------------------

    async def list_channels(self) -> list[dict[str, Any]]:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT * FROM notification_channel ORDER BY enabled DESC, id ASC"
                )
                rows = await cur.fetchall()
        return [await redact_channel_row(dict(r)) for r in rows]

    async def list_forwarding_services(
        self,
        *,
        is_admin: bool,
        allowed_sims: list[str] | None = None,
    ) -> dict[str, Any]:
        """
        Return a safe, non-sensitive summary of all supported forwarding services and configured channels
        for any authenticated user (no webhook URLs, chat IDs, email addresses, or secrets exposed).
        """
        channels = await self.list_channels()
        allowed_set = set(allowed_sims or [])
        safe_channels: list[dict[str, Any]] = []
        has_ready_channel = False
        has_ready_email = False

        for ch in channels:
            ctype = str(ch["channel_type"])
            cfg = ch.get("config") if isinstance(ch.get("config"), dict) else {}
            raw_sims = [s.strip() for s in (ch.get("sim_filter") or []) if s and s.strip()]
            applies_to_all = len(raw_sims) == 0
            visible_sims = raw_sims if is_admin else [s for s in raw_sims if s in allowed_set]
            # Hide admin channels strictly scoped to SIMs this non-admin user cannot access
            if not is_admin and not applies_to_all and not visible_sims:
                continue

            events = list(ch.get("events") or [])
            handles_sms_received = "*" in events or "sms.received" in events
            is_email = ctype in EMAIL_CHANNEL_TYPES
            ready = bool(ch.get("ready"))
            preset: str | None = None
            if ctype == "webhook":
                preset = str(cfg.get("preset") or "generic").strip().lower()
            elif ctype == "jira":
                preset = str(cfg.get("deployment") or "cloud").strip().lower()

            if ready and handles_sms_received:
                has_ready_channel = True
                if is_email:
                    has_ready_email = True

            safe_channels.append(
                {
                    "id": int(ch["id"]),
                    "name": str(ch["name"]),
                    "channel_type": ctype,
                    "provider_label": str(ch.get("provider_label") or provider_short_label(ctype, cfg)),
                    "preset": preset,
                    "is_email": is_email,
                    "is_default_email": bool(ch.get("is_default_email", False)),
                    "enabled": bool(ch.get("enabled")),
                    "configured": bool(ch.get("configured")),
                    "ready": ready,
                    "config_issue": ch.get("config_issue"),
                    "has_default_recipients": bool(ch.get("has_default_recipients", False)),
                    "handles_sms_received": handles_sms_received,
                    "applies_to_all_sims": applies_to_all,
                    "sim_filter": visible_sims,
                }
            )

        return {
            "supported_services": [dict(s) for s in SUPPORTED_FORWARDING_SERVICES],
            "channels": safe_channels,
            "has_ready_channel": has_ready_channel,
            "has_ready_email": has_ready_email,
        }

    async def get_channel(self, channel_id: int) -> dict[str, Any] | None:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT * FROM notification_channel WHERE id = %s",
                    (channel_id,),
                )
                row = await cur.fetchone()
        return await redact_channel_row(dict(row)) if row else None

    async def create_channel(
        self,
        *,
        name: str,
        channel_type: str,
        enabled: bool,
        is_default_email: bool,
        events: list[str],
        sim_filter: list[str],
        sender_filter: str,
        keyword_filter: str,
        config: dict[str, Any],
        secrets: dict[str, Any],
        created_by: int | None,
    ) -> dict[str, Any]:
        clean_name = (name or "").strip()
        if not clean_name:
            raise ValueError("Channel name is required")

        cfg, clean_events, default_flag = validate_channel_payload(
            channel_type, config, events, is_default_email
        )
        allowed_secret_keys = set(SECRET_FIELD_KEYS.get(channel_type, ()))
        filtered_secrets = {k: v for k, v in (secrets or {}).items() if k in allowed_secret_keys}
        enc = await encrypt_secrets(filtered_secrets)
        clean_sims = [s.strip() for s in (sim_filter or []) if s and s.strip()]

        async with get_conn() as conn:
            async with conn.cursor() as cur:
                if default_flag:
                    await cur.execute(
                        "UPDATE notification_channel SET is_default_email = false WHERE is_default_email = true"
                    )
                await cur.execute(
                    """
                    INSERT INTO notification_channel (
                        name, channel_type, enabled, is_default_email,
                        events, sim_filter, sender_filter, keyword_filter,
                        config, secret_config_enc, created_by
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                    RETURNING *
                    """,
                    (
                        clean_name[:120],
                        channel_type,
                        bool(enabled),
                        default_flag,
                        clean_events,
                        clean_sims,
                        (sender_filter or "").strip()[:256],
                        (keyword_filter or "").strip()[:256],
                        json.dumps(cfg),
                        enc,
                        created_by,
                    ),
                )
                row = await cur.fetchone()
                await conn.commit()
        return await redact_channel_row(dict(row))

    async def update_channel(
        self,
        channel_id: int,
        *,
        name: str | None = None,
        enabled: bool | None = None,
        is_default_email: bool | None = None,
        events: list[str] | None = None,
        sim_filter: list[str] | None = None,
        sender_filter: str | None = None,
        keyword_filter: str | None = None,
        config: dict[str, Any] | None = None,
        secrets: dict[str, Any] | None = None,
        clear_secrets: list[str] | None = None,
    ) -> dict[str, Any] | None:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT * FROM notification_channel WHERE id = %s",
                    (channel_id,),
                )
                existing = await cur.fetchone()
                if not existing:
                    return None
                existing = dict(existing)

                channel_type = str(existing["channel_type"])
                new_name = existing["name"] if name is None else name.strip()
                if not new_name:
                    raise ValueError("Channel name cannot be empty")
                new_enabled = existing["enabled"] if enabled is None else bool(enabled)
                raw_cfg = existing["config"] if config is None else config
                if isinstance(raw_cfg, str):
                    raw_cfg = json.loads(raw_cfg)
                raw_events = existing["events"] if events is None else events
                raw_default = (
                    existing["is_default_email"]
                    if is_default_email is None
                    else bool(is_default_email)
                )

                cfg, clean_events, default_flag = validate_channel_payload(
                    channel_type, raw_cfg, list(raw_events), raw_default
                )

                # Merge existing encrypted secrets with newly supplied values / explicit clears
                current_secrets = (
                    await decrypt_secrets(existing.get("secret_config_enc"))
                    if existing.get("secret_config_enc")
                    else {}
                )
                allowed_keys = set(SECRET_FIELD_KEYS.get(channel_type, ()))
                for ck in clear_secrets or []:
                    current_secrets.pop(ck, None)
                if secrets:
                    for k, v in secrets.items():
                        if k not in allowed_keys:
                            continue
                        if isinstance(v, str):
                            if v.strip():
                                current_secrets[k] = v.strip()
                        elif isinstance(v, dict):
                            if v:
                                current_secrets[k] = v
                enc = await encrypt_secrets(current_secrets)

                new_sims = (
                    list(existing["sim_filter"] or [])
                    if sim_filter is None
                    else [s.strip() for s in sim_filter if s and s.strip()]
                )
                new_sender = (
                    existing["sender_filter"]
                    if sender_filter is None
                    else sender_filter.strip()[:256]
                )
                new_keyword = (
                    existing["keyword_filter"]
                    if keyword_filter is None
                    else keyword_filter.strip()[:256]
                )

                if default_flag:
                    await cur.execute(
                        "UPDATE notification_channel SET is_default_email = false WHERE id <> %s AND is_default_email = true",
                        (channel_id,),
                    )

                await cur.execute(
                    """
                    UPDATE notification_channel
                    SET name = %s,
                        enabled = %s,
                        is_default_email = %s,
                        events = %s,
                        sim_filter = %s,
                        sender_filter = %s,
                        keyword_filter = %s,
                        config = %s::jsonb,
                        secret_config_enc = %s,
                        updated_at = now()
                    WHERE id = %s
                    RETURNING *
                    """,
                    (
                        new_name[:120],
                        new_enabled,
                        default_flag,
                        clean_events,
                        new_sims,
                        new_sender,
                        new_keyword,
                        json.dumps(cfg),
                        enc,
                        channel_id,
                    ),
                )
                updated = await cur.fetchone()
                await conn.commit()
        return await redact_channel_row(dict(updated))

    async def delete_channel(self, channel_id: int) -> bool:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "DELETE FROM notification_channel WHERE id = %s RETURNING id",
                    (channel_id,),
                )
                deleted = await cur.fetchone()
                await conn.commit()
        return deleted is not None

    # ------------------------------------------------------------------
    # OAuth2 Connect Flow (Gmail & Outlook)
    # ------------------------------------------------------------------

    async def start_oauth_flow(
        self,
        channel_id: int,
        user_id: int,
        redirect_uri: str,
    ) -> dict[str, str]:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT * FROM notification_channel WHERE id = %s",
                    (channel_id,),
                )
                row = await cur.fetchone()
                if not row:
                    raise ValueError("Notification channel not found")
                row = dict(row)
                ctype = row["channel_type"]
                if ctype not in ("email_gmail", "email_outlook"):
                    raise ValueError("OAuth2 connect is only supported for Gmail and Outlook channels")

                cfg = row["config"] if isinstance(row["config"], dict) else json.loads(row["config"] or "{}")
                client_id = str(cfg.get("client_id") or "").strip()
                if not client_id:
                    raise ValueError("Save client_id on this channel before connecting OAuth2")

                secrets_dict = await decrypt_secrets(row.get("secret_config_enc"))
                if not str(secrets_dict.get("client_secret") or "").strip():
                    raise ValueError("Save client_secret on this channel before connecting OAuth2")

                provider = "gmail" if ctype == "email_gmail" else "outlook"
                raw_state = py_secrets.token_urlsafe(32)
                state_hash = _hash_oauth_state(raw_state)
                expires_at = datetime.now(timezone.utc) + timedelta(minutes=OAUTH_STATE_TTL_MINUTES)

                await cur.execute(
                    """
                    INSERT INTO notification_oauth_state (state_token, provider, channel_id, user_id, redirect_uri, expires_at)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (state_hash, provider, channel_id, user_id, redirect_uri, expires_at),
                )
                await conn.commit()

        if provider == "gmail":
            auth_url = build_gmail_authorize_url(client_id, redirect_uri, raw_state)
        else:
            tenant_id = str(cfg.get("tenant_id") or "common").strip()
            auth_url = build_outlook_authorize_url(tenant_id, client_id, redirect_uri, raw_state)

        return {
            "provider": provider,
            "authorize_url": auth_url,
            "redirect_uri": redirect_uri,
        }

    async def complete_oauth_callback(
        self,
        provider: str,
        raw_state: str,
        code: str,
    ) -> dict[str, Any]:
        if provider not in ("gmail", "outlook"):
            raise ValueError("Unsupported OAuth provider")
        if not raw_state or not code:
            raise ValueError("Missing OAuth state or authorization code")

        state_hash = _hash_oauth_state(raw_state)
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    DELETE FROM notification_oauth_state
                    WHERE state_token = %s AND provider = %s AND expires_at > now()
                    RETURNING channel_id, redirect_uri
                    """,
                    (state_hash, provider),
                )
                st_row = await cur.fetchone()
                await conn.commit()
                if not st_row:
                    raise ValueError("OAuth state token is invalid or expired. Please try connecting again.")

                channel_id = int(st_row["channel_id"])
                redirect_uri = str(st_row["redirect_uri"])

                await cur.execute(
                    "SELECT * FROM notification_channel WHERE id = %s",
                    (channel_id,),
                )
                ch_row = await cur.fetchone()
                if not ch_row:
                    raise ValueError("Associated notification channel no longer exists")
                ch_row = dict(ch_row)

        cfg = ch_row["config"] if isinstance(ch_row["config"], dict) else json.loads(ch_row["config"] or "{}")
        secrets_dict = await decrypt_secrets(ch_row.get("secret_config_enc"))
        client_id = str(cfg.get("client_id") or "").strip()
        client_secret = str(secrets_dict.get("client_secret") or "").strip()

        if provider == "gmail":
            token_data = await exchange_gmail_code(client_id, client_secret, code, redirect_uri)
        else:
            tenant_id = str(cfg.get("tenant_id") or "common").strip()
            token_data = await exchange_outlook_code(tenant_id, client_id, client_secret, code, redirect_uri)
            cfg["auth_mode"] = "oauth_delegated"

        secrets_dict["refresh_token"] = str(token_data["refresh_token"]).strip()
        enc = await encrypt_secrets(secrets_dict)

        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    UPDATE notification_channel
                    SET config = %s::jsonb,
                        secret_config_enc = %s,
                        updated_at = now()
                    WHERE id = %s
                    """,
                    (json.dumps(cfg), enc, channel_id),
                )
                await conn.commit()

        logger.info("OAuth2 connected for %s channel #%s", provider, channel_id)
        return {"ok": True, "provider": provider, "channel_id": channel_id, "channel_name": ch_row["name"]}

    # ------------------------------------------------------------------
    # Default Email Channel Bridge (replaces localhost:25 for per-SIM forwarding)
    # ------------------------------------------------------------------

    async def send_via_default_email(
        self,
        *,
        sender: str | None,
        recipients: list[str],
        subject: str,
        body: str,
    ) -> bool:
        """
        If an enabled email_* channel is marked is_default_email=true, send through it.
        Returns True if handled, False if caller should fall back to legacy local SMTP.
        """
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT * FROM notification_channel
                    WHERE enabled = true
                      AND is_default_email = true
                      AND channel_type IN ('email_smtp', 'email_gmail', 'email_outlook')
                    ORDER BY id ASC
                    LIMIT 1
                    """
                )
                row = await cur.fetchone()
        if not row:
            return False

        row = dict(row)
        cfg = row["config"] if isinstance(row["config"], dict) else json.loads(row["config"] or "{}")
        secrets_dict = await decrypt_secrets(row.get("secret_config_enc"))
        ctype = row["channel_type"]

        if ctype == "email_smtp":
            res = await send_email_smtp(
                cfg,
                secrets_dict,
                sender_override=sender or cfg.get("from_addr"),
                recipients_override=recipients,
                subject=subject,
                body=body,
            )
        elif ctype == "email_gmail":
            res = await send_email_gmail(
                cfg,
                secrets_dict,
                channel_id=row["id"],
                sender_override=sender or cfg.get("from_addr"),
                recipients_override=recipients,
                subject=subject,
                body=body,
            )
        elif ctype == "email_outlook":
            res = await send_email_outlook(
                cfg,
                secrets_dict,
                channel_id=row["id"],
                recipients_override=recipients,
                subject=subject,
                body=body,
            )
        else:
            return False

        if not res.ok:
            raise RuntimeError(res.error_message or f"Default email channel #{row['id']} failed")
        return True

    # ------------------------------------------------------------------
    # Event Emission & Delivery Engine
    # ------------------------------------------------------------------

    async def _lookup_sim_label(self, phone_id: str | None) -> str:
        if not phone_id:
            return ""
        try:
            async with get_conn() as conn:
                async with conn.cursor() as cur:
                    await cur.execute("SELECT label FROM sim WHERE phone_id = %s", (phone_id,))
                    row = await cur.fetchone()
                    if row and row.get("label"):
                        return str(row["label"])
        except Exception:
            pass
        return phone_id

    async def _is_channel_row_configured(self, ch: dict[str, Any]) -> bool:
        cfg = ch["config"] if isinstance(ch["config"], dict) else json.loads(ch["config"] or "{}")
        enc = ch.get("secret_config_enc") or ""
        secret_keys: list[str] = []
        secret_error: str | None = None
        if enc:
            try:
                dec = await decrypt_secrets(enc)
                secret_keys = [k for k, v in dec.items() if v]
            except ValueError as exc:
                secret_error = str(exc)
        configured, _ = evaluate_channel_readiness(str(ch["channel_type"]), cfg, secret_keys, secret_error)
        return configured

    async def _dispatch_event_internal(
        self,
        event_type: str,
        *,
        phone_id: str | None = None,
        sim_label: str | None = None,
        payload: dict[str, Any] | None = None,
        wait: bool = False,
        channel_ids: list[int] | None = None,
        email_recipients_override: list[str] | None = None,
        email_sender_override: str | None = None,
        raise_on_error: bool = False,
    ) -> tuple[int, bool]:
        """Internal fan-out returning (dispatched_count, email_channel_dispatched)."""
        if event_type not in VALID_EVENT_IDS or event_type == "*":
            return 0, False
        if channel_ids is not None and len(channel_ids) == 0:
            return 0, False

        resolved_label = sim_label if sim_label is not None else await self._lookup_sim_label(phone_id)
        event_payload = dict(payload or {})
        clean_recips = [r.strip() for r in (email_recipients_override or []) if r and r.strip()]
        clean_sender = (email_sender_override or "").strip()
        if clean_recips:
            event_payload["_email_recipients_override"] = clean_recips
        if clean_sender:
            event_payload["_email_sender_override"] = clean_sender

        event = NotificationEvent(
            event_type=event_type,
            phone_id=phone_id,
            sim_label=resolved_label,
            payload=event_payload,
        )
        ctx = event.to_context()

        try:
            async with get_conn() as conn:
                async with conn.cursor() as cur:
                    await cur.execute("SELECT * FROM notification_channel WHERE enabled = true ORDER BY id ASC")
                    channels = [dict(r) for r in await cur.fetchall()]
        except AssertionError:
            # DB pool not initialized (e.g. isolated unit test)
            return 0, False
        except Exception as exc:
            if raise_on_error:
                raise
            logger.debug("Skipping notification emit for %s (DB unavailable): %s", event_type, sanitize_log_value(exc))
            return 0, False

        allowed_id_set = {int(cid) for cid in channel_ids} if channel_ids is not None else None
        matched: list[dict[str, Any]] = []
        for ch in channels:
            if allowed_id_set is not None and int(ch["id"]) not in allowed_id_set:
                continue
            if not matches_channel_filters(ch, event_type, phone_id, ctx):
                continue
            if not await self._is_channel_row_configured(ch):
                continue
            matched.append(ch)
        if not matched:
            return 0, False

        delivery_jobs: list[tuple[int, dict[str, Any]]] = []
        event_blob = _serialize_event_payload_for_storage(event)
        email_dispatched = any(str(ch["channel_type"]) in EMAIL_CHANNEL_TYPES for ch in matched)

        async with get_conn() as conn:
            async with conn.cursor() as cur:
                for ch in matched:
                    cfg = ch["config"] if isinstance(ch["config"], dict) else json.loads(ch["config"] or "{}")
                    max_attempts = max(1, min(6, int(cfg.get("max_attempts") or 3)))
                    await cur.execute(
                        """
                        INSERT INTO notification_delivery (
                            channel_id, event_type, phone_id, status, attempts, max_attempts, event_payload
                        )
                        VALUES (%s, %s, %s, 'pending', 0, %s, %s::jsonb)
                        RETURNING id
                        """,
                        (ch["id"], event_type, phone_id, max_attempts, event_blob),
                    )
                    drow = await cur.fetchone()
                    delivery_jobs.append((int(drow["id"]), ch))
                await conn.commit()

        tasks = [self._spawn(self._attempt_delivery(did, ch, event)) for did, ch in delivery_jobs]
        if wait and tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        return len(delivery_jobs), email_dispatched

    async def emit_event(
        self,
        event_type: str,
        *,
        phone_id: str | None = None,
        sim_label: str | None = None,
        payload: dict[str, Any] | None = None,
        wait: bool = False,
        channel_ids: list[int] | None = None,
        email_recipients_override: list[str] | None = None,
        email_sender_override: str | None = None,
    ) -> int:
        """Fan out an event to all enabled matching notification channels."""
        count, _ = await self._dispatch_event_internal(
            event_type,
            phone_id=phone_id,
            sim_label=sim_label,
            payload=payload,
            wait=wait,
            channel_ids=channel_ids,
            email_recipients_override=email_recipients_override,
            email_sender_override=email_sender_override,
        )
        return count

    async def emit_sms_received(
        self,
        *,
        phone_id: str,
        sim_label: str | None = None,
        payload: dict[str, Any] | None = None,
        channel_ids: list[int] | None = None,
        email_recipients_override: list[str] | None = None,
        email_sender_override: str | None = None,
        wait: bool = False,
        raise_on_error: bool = True,
    ) -> tuple[int, bool]:
        """Fan out sms.received for a SIM and return (dispatched_count, email_channel_dispatched)."""
        return await self._dispatch_event_internal(
            "sms.received",
            phone_id=phone_id,
            sim_label=sim_label,
            payload=payload,
            wait=wait,
            channel_ids=channel_ids,
            email_recipients_override=email_recipients_override,
            email_sender_override=email_sender_override,
            raise_on_error=raise_on_error,
        )

    def fire_event(
        self,
        event_type: str,
        *,
        phone_id: str | None = None,
        sim_label: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> None:
        """Non-blocking helper safe to call from event handlers / WebSocket hooks."""
        try:
            loop = asyncio.get_running_loop()
            if loop.is_running():
                self._spawn(
                    self.emit_event(
                        event_type,
                        phone_id=phone_id,
                        sim_label=sim_label,
                        payload=payload,
                    )
                )
        except RuntimeError:
            pass

    async def _attempt_delivery(
        self,
        delivery_id: int,
        channel_row: dict[str, Any],
        event: NotificationEvent,
        *,
        current_attempts: int = 0,
        max_attempts: int | None = None,
    ) -> DeliveryResult:
        cfg = (
            channel_row["config"]
            if isinstance(channel_row["config"], dict)
            else json.loads(channel_row["config"] or "{}")
        )
        effective_max = max_attempts or max(1, min(6, int(cfg.get("max_attempts") or 3)))
        attempt_num = current_attempts + 1

        try:
            secrets_dict = await decrypt_secrets(channel_row.get("secret_config_enc"))
            override_kwargs: dict[str, Any] = {}
            ev_payload = event.payload or {}
            if str(channel_row["channel_type"]) in EMAIL_CHANNEL_TYPES:
                recips_ov = ev_payload.get("_email_recipients_override")
                sender_ov = ev_payload.get("_email_sender_override")
                if isinstance(recips_ov, list) and recips_ov:
                    override_kwargs["recipients_override"] = [str(r) for r in recips_ov if str(r).strip()]
                if isinstance(sender_ov, str) and sender_ov.strip():
                    override_kwargs["sender_override"] = sender_ov.strip()
            provider_event = NotificationEvent(
                event_type=event.event_type,
                phone_id=event.phone_id,
                sim_label=event.sim_label,
                payload={
                    k: v for k, v in ev_payload.items() if k not in _INTERNAL_EVENT_PAYLOAD_KEYS
                },
                timestamp=event.timestamp,
            )
            result = await deliver_to_provider(
                str(channel_row["channel_type"]),
                cfg,
                secrets_dict,
                provider_event,
                channel_id=int(channel_row["id"]),
                delivery_id=delivery_id,
                **override_kwargs,
            )
        except Exception as exc:
            result = DeliveryResult(ok=False, error_message=sanitize_log_value(exc, 400))

        now_utc = datetime.now(timezone.utc)
        if result.ok:
            new_status = "sent"
            next_retry_at = None
            sent_at = now_utc
        elif attempt_num < effective_max:
            new_status = "retrying"
            delay_idx = min(attempt_num - 1, len(RETRY_BACKOFF_SECONDS) - 1)
            next_retry_at = now_utc + timedelta(seconds=RETRY_BACKOFF_SECONDS[delay_idx])
            sent_at = None
        else:
            new_status = "failed"
            next_retry_at = None
            sent_at = None

        safe_err_summary = _summarize_delivery_error(
            str(channel_row["channel_type"]), result, delivery_id
        )

        try:
            async with get_conn() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        """
                        UPDATE notification_delivery
                        SET status = %s,
                            attempts = %s,
                            http_status = %s,
                            error_message = %s,
                            response_snippet = %s,
                            next_retry_at = %s,
                            sent_at = COALESCE(%s, sent_at)
                        WHERE id = %s
                        """,
                        (
                            new_status,
                            attempt_num,
                            result.http_status,
                            (
                                encrypt_sms_text(result.error_message[:500], table="notification_delivery")
                                if result.error_message
                                else None
                            ),
                            (
                                encrypt_sms_text(result.response_snippet[:500], table="notification_delivery")
                                if result.response_snippet
                                else None
                            ),
                            next_retry_at,
                            sent_at,
                            delivery_id,
                        ),
                    )
                    await cur.execute(
                        """
                        UPDATE notification_channel
                        SET last_status = %s,
                            last_error = %s,
                            last_sent_at = CASE WHEN %s = 'sent' THEN now() ELSE last_sent_at END
                        WHERE id = %s
                        """,
                        (
                            "sent" if result.ok else "failed",
                            safe_err_summary,
                            "sent" if result.ok else "failed",
                            int(channel_row["id"]),
                        ),
                    )
                    await conn.commit()
        except Exception as exc:
            logger.warning("Failed updating notification_delivery #%s: %s", delivery_id, sanitize_log_value(exc))

        if result.ok:
            logger.info(
                "Notification #%s delivered via %s channel #%s (%s)",
                delivery_id,
                channel_row["channel_type"],
                channel_row["id"],
                sanitize_log_value(event.event_type),
            )
        else:
            logger.warning(
                "Notification #%s %s via %s channel #%s (attempt %s/%s): %s",
                delivery_id,
                new_status,
                channel_row["channel_type"],
                channel_row["id"],
                attempt_num,
                effective_max,
                sanitize_log_value(safe_err_summary),
            )
        return result

    async def process_due_retries(self, batch_limit: int = 25) -> int:
        """Pick up due retrying deliveries and re-attempt them."""
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT
                        d.id AS delivery_id,
                        d.attempts,
                        d.max_attempts,
                        d.event_type,
                        d.phone_id,
                        d.event_payload,
                        c.*
                    FROM notification_delivery d
                    JOIN notification_channel c ON c.id = d.channel_id
                    WHERE d.status = 'retrying'
                      AND d.next_retry_at IS NOT NULL
                      AND d.next_retry_at <= now()
                      AND c.enabled = true
                    ORDER BY d.next_retry_at ASC
                    LIMIT %s
                    """,
                    (batch_limit,),
                )
                rows = [dict(r) for r in await cur.fetchall()]

        processed = 0
        for r in rows:
            ev = _deserialize_stored_event(
                r.get("event_payload"),
                fallback_event_type=str(r["event_type"]),
                fallback_phone_id=r.get("phone_id"),
            )
            await self._attempt_delivery(
                int(r["delivery_id"]),
                r,
                ev,
                current_attempts=int(r["attempts"]),
                max_attempts=int(r["max_attempts"]),
            )
            processed += 1
        return processed

    async def test_channel(
        self,
        channel_id: int,
        *,
        event_type: str = "sms.received",
        phone_id: str | None = None,
        text: str | None = None,
    ) -> dict[str, Any]:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT * FROM notification_channel WHERE id = %s", (channel_id,))
                ch = await cur.fetchone()
                if not ch:
                    raise ValueError("Notification channel not found")
                ch = dict(ch)

        ev_type = event_type if (event_type in VALID_EVENT_IDS and event_type != "*") else "sms.received"
        sim_label = await self._lookup_sim_label(phone_id) if phone_id else "SIM-Test"
        sample_text = (text or "").strip() or "This is a test notification from RaspSMS Gateway."
        sample_payload: dict[str, Any] = {
            "test": True,
            "sender": "+306900000000" if ev_type == "sms.received" else "",
            "destination": "+306900000001" if ev_type in ("sms.sent", "sms.delivered", "sms.failed") else "",
            "text": sample_text,
            "status": "DeliveryOK" if ev_type == "sms.delivered" else ("SendingError" if ev_type == "sms.failed" else "OK"),
            "agent_id": "rpi-test-agent" if ev_type.startswith(("agent.", "modem.")) else "",
            "modem_key": "001010000000001" if ev_type.startswith("modem.") else "",
            "node_id": "esp32-test-node" if ev_type.startswith("esp32.") else "",
        }
        event = NotificationEvent(
            event_type=ev_type,
            phone_id=phone_id or "test-sim",
            sim_label=sim_label,
            payload=sample_payload,
        )
        event_blob = _serialize_event_payload_for_storage(event)

        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    INSERT INTO notification_delivery (
                        channel_id, event_type, phone_id, status, attempts, max_attempts, event_payload
                    )
                    VALUES (%s, %s, %s, 'pending', 0, 1, %s::jsonb)
                    RETURNING id
                    """,
                    (channel_id, ev_type, event.phone_id, event_blob),
                )
                drow = await cur.fetchone()
                await conn.commit()
                delivery_id = int(drow["id"])

        result = await self._attempt_delivery(
            delivery_id, ch, event, current_attempts=0, max_attempts=1
        )
        return {
            "ok": result.ok,
            "delivery_id": delivery_id,
            "http_status": result.http_status,
            "response_snippet": result.response_snippet,
            "error_message": result.error_message,
        }

    async def test_sim_forwarding_channels(
        self,
        phone_id: str,
        *,
        channel_ids: list[int] | None = None,
        email_recipients: list[str] | None = None,
        email_sender: str | None = None,
    ) -> list[dict[str, Any]]:
        """Send a test sms.received notification through all enabled & configured channels matching a SIM."""
        if channel_ids is not None and len(channel_ids) == 0:
            return []

        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT * FROM notification_channel WHERE enabled = true ORDER BY id ASC")
                channels = [dict(r) for r in await cur.fetchall()]

        allowed_id_set = {int(cid) for cid in channel_ids} if channel_ids is not None else None
        matched: list[dict[str, Any]] = []
        for ch in channels:
            if allowed_id_set is not None and int(ch["id"]) not in allowed_id_set:
                continue
            events = list(ch.get("events") or [])
            if "*" not in events and "sms.received" not in events:
                continue
            sim_filter = [s.strip() for s in (ch.get("sim_filter") or []) if s and s.strip()]
            if sim_filter and phone_id not in sim_filter:
                continue
            if not await self._is_channel_row_configured(ch):
                continue
            matched.append(ch)

        if not matched:
            return []

        sim_label = await self._lookup_sim_label(phone_id)
        clean_recips = [r.strip() for r in (email_recipients or []) if r and r.strip()]
        clean_sender = (email_sender or "").strip()
        sample_payload: dict[str, Any] = {
            "test": True,
            "sender": "+306900000000",
            "destination": "",
            "text": f"This is a test SMS forward from RaspSMS Gateway for SIM {phone_id}.",
            "status": "OK",
        }
        if clean_recips:
            sample_payload["_email_recipients_override"] = clean_recips
        if clean_sender:
            sample_payload["_email_sender_override"] = clean_sender

        event = NotificationEvent(
            event_type="sms.received",
            phone_id=phone_id,
            sim_label=sim_label,
            payload=sample_payload,
        )
        event_blob = _serialize_event_payload_for_storage(event)

        results: list[dict[str, Any]] = []
        for ch in matched:
            cfg = ch["config"] if isinstance(ch["config"], dict) else json.loads(ch["config"] or "{}")
            async with get_conn() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        """
                        INSERT INTO notification_delivery (
                            channel_id, event_type, phone_id, status, attempts, max_attempts, event_payload
                        )
                        VALUES (%s, 'sms.received', %s, 'pending', 0, 1, %s::jsonb)
                        RETURNING id
                        """,
                        (ch["id"], phone_id, event_blob),
                    )
                    drow = await cur.fetchone()
                    await conn.commit()
                    delivery_id = int(drow["id"])

            res = await self._attempt_delivery(
                delivery_id, ch, event, current_attempts=0, max_attempts=1
            )
            results.append(
                {
                    "channel_id": int(ch["id"]),
                    "channel_name": str(ch["name"]),
                    "channel_type": str(ch["channel_type"]),
                    "provider_label": provider_short_label(str(ch["channel_type"]), cfg),
                    "ok": res.ok,
                    "delivery_id": delivery_id,
                    "http_status": res.http_status,
                    "response_snippet": res.response_snippet,
                    "error_message": res.error_message,
                }
            )
        return results

    async def retry_delivery(self, delivery_id: int) -> dict[str, Any]:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT
                        d.id AS delivery_id,
                        d.attempts,
                        d.max_attempts,
                        d.event_type,
                        d.phone_id,
                        d.event_payload,
                        c.*
                    FROM notification_delivery d
                    JOIN notification_channel c ON c.id = d.channel_id
                    WHERE d.id = %s
                    """,
                    (delivery_id,),
                )
                row = await cur.fetchone()
        if not row:
            raise ValueError("Delivery record not found")
        row = dict(row)
        ev = _deserialize_stored_event(
            row.get("event_payload"),
            fallback_event_type=str(row["event_type"]),
            fallback_phone_id=row.get("phone_id"),
        )
        new_max = max(int(row["max_attempts"]), int(row["attempts"]) + 1)
        result = await self._attempt_delivery(
            int(row["delivery_id"]),
            row,
            ev,
            current_attempts=int(row["attempts"]),
            max_attempts=new_max,
        )
        return {
            "ok": result.ok,
            "delivery_id": delivery_id,
            "http_status": result.http_status,
            "response_snippet": result.response_snippet,
            "error_message": result.error_message,
        }

    async def list_deliveries(
        self,
        *,
        channel_id: int | None = None,
        status: str | None = None,
        event_type: str | None = None,
        phone_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        lim = max(1, min(200, int(limit)))
        off = max(0, int(offset))
        st_val = status.strip() if (status and status.strip()) else None
        ev_val = event_type.strip() if (event_type and event_type.strip()) else None
        pid_val = phone_id.strip() if (phone_id and phone_id.strip()) else None
        filter_params = (
            channel_id,
            channel_id,
            st_val,
            st_val,
            ev_val,
            ev_val,
            pid_val,
            pid_val,
        )

        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT count(*) AS total
                    FROM notification_delivery d
                    WHERE (%s::integer IS NULL OR d.channel_id = %s)
                      AND (%s::text IS NULL OR d.status = %s)
                      AND (%s::text IS NULL OR d.event_type = %s)
                      AND (%s::text IS NULL OR d.phone_id = %s)
                    """,
                    filter_params,
                )
                total = int((await cur.fetchone())["total"])
                await cur.execute(
                    """
                    SELECT
                        d.id,
                        d.channel_id,
                        c.name AS channel_name,
                        c.channel_type,
                        d.event_type,
                        d.phone_id,
                        d.status,
                        d.attempts,
                        d.max_attempts,
                        d.http_status,
                        d.error_message,
                        d.response_snippet,
                        d.next_retry_at,
                        d.created_at,
                        d.sent_at
                    FROM notification_delivery d
                    JOIN notification_channel c ON c.id = d.channel_id
                    WHERE (%s::integer IS NULL OR d.channel_id = %s)
                      AND (%s::text IS NULL OR d.status = %s)
                      AND (%s::text IS NULL OR d.event_type = %s)
                      AND (%s::text IS NULL OR d.phone_id = %s)
                    ORDER BY d.created_at DESC, d.id DESC
                    LIMIT %s OFFSET %s
                    """,
                    (*filter_params, lim, off),
                )
                rows = await cur.fetchall()

        items = []
        for r in rows:
            item = dict(r)
            if item.get("response_snippet"):
                item["response_snippet"] = decrypt_sms_text_safe(
                    item["response_snippet"], table="notification_delivery"
                )
            if item.get("error_message"):
                item["error_message"] = decrypt_sms_text_safe(
                    item["error_message"], table="notification_delivery"
                )
            for dt_col in ("next_retry_at", "created_at", "sent_at"):
                if item.get(dt_col):
                    item[dt_col] = item[dt_col].isoformat()
            items.append(item)
        return {"total": total, "limit": lim, "offset": off, "items": items}


notification_service = NotificationService()
