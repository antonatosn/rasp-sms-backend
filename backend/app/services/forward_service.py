"""Email forwarding worker for incoming SMS (replaces /usr/local/bin/sms.sh with DB-configurable settings)."""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from email.message import EmailMessage
import logging
import smtplib
from typing import Any

from app.config import settings
from app.db import get_conn
from app.services.multipart import assemble_inbox_rows, parse_udh
from app.services.sms_crypto import decrypt_sms_text_safe
from app.services.notification_service import notification_service

logger = logging.getLogger("sms.forward")


def _send_smtp_sync(sender: str, recipients: list[str], subject: str, body: str) -> None:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg.set_content(body, subtype="plain", charset="utf-8")
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15) as server:
        server.send_message(msg, from_addr=sender, to_addrs=recipients)


async def _send_email_with_default_provider(
    sender: str, recipients: list[str], subject: str, body: str
) -> None:
    """Use the configured default Email channel (SMTP/Gmail/Outlook) if any, else legacy local SMTP."""
    handled = False
    try:
        handled = await notification_service.send_via_default_email(
            sender=sender,
            recipients=recipients,
            subject=subject,
            body=body,
        )
    except AssertionError:
        # DB pool not initialized (e.g. isolated unit test) -> fall back to legacy SMTP
        handled = False
    if not handled:
        await asyncio.to_thread(_send_smtp_sync, sender, recipients, subject, body)


async def send_test_forward_email(phone_id: str, sender: str, recipients: list[str]) -> None:
    if not recipients:
        raise ValueError("No recipient email addresses configured for this SIM")
    subject = f"[Test] SMS forwarding check for {phone_id}"
    body = f"This is a test email from the Raspberry Pi SMS Web App for SIM {phone_id}."
    await _send_email_with_default_provider(sender, recipients, subject, body)


async def process_pending_forwards(wait_for_multipart_seconds: float = 8.0) -> int:
    """
    Find all unforwarded live inbox messages, assemble multi-part messages,
    and send email notifications based on each SIM's `forward_enabled` & `forward_emails`.
    """
    forwarded_count = 0
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                SELECT
                    i."ID",
                    i."ReceivingDateTime",
                    i."SenderNumber",
                    i."UDH",
                    i."TextDecoded",
                    i."RecipientID",
                    m.read_at,
                    m.forwarded_at,
                    m.imported_from_spool,
                    m.created_at
                FROM inbox i
                JOIN inbox_meta m ON m.inbox_id = i."ID"
                WHERE m.forwarded_at IS NULL
                  AND m.imported_from_spool = false
                ORDER BY i."ReceivingDateTime" ASC, i."ID" ASC
                """
            )
            rows = await cur.fetchall()
            if not rows:
                return 0
            for r in rows:
                r["TextDecoded"] = decrypt_sms_text_safe(r.get("TextDecoded"), table="inbox")

            await cur.execute(
                "SELECT phone_id, label, forward_enabled, forward_emails, forward_sender, forward_channel_ids FROM sim"
            )
            sim_map = {r["phone_id"]: r for r in await cur.fetchall()}

            assembled = assemble_inbox_rows(rows)
            now_utc = datetime.now(timezone.utc)

            for msg in assembled:
                # If a multi-part message hasn't received all parts yet, wait briefly before forwarding
                if msg.parts_received < msg.parts_total:
                    part_rows = [r for r in rows if r["ID"] in msg.part_ids]
                    newest_created = max((r["created_at"] for r in part_rows), default=now_utc)
                    if (now_utc - newest_created).total_seconds() < wait_for_multipart_seconds:
                        continue

                sim_cfg = sim_map.get(msg.phone_id)
                sim_label = (sim_cfg.get("label") if sim_cfg else None) or msg.phone_id

                if sim_cfg is not None and not sim_cfg.get("forward_enabled", True):
                    await cur.execute(
                        "UPDATE inbox_meta SET forwarded_at = now(), forward_error = NULL WHERE inbox_id = ANY(%s)",
                        (msg.part_ids,),
                    )
                    await conn.commit()
                    continue

                selected_channel_ids = sim_cfg.get("forward_channel_ids") if sim_cfg else None
                recipients = (
                    [e.strip() for e in (sim_cfg.get("forward_emails") or []) if e and e.strip()]
                    if sim_cfg
                    else []
                )
                sender_addr = (sim_cfg.get("forward_sender") if sim_cfg else None) or "SMS <noreply@example.com>"

                # Dispatch unified notification channels (webhooks, SMTP/Gmail/Outlook, Telegram, Jira)
                dispatched_channels = 0
                email_channel_dispatched = False
                dispatch_error: str | None = None
                try:
                    dispatched_channels, email_channel_dispatched = await notification_service.emit_sms_received(
                        phone_id=msg.phone_id,
                        sim_label=sim_label,
                        payload={
                            "sender": msg.sender_number,
                            "text": msg.text,
                            "parts_total": msg.parts_total,
                            "parts_received": msg.parts_received,
                            "inbox_ids": msg.part_ids,
                            "received_at": msg.received_at.isoformat() if msg.received_at else None,
                        },
                        channel_ids=selected_channel_ids,
                        email_recipients_override=recipients or None,
                        email_sender_override=sender_addr,
                        raise_on_error=True,
                    )
                except Exception as exc:
                    dispatch_error = str(exc)[:500]
                    logger.warning("Notification dispatch error for SMS %s: %s", msg.part_ids, exc)

                if dispatch_error is not None:
                    # Leave forwarded_at unset so the worker retries enqueueing on the next sweep
                    await cur.execute(
                        "UPDATE inbox_meta SET forward_error = %s WHERE inbox_id = ANY(%s)",
                        (dispatch_error, msg.part_ids),
                    )
                    await conn.commit()
                    continue

                # Legacy per-SIM email fallback only when no explicit channel list was set and no Email channel already delivered
                needs_legacy_email = (
                    sim_cfg is not None
                    and bool(sim_cfg.get("forward_enabled"))
                    and bool(recipients)
                    and selected_channel_ids is None
                    and not email_channel_dispatched
                )
                if not needs_legacy_email:
                    await cur.execute(
                        "UPDATE inbox_meta SET forwarded_at = now(), forward_error = NULL WHERE inbox_id = ANY(%s)",
                        (msg.part_ids,),
                    )
                    await conn.commit()
                    if dispatched_channels > 0:
                        forwarded_count += 1
                    continue

                subject = f"SMS from {msg.sender_number} to {msg.phone_id}"

                try:
                    await _send_email_with_default_provider(sender_addr, recipients, subject, msg.text)
                    await cur.execute(
                        "UPDATE inbox_meta SET forwarded_at = now(), forward_error = NULL WHERE inbox_id = ANY(%s)",
                        (msg.part_ids,),
                    )
                    await conn.commit()
                    forwarded_count += 1
                    logger.info("Forwarded SMS %s for SIM %s to %s", msg.part_ids, msg.phone_id, recipients)
                except Exception as exc:
                    logger.error("Failed forwarding SMS %s for SIM %s: %s", msg.part_ids, msg.phone_id, exc)
                    await cur.execute(
                        "UPDATE inbox_meta SET forward_error = %s WHERE inbox_id = ANY(%s)",
                        (str(exc), msg.part_ids),
                    )
                    await conn.commit()

    return forwarded_count
