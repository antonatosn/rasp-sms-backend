"""Outbound SMS queuing for the native libGammu worker manager and compliance logging."""
from __future__ import annotations

import hashlib
import re
from typing import Any

from app.auth import CurrentUser
from app.db import get_conn
from app.services.modem_manager import modem_manager
from app.services.multipart import estimate_sms_parts
from app.services.sms_crypto import encrypt_sms_text

_CLEAN_DEST_RE = re.compile(r"[\s\-\.\(\)]+")
_VALID_DEST_RE = re.compile(r"^(\+\d{7,15}|\d{2,15})$")


def normalize_destination(raw: str) -> str:
    """
    Normalize and validate a recipient phone number or short code.
    - Short numbers (2-6 digits, e.g. 1252, 13033, 54122) are kept as-is.
    - Standard local and E.164 phone numbers (e.g. +447700900000) are kept as-is.
    - International 00... is normalized to +...
    - Alphanumeric sender IDs (e.g. Carrier, ServiceID) are rejected with a clear message.
    """
    cleaned = _CLEAN_DEST_RE.sub("", raw.strip())
    if not cleaned:
        raise ValueError("Destination number is required")
    if cleaned.startswith("00") and len(cleaned) >= 11 and cleaned[2:].isdigit():
        cleaned = "+" + cleaned[2:]
    if not _VALID_DEST_RE.match(cleaned):
        raise ValueError(
            f"Cannot send SMS to '{raw.strip()}'. Please enter a valid phone number "
            f"(e.g. +447700900000) or short number (e.g. 1252, 13830, 54122)."
        )
    return cleaned


async def queue_sms(
    phone_id: str,
    destination: str,
    text: str,
    user: CurrentUser,
    gsm7_translit: bool = True,
) -> dict[str, Any]:
    destination = normalize_destination(destination)
    if not text or not text.strip():
        raise ValueError("Message text is required")

    est = estimate_sms_parts(text, gsm7_translit=gsm7_translit)
    effective_text: str = est["effective_text"]
    parts_count = int(est["parts"])
    text_hash = hashlib.sha256(effective_text.encode("utf-8")).hexdigest()
    stored_text = encrypt_sms_text(effective_text, table="outbound_message")

    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT nextval(pg_get_serial_sequence('outbox', 'ID')) AS id")
            seq_row = await cur.fetchone()
            out_id = int(seq_row["id"])

            await cur.execute(
                """
                INSERT INTO outbound_message (
                    gammu_id, phone_id, destination, text_decoded, text_sha256,
                    parts_count, created_by, created_by_username, current_status
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 'Queued')
                RETURNING id, gammu_id, phone_id, destination, text_decoded, text_sha256,
                          parts_count, created_by_username, queued_at, current_status
                """,
                (
                    out_id,
                    phone_id,
                    destination,
                    stored_text,
                    text_hash,
                    parts_count,
                    user.id,
                    user.username,
                ),
            )
            outbound_row = await cur.fetchone()

            await cur.execute(
                """
                INSERT INTO sms_status_log (
                    gammu_id, sequence_position, phone_id, destination,
                    event_type, old_status, new_status, text_sha256
                )
                VALUES (%s, 1, %s, %s, 'QUEUED', NULL, 'Queued', %s)
                """,
                (out_id, phone_id, destination, text_hash),
            )
            await conn.commit()

    # Wake the dedicated libGammu worker for this SIM immediately
    modem_manager.notify_outbox(phone_id)
    result = dict(outbound_row)
    result["text_decoded"] = effective_text
    return result
