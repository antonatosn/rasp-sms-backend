"""Application-level AEAD (AES-256-GCM) encryption for SMS message bodies stored in PostgreSQL."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import secrets
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.config import settings

logger = logging.getLogger("sms.crypto")

ENC_PREFIX = "enc:v1:"
_NONCE_LEN = 12
_PBKDF2_SALT = b"rasp-sms-body-aes256gcm-v1"
_PBKDF2_ITERS = 200_000

# Cached parsed key ring: (raw_setting_str, [AESGCM_primary, AESGCM_fallback, ...])
_cached_key_setting: str | None = None
_cached_ciphers: list[AESGCM] = []


class SmsDecryptionError(RuntimeError):
    """Raised when an encrypted SMS body cannot be decrypted with configured keys."""


def generate_sms_encryption_key() -> str:
    """Generate a new 256-bit urlsafe-base64 key suitable for SMS_ENCRYPTION_KEY."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


def _derive_aes256_key(raw: str) -> bytes:
    """Accept a 32-byte urlsafe/standard base64 key directly, or derive 32 bytes via PBKDF2-HMAC-SHA256."""
    token = raw.strip()
    if not token:
        raise ValueError("Empty SMS encryption key")
    # Pad base64 if unpadded
    padded = token + "=" * (-len(token) % 4)
    try:
        decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    return hashlib.pbkdf2_hmac("sha256", token.encode("utf-8"), _PBKDF2_SALT, _PBKDF2_ITERS, dklen=32)


def _get_ciphers() -> list[AESGCM]:
    global _cached_key_setting, _cached_ciphers
    raw = (settings.sms_encryption_key or "").strip()
    if raw == _cached_key_setting:
        return _cached_ciphers
    if not raw:
        _cached_key_setting = raw
        _cached_ciphers = []
        return _cached_ciphers
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    ciphers = [AESGCM(_derive_aes256_key(p)) for p in parts]
    _cached_key_setting = raw
    _cached_ciphers = ciphers
    return _cached_ciphers


def reset_sms_crypto_cache() -> None:
    """Clear the cached AES-GCM key ring (primarily for unit tests and key rotation)."""
    global _cached_key_setting, _cached_ciphers
    _cached_key_setting = None
    _cached_ciphers = []


def is_sms_encryption_enabled() -> bool:
    return bool(_get_ciphers())


def is_encrypted_value(value: str | None) -> bool:
    return isinstance(value, str) and value.startswith(ENC_PREFIX)


def _aad_bytes(table: str) -> bytes:
    return f"raspsms:sms:{table}".encode("utf-8")


def encrypt_sms_text(plaintext: str | None, *, table: str) -> str:
    """
    Encrypt an SMS body with AES-256-GCM when SMS_ENCRYPTION_KEY is configured.
    - Empty strings remain empty (preserving SQL non-empty checks for UDH placeholders).
    - Already-encrypted strings (`enc:v1:...`) are returned untouched (idempotent).
    - When SMS_ENCRYPTION_KEY is unset, returns plaintext unchanged.
    """
    if not plaintext:
        return ""
    if plaintext.startswith(ENC_PREFIX):
        return plaintext
    ciphers = _get_ciphers()
    if not ciphers:
        return plaintext
    nonce = os.urandom(_NONCE_LEN)
    ct = ciphers[0].encrypt(nonce, plaintext.encode("utf-8"), _aad_bytes(table))
    blob = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
    return f"{ENC_PREFIX}{blob}"


def decrypt_sms_text(value: str | None, *, table: str) -> str:
    """
    Decrypt an `enc:v1:...` SMS body using the configured key ring.
    - Legacy plaintext values (without `enc:v1:` prefix) are returned as-is for zero-downtime migration.
    - Supports key rotation via comma-separated keys in SMS_ENCRYPTION_KEY.
    """
    if not value:
        return ""
    if not value.startswith(ENC_PREFIX):
        return value
    ciphers = _get_ciphers()
    if not ciphers:
        raise SmsDecryptionError("SMS_ENCRYPTION_KEY is not configured; cannot decrypt stored SMS")
    b64_part = value[len(ENC_PREFIX) :]
    try:
        raw = base64.urlsafe_b64decode(b64_part.encode("ascii"))
    except Exception as exc:
        raise SmsDecryptionError(f"Malformed encrypted SMS payload in {table}") from exc
    if len(raw) <= _NONCE_LEN + 16:
        raise SmsDecryptionError(f"Truncated encrypted SMS payload in {table}")
    nonce, ct = raw[:_NONCE_LEN], raw[_NONCE_LEN:]
    aad = _aad_bytes(table)
    for cipher in ciphers:
        try:
            return cipher.decrypt(nonce, ct, aad).decode("utf-8")
        except InvalidTag:
            continue
    raise SmsDecryptionError(f"Failed to authenticate/decrypt SMS payload in {table} with configured key(s)")


def decrypt_sms_text_safe(value: str | None, *, table: str) -> str:
    """Decrypt an SMS body, returning a clear placeholder rather than crashing a listing if a key is wrong."""
    try:
        return decrypt_sms_text(value, table=table)
    except SmsDecryptionError as exc:
        logger.error("SMS decryption failed (%s): %s", table, exc)
        return "[Encrypted SMS — check SMS_ENCRYPTION_KEY]"


async def encrypt_existing_sms_rows(conn: Any) -> dict[str, int]:
    """
    One-shot idempotent migration that encrypts all plaintext SMS bodies across
    `inbox`, `sentitems`, `outbound_message`, `outbox`, and `outbox_multipart`,
    and clears legacy Gammu hex duplicates in `"Text"` where `"TextDecoded"` is present.
    """
    if not is_sms_encryption_enabled():
        raise RuntimeError("SMS_ENCRYPTION_KEY must be set before encrypting existing rows")

    stats = {
        "inbox": 0,
        "inbox_raw_text_cleared": 0,
        "sentitems": 0,
        "sentitems_raw_text_cleared": 0,
        "outbound_message": 0,
        "outbox": 0,
        "outbox_multipart": 0,
        "esp32_sim_archive": 0,
        "notification_delivery": 0,
    }

    async with conn.cursor() as cur:
        # 1. inbox
        await cur.execute('SELECT "ID", "Text", "TextDecoded" FROM inbox')
        for row in await cur.fetchall():
            row_id = row["ID"]
            td = row["TextDecoded"] or ""
            raw_t = row["Text"] or ""
            new_td = encrypt_sms_text(td, table="inbox") if (td and not is_encrypted_value(td)) else td
            new_raw_t = "" if raw_t else raw_t
            if new_td != td or new_raw_t != raw_t:
                await cur.execute(
                    'UPDATE inbox SET "TextDecoded" = %s, "Text" = %s WHERE "ID" = %s',
                    (new_td, new_raw_t, row_id),
                )
                if new_td != td:
                    stats["inbox"] += 1
                if new_raw_t != raw_t:
                    stats["inbox_raw_text_cleared"] += 1

        # 2. sentitems (status & delivery time unchanged -> trigger exits early)
        await cur.execute('SELECT "ID", "SequencePosition", "Text", "TextDecoded" FROM sentitems')
        for row in await cur.fetchall():
            td = row["TextDecoded"] or ""
            raw_t = row["Text"] or ""
            new_td = encrypt_sms_text(td, table="sentitems") if (td and not is_encrypted_value(td)) else td
            new_raw_t = "" if raw_t else raw_t
            if new_td != td or new_raw_t != raw_t:
                await cur.execute(
                    'UPDATE sentitems SET "TextDecoded" = %s, "Text" = %s WHERE "ID" = %s AND "SequencePosition" = %s',
                    (new_td, new_raw_t, row["ID"], row["SequencePosition"]),
                )
                if new_td != td:
                    stats["sentitems"] += 1
                if new_raw_t != raw_t:
                    stats["sentitems_raw_text_cleared"] += 1

        # 3. outbound_message
        await cur.execute("SELECT id, text_decoded FROM outbound_message")
        for row in await cur.fetchall():
            td = row["text_decoded"] or ""
            if td and not is_encrypted_value(td):
                new_td = encrypt_sms_text(td, table="outbound_message")
                await cur.execute(
                    "UPDATE outbound_message SET text_decoded = %s WHERE id = %s",
                    (new_td, row["id"]),
                )
                stats["outbound_message"] += 1

        # 4. outbox & outbox_multipart
        await cur.execute('SELECT "ID", "Text", "TextDecoded" FROM outbox')
        for row in await cur.fetchall():
            td = row["TextDecoded"] or ""
            raw_t = row["Text"] or ""
            new_td = encrypt_sms_text(td, table="outbox") if (td and not is_encrypted_value(td)) else td
            new_raw_t = "" if raw_t else raw_t
            if new_td != td or new_raw_t != raw_t:
                await cur.execute(
                    'UPDATE outbox SET "TextDecoded" = %s, "Text" = %s WHERE "ID" = %s',
                    (new_td, new_raw_t, row["ID"]),
                )
                stats["outbox"] += 1

        await cur.execute('SELECT "ID", "SequencePosition", "Text", "TextDecoded" FROM outbox_multipart')
        for row in await cur.fetchall():
            td = row["TextDecoded"] or ""
            raw_t = row["Text"] or ""
            new_td = encrypt_sms_text(td, table="outbox_multipart") if (td and not is_encrypted_value(td)) else td
            new_raw_t = "" if raw_t else raw_t
            if new_td != td or new_raw_t != raw_t:
                await cur.execute(
                    'UPDATE outbox_multipart SET "TextDecoded" = %s, "Text" = %s WHERE "ID" = %s AND "SequencePosition" = %s',
                    (new_td, new_raw_t, row["ID"], row["SequencePosition"]),
                )
                stats["outbox_multipart"] += 1

        # 5. esp32_sim_archive (U1: encrypt both raw_pdu and text_decoded)
        await cur.execute("SELECT id, raw_pdu, text_decoded FROM esp32_sim_archive")
        for row in await cur.fetchall():
            raw_p = row["raw_pdu"] or ""
            td = row["text_decoded"] or ""
            new_p = encrypt_sms_text(raw_p, table="esp32_sim_archive") if (raw_p and not is_encrypted_value(raw_p)) else raw_p
            new_td = encrypt_sms_text(td, table="esp32_sim_archive") if (td and not is_encrypted_value(td)) else td
            if new_p != raw_p or new_td != td:
                await cur.execute(
                    "UPDATE esp32_sim_archive SET raw_pdu = %s, text_decoded = %s WHERE id = %s",
                    (new_p, new_td, row["id"]),
                )
                stats["esp32_sim_archive"] += 1

        # 6. notification_delivery (U9 & V2: encrypt event_payload text/sender plus response_snippet & error_message)
        await cur.execute("SELECT id, event_payload, response_snippet, error_message FROM notification_delivery")
        for row in await cur.fetchall():
            blob = row["event_payload"]
            if isinstance(blob, str):
                try:
                    blob = json.loads(blob)
                except Exception:
                    blob = None
            changed_payload = False
            new_blob = blob
            if isinstance(blob, dict) and isinstance(blob.get("payload"), dict):
                new_payload = dict(blob["payload"])
                for field in ("text", "sender"):
                    val = new_payload.get(field)
                    if isinstance(val, str) and val and not is_encrypted_value(val):
                        new_payload[field] = encrypt_sms_text(val, table="notification_delivery")
                        changed_payload = True
                if changed_payload:
                    new_blob = {**blob, "payload": new_payload}

            raw_snip = row.get("response_snippet")
            new_snip = (
                encrypt_sms_text(raw_snip, table="notification_delivery")
                if (isinstance(raw_snip, str) and raw_snip and not is_encrypted_value(raw_snip))
                else raw_snip
            )
            raw_err = row.get("error_message")
            new_err = (
                encrypt_sms_text(raw_err, table="notification_delivery")
                if (isinstance(raw_err, str) and raw_err and not is_encrypted_value(raw_err))
                else raw_err
            )
            if changed_payload or new_snip != raw_snip or new_err != raw_err:
                await cur.execute(
                    """
                    UPDATE notification_delivery
                    SET event_payload = %s::jsonb,
                        response_snippet = %s,
                        error_message = %s
                    WHERE id = %s
                    """,
                    (
                        json.dumps(new_blob, default=str) if isinstance(new_blob, dict) else row["event_payload"],
                        new_snip,
                        new_err,
                        row["id"],
                    ),
                )
                stats["notification_delivery"] += 1

        await conn.commit()
    return stats
