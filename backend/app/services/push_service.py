"""W3C Web Push (RFC 8291 aes128gcm + RFC 8292 VAPID) service without external cloud dependencies."""
from __future__ import annotations

import base64
import json
import logging
import os
import struct
import time
from typing import Any
from urllib.parse import quote, urlparse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
import httpx

from app.db import get_conn
from app.services.notification_crypto import validate_external_url
from app.services.sms_crypto import decrypt_sms_text_safe

logger = logging.getLogger("sms.push")

DEFAULT_VAPID_SUBJECT = "mailto:admin@example.com"


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(val: str) -> bytes:
    cleaned = val.strip().replace("-", "+").replace("_", "/")
    pad = (4 - len(cleaned) % 4) % 4
    return base64.b64decode(cleaned + ("=" * pad))


def generate_vapid_keypair() -> tuple[str, str]:
    """Generate a P-256 (SECP256R1) VAPID keypair encoded as URL-safe Base64 (unpadded)."""
    priv_key = ec.generate_private_key(ec.SECP256R1())
    priv_val = priv_key.private_numbers().private_value
    priv_bytes = priv_val.to_bytes(32, "big")
    pub_bytes = priv_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return b64url_encode(pub_bytes), b64url_encode(priv_bytes)


def create_vapid_auth_header(
    endpoint: str,
    public_key_b64: str,
    private_key_b64: str,
    subject: str = DEFAULT_VAPID_SUBJECT,
    exp_seconds: int = 43200,
) -> str:
    """Create an RFC 8292 VAPID Authorization header (`vapid t=<jwt>, k=<pub>`)."""
    parsed = urlparse(endpoint)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    header_b64 = b64url_encode(
        json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode("utf-8")
    )
    claims_b64 = b64url_encode(
        json.dumps(
            {
                "aud": origin,
                "exp": int(time.time()) + exp_seconds,
                "sub": subject or DEFAULT_VAPID_SUBJECT,
            },
            separators=(",", ":"),
        ).encode("utf-8")
    )
    signing_input = f"{header_b64}.{claims_b64}".encode("ascii")

    priv_int = int.from_bytes(b64url_decode(private_key_b64), "big")
    priv_key = ec.derive_private_key(priv_int, ec.SECP256R1())
    der_sig = priv_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    jwt_token = f"{header_b64}.{claims_b64}.{b64url_encode(raw_sig)}"
    return f"vapid t={jwt_token}, k={public_key_b64}"


def encrypt_webpush_aes128gcm(
    plaintext: bytes,
    p256dh_b64: str,
    auth_b64: str,
    salt: bytes | None = None,
) -> bytes:
    """Encrypt payload according to RFC 8291 (Web Push Message Encryption) & RFC 8188 (`aes128gcm`)."""
    ua_public_bytes = b64url_decode(p256dh_b64)
    auth_secret = b64url_decode(auth_b64)
    if len(ua_public_bytes) != 65 or ua_public_bytes[0] != 0x04:
        raise ValueError("Invalid client p256dh public key (expected 65-byte uncompressed P-256 point)")
    if len(auth_secret) < 16:
        raise ValueError("Invalid client auth secret (expected at least 16 bytes)")

    ua_public_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_public_bytes)
    as_private_key = ec.generate_private_key(ec.SECP256R1())
    as_public_bytes = as_private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )

    shared_secret = as_private_key.exchange(ec.ECDH(), ua_public_key)
    salt_bytes = salt if (salt and len(salt) == 16) else os.urandom(16)

    key_info = b"WebPush: info\x00" + ua_public_bytes + as_public_bytes
    ikm = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=auth_secret,
        info=key_info,
    ).derive(shared_secret)

    cek = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=salt_bytes,
        info=b"Content-Encoding: aes128gcm\x00",
    ).derive(ikm)

    nonce = HKDF(
        algorithm=hashes.SHA256(),
        length=12,
        salt=salt_bytes,
        info=b"Content-Encoding: nonce\x00",
    ).derive(ikm)

    # RFC 8188 final record delimiter 0x02
    padded_plaintext = plaintext + b"\x02"
    ciphertext = AESGCM(cek).encrypt(nonce, padded_plaintext, None)

    # RFC 8188 aes128gcm header: salt (16B) || rs (4B big-endian) || idlen (1B) || keyid (65B)
    header = salt_bytes + struct.pack(">I", 4096) + bytes([len(as_public_bytes)]) + as_public_bytes
    return header + ciphertext


async def ensure_push_tables(cur: Any) -> None:
    """Ensure Web Push tables exist even on databases initialized prior to PWA support."""
    await cur.execute(
        """
        CREATE TABLE IF NOT EXISTS push_vapid_keys (
            id smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
            public_key text NOT NULL,
            private_key text NOT NULL,
            subject varchar(160) NOT NULL DEFAULT 'mailto:admin@example.com',
            created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE IF NOT EXISTS push_subscription (
            id serial PRIMARY KEY,
            user_id integer NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
            endpoint text NOT NULL UNIQUE,
            p256dh text NOT NULL,
            auth text NOT NULL,
            user_agent text NOT NULL DEFAULT '',
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        """
    )


async def get_or_create_vapid_keys() -> dict[str, str]:
    """Fetch or auto-generate the persistent VAPID keypair from PostgreSQL."""
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await ensure_push_tables(cur)
            await cur.execute("SELECT public_key, private_key, subject FROM push_vapid_keys WHERE id = 1")
            row = await cur.fetchone()
            if row:
                return {
                    "public_key": row["public_key"],
                    "private_key": row["private_key"],
                    "subject": row["subject"] or DEFAULT_VAPID_SUBJECT,
                }
            pub_b64, priv_b64 = generate_vapid_keypair()
            await cur.execute(
                """
                INSERT INTO push_vapid_keys (id, public_key, private_key, subject)
                VALUES (1, %s, %s, %s)
                ON CONFLICT (id) DO UPDATE SET public_key = EXCLUDED.public_key
                RETURNING public_key, private_key, subject
                """,
                (pub_b64, priv_b64, DEFAULT_VAPID_SUBJECT),
            )
            created = await cur.fetchone()
            await conn.commit()
            return {
                "public_key": created["public_key"],
                "private_key": created["private_key"],
                "subject": created["subject"],
            }


async def send_webpush_notification(
    endpoint: str,
    p256dh: str,
    auth: str,
    payload: dict[str, Any],
    vapid: dict[str, str],
) -> int:
    """Encrypt and POST a Web Push notification to a browser push endpoint."""
    try:
        safe_endpoint = validate_external_url(endpoint, allow_private=False, require_https=True)
    except ValueError as exc:
        raise ValueError(f"Invalid push subscription endpoint: {exc}") from exc

    plaintext = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    body = encrypt_webpush_aes128gcm(plaintext, p256dh, auth)
    auth_header = create_vapid_auth_header(
        endpoint=safe_endpoint,
        public_key_b64=vapid["public_key"],
        private_key_b64=vapid["private_key"],
        subject=vapid.get("subject") or DEFAULT_VAPID_SUBJECT,
    )
    headers = {
        "Content-Type": "application/octet-stream",
        "Content-Encoding": "aes128gcm",
        "TTL": "86400",
        "Urgency": "high",
        "Authorization": auth_header,
    }
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
        resp = await client.post(safe_endpoint, content=body, headers=headers)
        return resp.status_code


async def dispatch_push_for_inbox_event(event: dict[str, Any]) -> int:
    """Send Web Push notifications to all subscribed users permitted to view `phone_id`."""
    if event.get("type") != "inbox_new":
        return 0
    inbox_id = event.get("id")
    phone_id = str(event.get("phone_id") or "")
    sender = str(event.get("sender") or "Unknown")
    if not phone_id:
        return 0

    text_preview = "New incoming SMS"
    sim_label = phone_id

    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await ensure_push_tables(cur)
            if inbox_id:
                await cur.execute(
                    'SELECT "TextDecoded", "SenderNumber" FROM inbox WHERE "ID" = %s',
                    (inbox_id,),
                )
                msg_row = await cur.fetchone()
                if msg_row:
                    if msg_row.get("TextDecoded"):
                        decrypted = decrypt_sms_text_safe(msg_row["TextDecoded"], table="inbox")
                        text_preview = str(decrypted)[:180]
                    if msg_row.get("SenderNumber"):
                        sender = str(msg_row["SenderNumber"])

            await cur.execute("SELECT label FROM sim WHERE phone_id = %s", (phone_id,))
            sim_row = await cur.fetchone()
            if sim_row and sim_row.get("label"):
                sim_label = f"{sim_row['label']} ({phone_id})"

            await cur.execute(
                """
                SELECT ps.id, ps.endpoint, ps.p256dh, ps.auth
                FROM push_subscription ps
                JOIN app_user u ON u.id = ps.user_id
                WHERE u.is_active = true
                  AND (
                      u.role = 'admin'
                      OR EXISTS (
                          SELECT 1 FROM user_sim us
                          WHERE us.user_id = u.id AND us.phone_id = %s
                      )
                  )
                """,
                (phone_id,),
            )
            subs = await cur.fetchall()

    if not subs:
        return 0

    vapid = await get_or_create_vapid_keys()
    payload = {
        "title": f"{sender} → {sim_label}",
        "body": text_preview,
        "phone_id": phone_id,
        "sender": sender,
        "tag": f"sms-{phone_id}-{sender}",
        "url": f"/?sim={quote(phone_id, safe='')}&peer={quote(sender, safe='')}",
    }

    sent_count = 0
    stale_ids: list[int] = []
    for sub in subs:
        try:
            status_code = await send_webpush_notification(
                endpoint=sub["endpoint"],
                p256dh=sub["p256dh"],
                auth=sub["auth"],
                payload=payload,
                vapid=vapid,
            )
            if 200 <= status_code < 300:
                sent_count += 1
            elif status_code in (404, 410):
                stale_ids.append(sub["id"])
        except Exception as exc:
            logger.warning("Web Push delivery failed for subscription #%s: %s", sub["id"], exc)

    if stale_ids:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute("DELETE FROM push_subscription WHERE id = ANY(%s)", (stale_ids,))
                await conn.commit()

    return sent_count
