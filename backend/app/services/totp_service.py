"""Zero-dependency RFC 6238 TOTP (Google Authenticator / Bitwarden) + recovery backup codes."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

TOTP_DIGITS = 6
TOTP_PERIOD_SEC = 30
TOTP_WINDOW_STEPS = 1  # accept +/- 30s clock skew
TOTP_ISSUER = "RaspSMS"
BACKUP_CODE_COUNT = 8

# In-memory replay guard: user_id -> last accepted TOTP time step
_last_accepted_step: dict[int, int] = {}


def generate_totp_secret(num_bytes: int = 20) -> str:
    """Generate a 160-bit RFC 4648 Base32 secret (no padding) compatible with all authenticator apps."""
    return base64.b32encode(secrets.token_bytes(num_bytes)).decode("ascii").rstrip("=")


def build_otpauth_uri(secret: str, username: str, issuer: str = TOTP_ISSUER) -> str:
    """Build standard otpauth://totp/ URI for QR code provisioning."""
    label = f"{quote(issuer)}:{quote(username.strip())}"
    return (
        f"otpauth://totp/{label}"
        f"?secret={quote(secret)}&issuer={quote(issuer)}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SEC}"
    )


def _decode_base32_secret(secret: str) -> bytes:
    cleaned = "".join(secret.strip().upper().split())
    padded = cleaned + "=" * (-len(cleaned) % 8)
    return base64.b32decode(padded, casefold=True)


def compute_totp(secret: str, *, for_time: float | None = None, step_offset: int = 0) -> str:
    """Compute a 6-digit RFC 6238 TOTP code using HMAC-SHA1."""
    key = _decode_base32_secret(secret)
    ts = time.time() if for_time is None else for_time
    counter = int(ts // TOTP_PERIOD_SEC) + step_offset
    if counter < 0:
        counter = 0
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**TOTP_DIGITS)).zfill(TOTP_DIGITS)


def verify_totp_code(
    secret: str,
    code: str,
    *,
    user_id: int | None = None,
    for_time: float | None = None,
    enforce_replay_guard: bool = True,
) -> bool:
    """Verify a 6-digit TOTP code with +/-1 step skew tolerance and replay protection."""
    cleaned = "".join(ch for ch in (code or "") if ch.isdigit())
    if len(cleaned) != TOTP_DIGITS or not secret:
        return False
    ts = time.time() if for_time is None else for_time
    base_step = int(ts // TOTP_PERIOD_SEC)
    last_step = _last_accepted_step.get(user_id, -1) if (user_id is not None and enforce_replay_guard) else -1
    try:
        for delta in range(-TOTP_WINDOW_STEPS, TOTP_WINDOW_STEPS + 1):
            step = base_step + delta
            if enforce_replay_guard and user_id is not None and step <= last_step:
                continue
            expected = compute_totp(secret, for_time=ts, step_offset=delta)
            if hmac.compare_digest(expected, cleaned):
                if enforce_replay_guard and user_id is not None:
                    _last_accepted_step[user_id] = step
                return True
    except Exception:
        return False
    return False


def clear_totp_replay_guard(user_id: int | None = None) -> None:
    if user_id is None:
        _last_accepted_step.clear()
    else:
        _last_accepted_step.pop(user_id, None)


def _normalize_backup_code(code: str) -> str:
    return "".join(ch for ch in (code or "").upper() if ch.isalnum())


def hash_backup_code(code: str) -> str:
    norm = _normalize_backup_code(code)
    return hashlib.sha256(f"raspsms-mfa-backup-v1:{norm}".encode("utf-8")).hexdigest()


def generate_backup_codes(count: int = BACKUP_CODE_COUNT) -> tuple[list[str], list[str]]:
    """Return (plaintext_display_codes, sha256_hashes)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # omits 0/O/1/I for readability
    plain: list[str] = []
    hashes: list[str] = []
    for _ in range(count):
        raw = "".join(secrets.choice(alphabet) for _ in range(8))
        formatted = f"{raw[:4]}-{raw[4:]}"
        plain.append(formatted)
        hashes.append(hash_backup_code(formatted))
    return plain, hashes


def consume_backup_code(stored_hashes: list[str], candidate: str) -> tuple[bool, list[str]]:
    """Verify and consume a single-use backup code. Returns (matched, remaining_hashes)."""
    norm = _normalize_backup_code(candidate)
    if len(norm) < 6 or not stored_hashes:
        return False, list(stored_hashes or [])
    cand_hash = hash_backup_code(norm)
    remaining: list[str] = []
    matched = False
    for h in stored_hashes:
        if not matched and isinstance(h, str) and hmac.compare_digest(h, cand_hash):
            matched = True
            continue
        remaining.append(h)
    return matched, remaining
