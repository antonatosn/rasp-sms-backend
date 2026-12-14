from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

from argon2 import PasswordHasher, Type
import pytest

from app.auth import hash_password, verify_password, verify_password_and_rehash
from app.config import settings
from app.services.multipart import build_fuzzy_search_params, score_text_search
from app.services.sms_crypto import (
    ENC_PREFIX,
    SmsDecryptionError,
    decrypt_sms_text,
    decrypt_sms_text_safe,
    encrypt_existing_sms_rows,
    encrypt_sms_text,
    generate_sms_encryption_key,
    is_encrypted_value,
    is_sms_encryption_enabled,
    reset_sms_crypto_cache,
)


def test_argon2id_hash_and_transparent_rehash():
    pw = "SuperSecret#2026!"
    h = hash_password(pw)
    assert h.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    assert verify_password(h, pw) is True
    assert verify_password(h, "wrong-password") is False
    assert verify_password("not-a-valid-hash", pw) is False

    # Current params should not trigger rehash
    ok, upgraded = verify_password_and_rehash(h, pw)
    assert ok is True
    assert upgraded is None

    # Weaker legacy Argon2id params should transparently upgrade on login
    weak_ph = PasswordHasher(time_cost=1, memory_cost=16384, parallelism=1, type=Type.ID)
    weak_hash = weak_ph.hash(pw)
    ok2, upgraded2 = verify_password_and_rehash(weak_hash, pw)
    assert ok2 is True
    assert upgraded2 is not None
    assert upgraded2.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    assert verify_password(upgraded2, pw) is True


def test_sms_aes256gcm_encrypt_decrypt_aad_tamper_and_rotation():
    key1 = generate_sms_encryption_key()
    key2 = generate_sms_encryption_key()

    # Disabled when unset -> passthrough
    with patch.object(settings, "sms_encryption_key", ""):
        reset_sms_crypto_cache()
        assert is_sms_encryption_enabled() is False
        assert encrypt_sms_text("Καλημέρα 10€", table="inbox") == "Καλημέρα 10€"
        assert decrypt_sms_text("Καλημέρα 10€", table="inbox") == "Καλημέρα 10€"

    # Enabled with key1
    with patch.object(settings, "sms_encryption_key", key1):
        reset_sms_crypto_cache()
        assert is_sms_encryption_enabled() is True
        assert encrypt_sms_text("", table="inbox") == ""

        plain = "ΔΩΡΟ 20GB & 10€ 🚀 OTP: 532785"
        ct1 = encrypt_sms_text(plain, table="inbox")
        ct2 = encrypt_sms_text(plain, table="inbox")
        assert is_encrypted_value(ct1)
        assert ct1.startswith(ENC_PREFIX)
        assert ct1 != ct2  # random 96-bit nonce per encryption
        assert plain not in ct1

        # Idempotent if called on already encrypted string
        assert encrypt_sms_text(ct1, table="inbox") == ct1

        # Decrypt round-trip
        assert decrypt_sms_text(ct1, table="inbox") == plain

        # Legacy unencrypted rows still pass through cleanly during migration
        assert decrypt_sms_text("legacy plain sms", table="inbox") == "legacy plain sms"

        # Table-scoped AAD prevents cross-table ciphertext substitution
        with pytest.raises(SmsDecryptionError):
            decrypt_sms_text(ct1, table="outbound_message")

        # Tampered ciphertext fails GCM authentication tag
        tampered = ct1[:-2] + ("AA" if ct1[-2:] != "AA" else "BB")
        with pytest.raises(SmsDecryptionError):
            decrypt_sms_text(tampered, table="inbox")
        assert "check SMS_ENCRYPTION_KEY" in decrypt_sms_text_safe(tampered, table="inbox")

    # Key rotation: key2 is primary, key1 is fallback -> decrypts old ct1, encrypts new with key2
    with patch.object(settings, "sms_encryption_key", f"{key2},{key1}"):
        reset_sms_crypto_cache()
        assert decrypt_sms_text(ct1, table="inbox") == plain
        ct_new = encrypt_sms_text(plain, table="inbox")
        assert decrypt_sms_text(ct_new, table="inbox") == plain

    # Dropping key1: ct_new still decrypts with key2 alone, ct1 fails
    with patch.object(settings, "sms_encryption_key", key2):
        reset_sms_crypto_cache()
        assert decrypt_sms_text(ct_new, table="inbox") == plain
        with pytest.raises(SmsDecryptionError):
            decrypt_sms_text(ct1, table="inbox")

    reset_sms_crypto_cache()


def test_python_fuzzy_search_matches_greek_homoglyphs_and_typos():
    q_norm, _, threshold = build_fuzzy_search_params("δωρο vodafone")
    matched, is_exact, score = score_text_search(q_norm, threshold, "CUinfo ΔΩPO Vodafone 10GB")
    assert matched is True
    assert is_exact is True
    assert score == 1.0

    # Fuzzy typo tolerance
    q_norm2, _, threshold2 = build_fuzzy_search_params("vodafon")
    matched2, is_exact2, score2 = score_text_search(q_norm2, threshold2, "ΔIKTYO Vodafone GR")
    assert matched2 is True
    assert score2 >= threshold2

    # Non-match
    q_norm3, _, threshold3 = build_fuzzy_search_params("cosmote")
    matched3, _, _ = score_text_search(q_norm3, threshold3, "CUinfo ΔΩΡΟ 20GB")
    assert matched3 is False


def test_encrypt_existing_sms_rows_migration_helper():
    key = generate_sms_encryption_key()

    async def _run():
        mock_cur = MagicMock()
        mock_cur.execute = AsyncMock()
        mock_cur.fetchall = AsyncMock(
            side_effect=[
                # inbox
                [
                    {"ID": 1, "Text": "00480069", "TextDecoded": "Hi Greek ΔΩΡΟ"},
                    {"ID": 2, "Text": "", "TextDecoded": encrypt_sms_text("already", table="inbox")},
                ],
                # sentitems
                [{"ID": 10, "SequencePosition": 1, "Text": "004F004B", "TextDecoded": "OK"}],
                # outbound_message
                [{"id": 5, "text_decoded": "BAL"}],
                # outbox
                [],
                # outbox_multipart
                [],
            ]
        )

        class _CurCM:
            async def __aenter__(self):
                return mock_cur

            async def __aexit__(self, *args):
                return False

        mock_conn = MagicMock()
        mock_conn.cursor = lambda: _CurCM()
        mock_conn.commit = AsyncMock()

        stats = await encrypt_existing_sms_rows(mock_conn)
        assert stats["inbox"] == 1
        assert stats["inbox_raw_text_cleared"] == 1
        assert stats["sentitems"] == 1
        assert stats["sentitems_raw_text_cleared"] == 1
        assert stats["outbound_message"] == 1
        assert mock_conn.commit.await_count == 1

    with patch.object(settings, "sms_encryption_key", key):
        reset_sms_crypto_cache()
        asyncio.run(_run())
    reset_sms_crypto_cache()


def test_totp_mfa_replay_guard_and_backup_codes():
    from app.services.totp_service import (
        build_otpauth_uri,
        clear_totp_replay_guard,
        compute_totp,
        consume_backup_code,
        generate_backup_codes,
        generate_totp_secret,
        verify_totp_code,
    )

    clear_totp_replay_guard()
    secret = generate_totp_secret()
    assert len(secret) == 32
    uri = build_otpauth_uri(secret, "admin")
    assert uri.startswith("otpauth://totp/RaspSMS:admin?secret=")

    now_ts = 1_800_000_000.0
    code = compute_totp(secret, for_time=now_ts)
    assert len(code) == 6 and code.isdigit()
    assert verify_totp_code(secret, code, user_id=99, for_time=now_ts) is True
    # Replay of same step for same user must be rejected
    assert verify_totp_code(secret, code, user_id=99, for_time=now_ts) is False
    # Next step succeeds
    next_code = compute_totp(secret, for_time=now_ts + 30.0)
    assert verify_totp_code(secret, next_code, user_id=99, for_time=now_ts + 30.0) is True
    clear_totp_replay_guard(99)

    plain_codes, hashed_codes = generate_backup_codes(8)
    assert len(plain_codes) == 8
    ok, rem = consume_backup_code(hashed_codes, plain_codes[0])
    assert ok is True
    assert len(rem) == 7
    # Single-use: second attempt fails
    ok2, rem2 = consume_backup_code(rem, plain_codes[0])
    assert ok2 is False
    assert len(rem2) == 7


def test_login_lockout_ssrf_csrf_and_log_redaction():
    import logging
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.auth import (
        CurrentUser,
        check_login_lockout,
        clear_login_failures,
        get_current_user,
        record_login_failure,
        reset_login_lockouts,
    )
    from app.main import RedactTokenQueryFilter, app as main_app
    from app.routers import messages as messages_router
    from app.routers import push as push_router
    from app.routers import sims as sims_router
    from app.services.notification_crypto import validate_external_url

    # 1. Per-username lockout
    reset_login_lockouts()
    for i in range(4):
        cnt, lock = record_login_failure("brute_user")
        assert cnt == i + 1 and lock == 0
    cnt, lock = record_login_failure("brute_user")
    assert cnt == 5 and lock >= 60
    assert check_login_lockout("brute_user") > 0
    clear_login_failures("brute_user")
    assert check_login_lockout("brute_user") == 0

    # 2. SSRF validation (require_https + private/loopback/DNS resolution)
    with pytest.raises(ValueError):
        validate_external_url("http://127.0.0.1:8000/api", allow_private=False, require_https=True)
    with pytest.raises(ValueError):
        validate_external_url("https://169.254.169.254/latest/meta-data", allow_private=True, require_https=True)
    with pytest.raises(ValueError):
        validate_external_url("https://localhost/internal", allow_private=False, require_https=True)
    with patch(
        "app.services.notification_crypto.socket.getaddrinfo",
        return_value=[(2, 1, 6, "", ("127.0.0.1", 443))],
    ):
        with pytest.raises(ValueError):
            validate_external_url("https://rebind.evil.test/hook", allow_private=False, require_https=True)
    with patch(
        "app.services.notification_crypto.socket.getaddrinfo",
        return_value=[(2, 1, 6, "", ("142.250.185.14", 443))],
    ):
        assert validate_external_url("https://fcm.googleapis.com/fcm/send/abc", allow_private=False, require_https=True)

    # 3. Web Push subscribe rejects SSRF endpoint
    test_app = FastAPI()
    test_app.include_router(push_router.router)
    test_app.include_router(messages_router.router)
    test_app.include_router(sims_router.router)
    non_admin = CurrentUser(id=2, username="vasia", role="user", allowed_sims=["6934941181"])
    test_app.dependency_overrides[get_current_user] = lambda: non_admin
    tc = TestClient(test_app)

    r_ssrf = tc.post(
        "/api/push/subscribe",
        json={"endpoint": "http://127.0.0.1:8000/secret", "p256dh": "A" * 24, "auth": "B" * 16},
    )
    assert r_ssrf.status_code == 400

    # 4. Non-admin cannot modify global SMS templates or hard-reset SIM hardware
    r_tpl = tc.post("/api/sms-templates", json={"label": "Hack", "body": "x"})
    assert r_tpl.status_code == 403
    r_hr = tc.post("/api/sims/6934941181/hard-reset")
    assert r_hr.status_code == 403

    # 5. CSRF Origin / Sec-Fetch-Site middleware on main_app
    mc = TestClient(main_app)
    r_csrf = mc.post(
        "/api/auth/logout",
        cookies={settings.session_cookie_name: "fake-session"},
        headers={"Origin": "https://evil.example.com", "Host": "sms.nanto.gr"},
    )
    assert r_csrf.status_code == 403
    r_sfs = mc.post(
        "/api/auth/logout",
        cookies={settings.session_cookie_name: "fake-session"},
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert r_sfs.status_code == 403

    # 6. Log token redaction filter
    flt = RedactTokenQueryFilter()
    rec = logging.LogRecord(
        "uvicorn.error",
        logging.INFO,
        "",
        0,
        'WebSocket %s [accepted]',
        ("/api/esp32/ws?node_id=tcall-1&token=tcall_SUPERSECRET123",),
        None,
    )
    flt.filter(rec)
    assert "SUPERSECRET123" not in rec.getMessage()
    assert "token=REDACTED" in rec.getMessage()
