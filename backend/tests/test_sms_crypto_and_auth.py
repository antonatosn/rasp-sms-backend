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
