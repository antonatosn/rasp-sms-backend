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


def test_encrypt_existing_sms_rows_migration_helper(caplog):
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
                # esp32_sim_archive (U1)
                [{"id": 9, "raw_pdu": "00040A", "text_decoded": "Archived OTP 4242"}],
                # notification_delivery (U9 & V2)
                [
                    {
                        "id": 12,
                        "event_payload": {
                            "event_type": "sms.received",
                            "payload": {"sender": "+3069000000", "text": "Secret OTP 9999"},
                        },
                        "response_snippet": '{"ok":true,"result":{"text":"Secret OTP 9999"}}',
                        "error_message": None,
                    }
                ],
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
        assert stats["esp32_sim_archive"] == 1
        assert stats["notification_delivery"] == 1
        assert mock_conn.commit.await_count == 1
        # Verify V2: notification_delivery UPDATE encrypted response_snippet
        nd_updates = [
            call.args[1]
            for call in mock_cur.execute.call_args_list
            if "UPDATE notification_delivery" in str(call.args[0])
        ]
        assert len(nd_updates) == 1
        assert "Secret OTP 9999" not in str(nd_updates[0][1])
        assert str(nd_updates[0][1]).startswith("enc:v1:")
        assert decrypt_sms_text_safe(nd_updates[0][1], table="notification_delivery") == (
            '{"ok":true,"result":{"text":"Secret OTP 9999"}}'
        )

        # U9 & V2: notification_service encrypts text & sender in event_payload AND response_snippet/error_message
        from app.services.notification_providers import DeliveryResult, NotificationEvent
        from app.services.notification_service import (
            NotificationService,
            _deserialize_stored_event,
            _serialize_event_payload_for_storage,
        )

        ev = NotificationEvent(
            event_type="sms.received",
            phone_id="1001",
            sim_label="SIM 1",
            payload={"sender": "+306912345678", "text": "Bank OTP 771122"},
        )
        stored_json = _serialize_event_payload_for_storage(ev)
        assert "Bank OTP 771122" not in stored_json
        assert "+306912345678" not in stored_json
        assert "enc:v1:" in stored_json
        restored = _deserialize_stored_event(stored_json, fallback_event_type="sms.received", fallback_phone_id="1001")
        assert restored.payload["text"] == "Bank OTP 771122"
        assert restored.payload["sender"] == "+306912345678"

        # Verify _attempt_delivery encrypts response_snippet/error_message and list_deliveries decrypts them
        svc = NotificationService()
        cur_v2 = MagicMock()
        cur_v2.execute = AsyncMock()
        cur_v2.fetchone = AsyncMock(return_value={"total": 1})
        stored_rows: list[dict] = []
        channel_updates: list[tuple] = []

        async def _capture_exec(sql, params=None):
            if "UPDATE notification_delivery" in str(sql) and params:
                assert "Bank OTP 771122" not in str(params[3])
                assert "Bank OTP 771122" not in str(params[4])
                assert str(params[4]).startswith("enc:v1:")
                stored_rows.append(
                    {
                        "id": 99,
                        "channel_id": 1,
                        "channel_name": "TG",
                        "channel_type": "telegram",
                        "event_type": "sms.received",
                        "phone_id": "1001",
                        "status": params[0],
                        "attempts": params[1],
                        "max_attempts": 1,
                        "http_status": params[2],
                        "error_message": params[3],
                        "response_snippet": params[4],
                        "next_retry_at": None,
                        "created_at": None,
                        "sent_at": None,
                    }
                )
            elif "UPDATE notification_channel" in str(sql) and params:
                channel_updates.append(params)

        cur_v2.execute.side_effect = _capture_exec
        cur_v2.fetchall = AsyncMock(side_effect=lambda: stored_rows)

        class _CurCM2:
            async def __aenter__(self):
                return cur_v2

            async def __aexit__(self, *args):
                return False

        conn_v2 = MagicMock()
        conn_v2.cursor = lambda: _CurCM2()
        conn_v2.commit = AsyncMock()

        class _ConnCM2:
            async def __aenter__(self):
                return conn_v2

            async def __aexit__(self, *args):
                return False

        import logging

        with (
            caplog.at_level(logging.WARNING, logger="sms.notifications"),
            patch("app.services.notification_service.get_conn", lambda: _ConnCM2()),
            patch(
                "app.services.notification_service.deliver_to_provider",
                new_callable=AsyncMock,
                return_value=DeliveryResult(
                    ok=False,
                    http_status=400,
                    response_snippet="Echo Bank OTP 771122",
                    error_message="HTTP 400: Echo Bank OTP 771122",
                ),
            ),
        ):
            await svc._attempt_delivery(
                99,
                {"id": 1, "channel_type": "webhook", "config": {}, "secret_config_enc": ""},
                ev,
                current_attempts=0,
                max_attempts=1,
            )
            listed = await svc.list_deliveries(channel_id=1)
        assert listed["items"][0]["response_snippet"] == "Echo Bank OTP 771122"
        assert listed["items"][0]["error_message"] == "HTTP 400: Echo Bank OTP 771122"
        # W2: notification_channel.last_error and warning logs must never contain raw echoed SMS body
        assert len(channel_updates) == 1
        assert channel_updates[0][1] == "webhook delivery failed (HTTP 400)"
        assert "Bank OTP 771122" not in str(channel_updates[0][1])
        assert any("webhook delivery failed (HTTP 400)" in rec.message for rec in caplog.records)
        assert all("Bank OTP 771122" not in rec.message for rec in caplog.records)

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
    non_admin = CurrentUser(id=2, username="testuser", role="user", allowed_sims=["6900000101"])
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
    r_hr = tc.post("/api/sims/6900000101/hard-reset")
    assert r_hr.status_code == 403

    # 5. CSRF Origin / Sec-Fetch-Site middleware on main_app
    mc = TestClient(main_app)
    r_csrf = mc.post(
        "/api/auth/logout",
        cookies={settings.session_cookie_name: "fake-session"},
        headers={"Origin": "https://evil.example.com", "Host": "sms.example.com"},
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


def test_ensure_initial_admin_requires_explicit_password():
    from contextlib import asynccontextmanager
    from app.auth import ensure_initial_admin

    async def _run():
        # 1. Empty DB + blank password -> fail closed
        cur1 = MagicMock()
        cur1.execute = AsyncMock()
        cur1.fetchone = AsyncMock(side_effect=[None, None])
        conn1 = MagicMock()
        conn1.commit = AsyncMock()
        conn1.cursor = lambda: AsyncMock(
            __aenter__=AsyncMock(return_value=cur1), __aexit__=AsyncMock(return_value=False)
        )

        @asynccontextmanager
        async def _cm1():
            yield conn1

        with patch("app.auth.get_conn", _cm1), patch.object(settings, "initial_admin_password", ""):
            with pytest.raises(RuntimeError, match="INITIAL_ADMIN_PASSWORD"):
                await ensure_initial_admin()
            assert conn1.commit.await_count == 0

        # 2. Existing admin + blank password -> succeeds without bootstrap
        cur2 = MagicMock()
        cur2.execute = AsyncMock()
        cur2.fetchone = AsyncMock(side_effect=[None, {"id": 1}])
        conn2 = MagicMock()
        conn2.commit = AsyncMock()
        conn2.cursor = lambda: AsyncMock(
            __aenter__=AsyncMock(return_value=cur2), __aexit__=AsyncMock(return_value=False)
        )

        @asynccontextmanager
        async def _cm2():
            yield conn2

        with patch("app.auth.get_conn", _cm2), patch.object(settings, "initial_admin_password", ""):
            await ensure_initial_admin()
            assert conn2.commit.await_count == 0

        # 3. Empty DB + configured password -> creates Argon2id admin
        cur3 = MagicMock()
        cur3.execute = AsyncMock()
        cur3.fetchone = AsyncMock(return_value=None)
        conn3 = MagicMock()
        conn3.commit = AsyncMock()
        conn3.cursor = lambda: AsyncMock(
            __aenter__=AsyncMock(return_value=cur3), __aexit__=AsyncMock(return_value=False)
        )

        @asynccontextmanager
        async def _cm3():
            yield conn3

        with (
            patch("app.auth.get_conn", _cm3),
            patch.object(settings, "initial_admin_password", "StrongBootstrap#2026"),
        ):
            await ensure_initial_admin()
            assert conn3.commit.await_count == 1

        # 4. Existing active admin + configured initial password -> must NOT recreate deleted default admin
        cur4 = MagicMock()
        cur4.execute = AsyncMock()
        cur4.fetchone = AsyncMock(side_effect=[None, {"id": 1}])
        conn4 = MagicMock()
        conn4.commit = AsyncMock()
        conn4.cursor = lambda: AsyncMock(
            __aenter__=AsyncMock(return_value=cur4), __aexit__=AsyncMock(return_value=False)
        )

        @asynccontextmanager
        async def _cm4():
            yield conn4

        with (
            patch("app.auth.get_conn", _cm4),
            patch.object(settings, "initial_admin_password", "StrongBootstrap#2026"),
        ):
            await ensure_initial_admin()
            assert conn4.commit.await_count == 0

    asyncio.run(_run())


def test_mfa_endpoints_audit_log_and_admin_reset():
    from contextlib import asynccontextmanager
    from datetime import datetime, timezone
    from types import SimpleNamespace
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.auth import CurrentUser, get_current_user, record_login_failure, require_admin, reset_login_lockouts
    from app.routers import auth as auth_router
    from app.routers import system as system_router
    from app.routers import users as users_router
    from app.services import audit_service
    from app.services.totp_service import clear_totp_replay_guard, compute_totp

    clear_totp_replay_guard(1)
    reset_login_lockouts()

    # In-memory simulated app_user state for user id=1
    pw_plain = "AdminSuperPass#2026"
    state = {
        "id": 1,
        "username": "admin",
        "password_hash": hash_password(pw_plain),
        "role": "admin",
        "is_active": True,
        "totp_enabled": False,
        "totp_secret_enc": "",
        "totp_pending_secret_enc": "",
        "totp_backup_hashes": [],
    }
    audit_rows: list[dict] = []

    class _FakeCur:
        def __init__(self):
            self._one = None
            self._all: list = []

        async def execute(self, sql: str, params=None):
            s = " ".join(sql.split()).lower()
            p = params or ()
            if "from app_user where username" in s:
                self._one = dict(state) if p and p[0] == state["username"] else None
            elif "select id, username from app_user where id" in s:
                self._one = {"id": state["id"], "username": state["username"]} if p and p[0] == state["id"] else None
            elif "from app_user where id" in s:
                if "totp_pending_secret_enc" in s:
                    self._one = {"pending": state["totp_pending_secret_enc"]}
                else:
                    self._one = dict(state)
            elif "update app_user set totp_pending_secret_enc" in s:
                state["totp_pending_secret_enc"] = p[0]
            elif "set totp_secret_enc = %s" in s:
                state["totp_secret_enc"] = p[0]
                state["totp_pending_secret_enc"] = ""
                state["totp_enabled"] = True
                import json as _json

                state["totp_backup_hashes"] = _json.loads(p[1])
            elif "set totp_enabled = false" in s:
                state["totp_enabled"] = False
                state["totp_secret_enc"] = ""
                state["totp_pending_secret_enc"] = ""
                state["totp_backup_hashes"] = []
            elif "set totp_backup_hashes = %s::jsonb" in s:
                import json as _json

                state["totp_backup_hashes"] = _json.loads(p[0])
            elif "insert into security_audit_log" in s:
                audit_rows.append(
                    {
                        "id": len(audit_rows) + 1,
                        "created_at": datetime.now(timezone.utc),
                        "event_type": p[0],
                        "severity": p[1],
                        "actor_user_id": p[2],
                        "actor_username": p[3],
                        "client_ip": p[4],
                        "target": p[5],
                        "detail": p[6],
                        "meta": {},
                    }
                )
            elif "from security_audit_log" in s:
                self._all = list(reversed(audit_rows))
            elif "from sim order by" in s:
                self._all = [{"phone_id": "1000000001"}]
            else:
                self._one = None
                self._all = []

        async def fetchone(self):
            return self._one

        async def fetchall(self):
            return self._all

    @asynccontextmanager
    async def _fake_conn():
        conn = MagicMock()
        conn.commit = AsyncMock()
        conn.cursor = lambda: AsyncMock(
            __aenter__=AsyncMock(return_value=_FakeCur()),
            __aexit__=AsyncMock(return_value=False),
        )
        yield conn

    # Test extract_client_ip branches
    assert audit_service.extract_client_ip(None) == ""
    assert (
        audit_service.extract_client_ip(SimpleNamespace(headers={"x-forwarded-for": "1.2.3.4, 10.0.0.1"}, client=None))
        == "1.2.3.4"
    )
    assert audit_service.extract_client_ip(SimpleNamespace(headers={"x-real-ip": "5.6.7.8"}, client=None)) == "5.6.7.8"
    assert audit_service.extract_client_ip(SimpleNamespace(headers={}, client=None)) == ""
    both = SimpleNamespace(headers={"x-forwarded-for": "forged, real", "x-real-ip": "real"}, client=None)
    assert audit_service.extract_client_ip(both) == "real"

    test_app = FastAPI()
    test_app.include_router(auth_router.router)
    test_app.include_router(users_router.router)
    test_app.include_router(system_router.router)
    admin_user = CurrentUser(id=1, username="admin", role="admin", allowed_sims=["1000000001"], totp_enabled=False)
    test_app.dependency_overrides[get_current_user] = lambda: admin_user
    test_app.dependency_overrides[require_admin] = lambda: admin_user
    tc = TestClient(test_app)

    with (
        patch("app.routers.auth.get_conn", _fake_conn),
        patch("app.routers.users.get_conn", _fake_conn),
        patch("app.auth.get_conn", _fake_conn),
        patch("app.services.audit_service.get_conn", _fake_conn),
        patch("app.routers.auth.create_session", AsyncMock(return_value=("tok123", datetime.now(timezone.utc)))),
        patch("app.routers.auth.revoke_other_sessions", AsyncMock(return_value=1)),
        patch("app.routers.users.revoke_other_sessions", AsyncMock(return_value=2)),
        patch("app.services.notification_service.notification_service.emit_event", AsyncMock()),
    ):
        # 1. MFA status initially disabled
        st0 = tc.get("/api/auth/mfa/status")
        assert st0.status_code == 200 and st0.json() == {"enabled": False, "backup_codes_remaining": 0}

        # Enable before setup fails cleanly
        assert tc.post("/api/auth/mfa/enable", json={"code": "123456"}).status_code == 400

        # 2. Setup + enable MFA
        setup_res = tc.post("/api/auth/mfa/setup")
        assert setup_res.status_code == 200
        secret = setup_res.json()["secret"]
        assert tc.post("/api/auth/mfa/enable", json={"code": "000000"}).status_code == 400

        valid_code = compute_totp(secret)
        en_res = tc.post("/api/auth/mfa/enable", json={"code": valid_code})
        assert en_res.status_code == 200
        backups = en_res.json()["backup_codes"]
        assert len(backups) == 8

        st1 = tc.get("/api/auth/mfa/status")
        assert st1.status_code == 200 and st1.json() == {"enabled": True, "backup_codes_remaining": 8}

        # 3. Login with MFA enabled: no code -> 200 mfa_required; wrong code -> 401; backup code -> 200
        r_prompt = tc.post("/api/auth/login", json={"username": "admin", "password": pw_plain})
        assert r_prompt.status_code == 200 and r_prompt.json()["mfa_required"] is True

        r_bad_mfa = tc.post("/api/auth/login", json={"username": "admin", "password": pw_plain, "totp_code": "000000"})
        assert r_bad_mfa.status_code == 401

        r_backup = tc.post("/api/auth/login", json={"username": "admin", "password": pw_plain, "totp_code": backups[0]})
        assert r_backup.status_code == 200
        assert len(state["totp_backup_hashes"]) == 7

        # 4. Login lockout returns 429
        for _ in range(5):
            record_login_failure("locked_user")
        r_lock = tc.post("/api/auth/login", json={"username": "locked_user", "password": "any"})
        assert r_lock.status_code == 429
        reset_login_lockouts()

        # 5. Disable MFA (wrong pw -> 400, wrong code -> 400, valid backup -> 200, already disabled -> 200)
        assert tc.post("/api/auth/mfa/disable", json={"current_password": "wrong", "code": backups[1]}).status_code == 400
        assert tc.post("/api/auth/mfa/disable", json={"current_password": pw_plain, "code": "000000"}).status_code == 400
        r_dis = tc.post("/api/auth/mfa/disable", json={"current_password": pw_plain, "code": backups[1]})
        assert r_dis.status_code == 200 and r_dis.json()["enabled"] is False
        r_dis2 = tc.post("/api/auth/mfa/disable", json={"current_password": pw_plain, "code": "000000"})
        assert r_dis2.status_code == 200 and r_dis2.json()["enabled"] is False

        # The cookie is "Secure" with https only. Without TLS the browser would not keep it, and nobody could log in
        creds = {"username": "admin", "password": pw_plain}
        for scheme in ("http", "https"):
            r_ok = TestClient(test_app, base_url=f"{scheme}://testserver").post("/api/auth/login", json=creds)
            assert r_ok.status_code == 200 and ("secure" in r_ok.headers["set-cookie"].lower()) is (scheme == "https")

        # 6. Admin reset MFA endpoint (404 + 200)
        assert tc.post("/api/users/999/reset-mfa").status_code == 404
        r_rst = tc.post("/api/users/1/reset-mfa")
        assert r_rst.status_code == 200 and r_rst.json()["username"] == "admin"

        # 7. Security audit log endpoint
        r_aud = tc.get("/api/system/security-audit?limit=50")
        assert r_aud.status_code == 200
        assert len(r_aud.json()["items"]) >= 4


def test_password_change_removes_push_subscriptions():
    from contextlib import asynccontextmanager

    from app.auth import revoke_other_sessions

    cur = MagicMock()

    async def _execute(sql, params=()):
        cur.rowcount = 3 if "app_session" in sql else 5

    cur.execute = AsyncMock(side_effect=_execute)
    conn = MagicMock()
    conn.commit = AsyncMock()
    conn.cursor = lambda: AsyncMock(__aenter__=AsyncMock(return_value=cur), __aexit__=AsyncMock(return_value=False))

    @asynccontextmanager
    async def _cm():
        yield conn

    with patch("app.auth.get_conn", _cm):
        for token in ("current-token", None):
            cur.execute.reset_mock()
            assert asyncio.run(revoke_other_sessions(7, keep_raw_token=token)) == 3
            calls = [c.args for c in cur.execute.await_args_list]
            assert ("DELETE FROM push_subscription WHERE user_id = %s", (7,)) in calls


def test_session_is_valid_checks_active_session():
    from contextlib import asynccontextmanager

    from app.auth import session_is_valid

    cur = MagicMock()
    cur.execute = AsyncMock()
    cur.fetchone = AsyncMock(side_effect=[{"?column?": 1}, None])
    conn = MagicMock()
    conn.cursor = lambda: AsyncMock(__aenter__=AsyncMock(return_value=cur), __aexit__=AsyncMock(return_value=False))

    @asynccontextmanager
    async def _cm():
        yield conn

    assert asyncio.run(session_is_valid(None)) is False
    assert asyncio.run(session_is_valid("")) is False
    with patch("app.auth.get_conn", _cm):
        assert asyncio.run(session_is_valid("tok-valid")) is True
        assert asyncio.run(session_is_valid("tok-revoked")) is False


def test_event_stream_ends_when_the_session_ends():
    from app.auth import CurrentUser
    from app.routers import events

    async def _run():
        user = CurrentUser(id=1, username="admin", role="admin", allowed_sims=[])
        req = MagicMock()
        req.is_disconnected = AsyncMock(return_value=False)
        before = len(events.hub._subscribers)
        check = AsyncMock(side_effect=[RuntimeError("database away"), True, False])
        with patch.object(events, "SESSION_CHECK_SEC", 0.0), patch.object(events, "session_is_valid", check):
            stream = (await events.sse_events(req, user)).body_iterator
            assert '"type": "connected"' in await anext(stream)
            for _ in range(2):
                events.hub.broadcast({"type": "inbox_new", "phone_id": "simA"})
                assert '"type": "inbox_new"' in await anext(stream)
            events.hub.broadcast({"type": "inbox_new", "phone_id": "simA"})
            with pytest.raises(StopAsyncIteration):
                await anext(stream)
        assert len(events.hub._subscribers) == before

    asyncio.run(_run())


def test_ai2_security_audit_events_coverage():
    from contextlib import asynccontextmanager
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.auth import CurrentUser, get_current_user, require_admin
    from app.routers import agents as agents_router
    from app.routers import esp32 as esp32_router
    from app.routers import notifications as notifications_router
    from app.routers import push as push_router
    from app.routers import sims as sims_router

    recorded: list[tuple[str, dict]] = []

    async def _capture(event_type: str, **kwargs):
        recorded.append((event_type, kwargs))

    push_state: dict[str, int] = {}
    sim_row = {
        "phone_id": "1000000001",
        "forward_enabled": True,
        "forward_emails": ["bob@example.com"],
        "forward_sender": "relay@example.com",
    }

    class _PushCur:
        def __init__(self):
            self._one = None

        async def execute(self, sql: str, params=()):
            q = " ".join(sql.split()).lower()
            if q.startswith("select user_id from push_subscription"):
                uid = push_state.get(params[0])
                self._one = {"user_id": uid} if uid is not None else None
            elif q.startswith("insert into push_subscription"):
                push_state[params[1]] = params[0]
                self._one = {"id": 11}
            elif q.startswith("select * from sim where phone_id"):
                self._one = dict(sim_row)
            elif q.startswith("update sim set forward_"):
                sim_row[q.split()[3]] = params[0]
                self._one = None
            else:
                self._one = None

        async def fetchone(self):
            return self._one

    @asynccontextmanager
    async def _fake_conn():
        conn = MagicMock()
        conn.commit = AsyncMock()
        conn.cursor = lambda: AsyncMock(__aenter__=AsyncMock(return_value=_PushCur()), __aexit__=AsyncMock(return_value=False))
        yield conn

    test_app = FastAPI()
    test_app.include_router(sims_router.router)
    test_app.include_router(notifications_router.router)
    test_app.include_router(push_router.router)
    test_app.include_router(agents_router.router)
    test_app.include_router(esp32_router.router)

    admin_user = CurrentUser(id=1, username="admin", role="admin", allowed_sims=["1000000001"])
    test_app.dependency_overrides[get_current_user] = lambda: admin_user
    test_app.dependency_overrides[require_admin] = lambda: admin_user
    tc = TestClient(test_app)

    headers = {"X-Real-IP": "198.51.100.10", "X-Forwarded-For": "203.0.113.99, 198.51.100.10"}

    with (
        patch("app.routers.sims.get_conn", _fake_conn),
        patch("app.routers.push.get_conn", _fake_conn),
        patch("app.routers.push.ensure_push_tables", AsyncMock()),
        patch(
            "app.routers.push.validate_external_url",
            side_effect=lambda u, **_kw: u,
        ),
        patch("app.routers.sims.modem_manager.send_at_command", AsyncMock(return_value={"ok": True, "response": "OK"})),
        patch("app.routers.notifications.notification_service.create_channel", AsyncMock(return_value={"id": 42, "name": "Ops"})),
        patch("app.routers.notifications.notification_service.update_channel", AsyncMock(return_value={"id": 42, "enabled": False})),
        patch("app.routers.notifications.notification_service.delete_channel", AsyncMock(return_value=True)),
        patch(
            "app.routers.agents.agent_manager.create_enrollment_token",
            AsyncMock(return_value={"ok": True, "id": 5, "token": "agt_secret_tok", "token_prefix": "agt_secr"}),
        ),
        patch("app.routers.agents.agent_manager.revoke_enrollment_token", AsyncMock(return_value=True)),
        patch(
            "app.routers.esp32.esp32_manager.provision_node",
            AsyncMock(return_value={"node_id": "tcall-test", "api_key": "tcall_secret_key"}),
        ),
        patch("app.routers.esp32.esp32_manager.dispatch_command", AsyncMock(return_value={"ok": True})),
        patch("app.routers.sims.record_security_event", side_effect=_capture),
        patch("app.routers.notifications.record_security_event", side_effect=_capture),
        patch("app.routers.push.record_security_event", side_effect=_capture),
        patch("app.routers.agents.record_security_event", side_effect=_capture),
        patch("app.routers.esp32.record_security_event", side_effect=_capture),
    ):
        # 1. SIM forwarding changed (no email address leaked)
        assert (
            tc.patch(
                "/api/sims/1000000001",
                headers=headers,
                json={"forward_enabled": True, "forward_emails": ["alice@example.com"]},
            ).status_code
            == 200
        )
        # Saved again without a change: no second entry
        body = {"color": "#222222", "forward_enabled": True, "forward_emails": ["alice@example.com"]}
        assert tc.patch("/api/sims/1000000001", headers=headers, json=body).status_code == 200
        assert len(recorded) == 1 and "to: a***@example.com" in recorded[0][1]["detail"]
        # 2. SIM AT command sent (no parameter/PIN leaked)
        assert (
            tc.post(
                "/api/sims/1000000001/at-command",
                headers=headers,
                json={"command": "AT+CPIN=9876"},
            ).status_code
            == 200
        )
        # 3. Notification channel created, updated, deleted (no secrets leaked)
        assert (
            tc.post(
                "/api/notifications/channels",
                headers=headers,
                json={"name": "Ops", "channel_type": "webhook", "secrets": {"webhook_url": "https://secret.example/hook"}},
            ).status_code
            == 201
        )
        assert tc.patch("/api/notifications/channels/42", headers=headers, json={"enabled": False}).status_code == 200
        assert tc.delete("/api/notifications/channels/42", headers=headers).status_code == 200

        # 4. Push subscribed for new device -> audited once; re-register same user -> NOT audited again
        push_body = {
            "endpoint": "https://fcm.googleapis.com/fcm/send/secret-device-token",
            "p256dh": "P" * 24,
            "auth": "A" * 16,
        }
        assert tc.post("/api/push/subscribe", headers=headers, json=push_body).status_code == 200
        assert tc.post("/api/push/subscribe", headers=headers, json=push_body).status_code == 200

        # 5. Agent enrollment token created & deleted (no raw token leaked)
        assert tc.post("/api/agents/tokens", headers=headers, json={"label": "Lab"}).status_code == 200
        assert tc.delete("/api/agents/tokens/5", headers=headers).status_code == 200

        # 6. ESP32 node created, command sent, OTA uploaded (no API key or SMS text leaked)
        assert tc.post("/api/esp32/nodes", headers=headers, json={"node_id": "tcall-test"}).status_code == 200
        assert (
            tc.post(
                "/api/esp32/nodes/tcall-test/command",
                headers=headers,
                json={"type": "send_sms", "payload": {"to": "+15550100", "text": "SECRET OTP 9999"}},
            ).status_code
            == 200
        )
        assert (
            tc.post(
                "/api/esp32/nodes/tcall-test/ota-upload",
                headers={**headers, "content-type": "application/octet-stream"},
                content=b"\xe9" * 2048,
            ).status_code
            == 200
        )
        # 7. A command that fails or gets no answer leaves an entry too
        lost = AsyncMock(side_effect=TimeoutError())
        at = {"command": "AT+CCFC=0,3"}
        with (
            patch("app.routers.esp32.esp32_manager.dispatch_command", lost),
            patch("app.routers.sims.modem_manager.send_at_command", lost),
            patch("app.routers.sims.modem_manager.send_ussd", lost),
        ):
            node = "/api/esp32/nodes/b1"
            assert tc.post(f"{node}/command", headers=headers, json={"type": "at", "payload": at}).status_code == 503
            assert tc.post(f"{node}/ota-upload", headers=headers, content=b"\xe9" * 2048).status_code == 503
            assert tc.post("/api/sims/1000000001/at-command", headers=headers, json=at).status_code == 400
            ussd = {"code": "**21*+15550100#"}
            assert tc.post("/api/sims/1000000001/ussd", headers=headers, json=ussd).status_code == 400
    esp32_router._ota_blobs.clear()

    event_types = [ev for ev, _ in recorded]
    assert event_types == [
        "sim_forwarding_updated",
        "sim_at_command_sent",
        "notification_channel_created",
        "notification_channel_updated",
        "notification_channel_deleted",
        "push_subscription_added",
        "agent_token_created",
        "agent_token_deleted",
        "esp32_node_created",
        "esp32_command_sent",
        "esp32_ota_uploaded",
        "esp32_command_sent",
        "esp32_ota_uploaded",
        "sim_at_command_sent",
        "sim_ussd_sent",
    ]
    for _ev, kw in recorded:
        assert kw["client_ip"] == "198.51.100.10"
        blob = f"{kw.get('target', '')} {kw.get('detail', '')}"
        for forbidden in (
            "alice@example.com",
            "9876",
            "secret.example",
            "secret-device-token",
            "agt_secret_tok",
            "tcall_secret_key",
            "SECRET OTP",
            "15550100",
        ):
            assert forbidden not in blob
