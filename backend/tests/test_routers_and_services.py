from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import json
import os
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

os.environ.setdefault("DISABLE_MODEM_WORKERS", "1")

from fastapi import HTTPException
from fastapi.testclient import TestClient
import psycopg
import pytest

from app.auth import (
    CurrentUser,
    create_session,
    delete_session,
    ensure_initial_admin,
    get_current_user,
    hash_password,
    hash_token,
    require_admin,
    verify_password,
)
from app.config import settings
from app.main import app
from app.routers.events import sse_events
from app.routers.messages import _to_iso
from app.services.events import EventHub
from app.services.forward_service import (
    _send_smtp_sync,
    process_pending_forwards,
    send_test_forward_email,
)
from app.services.multipart import (
    assemble_inbox_rows,
    build_fuzzy_search_params,
    estimate_sms_parts,
    gsm7_Septet_len,
    is_gsm7,
    normalize_search_query,
    parse_udh,
    to_gsm7_translit,
)
from app.services.send_service import normalize_destination, queue_sms


# ---------------------------------------------------------------------------
# 1. Unit tests for app/services/multipart.py & app/services/send_service.py
# ---------------------------------------------------------------------------


def test_multipart_search_and_gsm7_edge_cases():
    assert normalize_search_query("  Καλημέρα   Σάκα ") == "KALHMEPA   SAKA"
    assert build_fuzzy_search_params(None) == (None, None, 1.1)
    assert build_fuzzy_search_params("   ") == (None, None, 1.1)
    assert build_fuzzy_search_params("   \t ") == (None, None, 1.1)

    q2, pat2, th2 = build_fuzzy_search_params("ab")
    assert (q2, pat2, th2) == ("AB", "%AB%", 1.1)

    q3, pat3, th3 = build_fuzzy_search_params("abc")
    assert (q3, pat3, th3) == ("ABC", "%ABC%", 0.50)

    q4, pat4, th4 = build_fuzzy_search_params("vodafone bill")
    assert (q4, pat4, th4) == ("VODAFONE BILL", "%VODAFONE%BILL%", 0.40)

    # Extended GSM-7 characters count as 2 septets each
    ext_str = "^{}\\[~]|€"
    assert is_gsm7(ext_str) is True
    assert gsm7_Septet_len(ext_str) == len(ext_str) * 2
    assert is_gsm7("Hello 🚀") is False

    # 81 Euro signs = 81 chars but 162 septets -> 2 GSM-7 parts
    est_ext = estimate_sms_parts("€" * 81, gsm7_translit=True)
    assert est_ext["encoding"] == "GSM-7"
    assert est_ext["length"] == 162
    assert est_ext["parts"] == 2
    assert est_ext["per_part"] == 153
    assert est_ext["remaining"] == 306 - 162

    # Homoglyph transliteration helper
    assert to_gsm7_translit("«Καλημέρα» – τεστ") == '"KAΛHMEPA" - TEΣT'


def test_parse_udh_and_assemble_edge_cases():
    assert parse_udh(None) is None
    assert parse_udh("") is None
    assert parse_udh("050003") is None  # len < 12
    assert parse_udh("050003ZZZZZZ") is None  # invalid hex
    assert parse_udh("050003AB0205") is None  # part > total (8-bit)
    assert parse_udh("06080412340001") is None  # total == 0 (16-bit)
    assert parse_udh("059903AB0201") is None  # unknown IEI

    t0 = datetime(2026, 10, 18, 10, 0, 0)
    rows = [
        # Single part UCS-2 message
        {
            "ID": 1,
            "RecipientID": "sim1",
            "SenderNumber": "Vodafone",
            "ReceivingDateTime": t0,
            "UDH": "",
            "TextDecoded": "Unicode text",
            "Coding": "Unicode_No_Compression",
            "SMSCNumber": "+4497100000",
            "read_at": t0,
            "forwarded_at": None,
            "imported_from_spool": True,
        },
        # Single part with UDH total_parts == 1
        {
            "ID": 2,
            "RecipientID": "sim1",
            "SenderNumber": "1252",
            "ReceivingDateTime": t0 + timedelta(seconds=1),
            "UDH": "050003AA0101",
            "TextDecoded": "UDH one part",
            "Coding": "Default_No_Compression",
            "SMSCNumber": "",
            "read_at": None,
            "forwarded_at": None,
        },
        # Out-of-order multipart (part 2 arrives before part 1)
        {
            "ID": 3,
            "RecipientID": "sim1",
            "SenderNumber": "+447700000001",
            "ReceivingDateTime": t0 + timedelta(seconds=5),
            "UDH": "06080400FF0202",
            "TextDecoded": "World!",
            "Coding": "Default_No_Compression",
            "read_at": t0,
            "forwarded_at": t0 + timedelta(seconds=10),
        },
        {
            "ID": 4,
            "RecipientID": "sim1",
            "SenderNumber": "+447700000001",
            "ReceivingDateTime": t0 + timedelta(seconds=6),
            "UDH": "06080400FF0201",
            "TextDecoded": "Hello ",
            "Coding": "Default_No_Compression",
            "read_at": t0,
            "forwarded_at": None,
        },
        # Duplicate part number / large time gap triggers flush of incomplete group
        {
            "ID": 5,
            "RecipientID": "sim1",
            "SenderNumber": "+447700000002",
            "ReceivingDateTime": t0 + timedelta(seconds=10),
            "UDH": "050003BB0301",
            "TextDecoded": "Group1-Part1",
            "Coding": "Default_No_Compression",
            "read_at": None,
            "forwarded_at": None,
        },
        {
            "ID": 6,
            "RecipientID": "sim1",
            "SenderNumber": "+447700000002",
            "ReceivingDateTime": t0 + timedelta(seconds=2000),  # > 900s gap
            "UDH": "050003BB0301",
            "TextDecoded": "Group2-Part1",
            "Coding": "Default_No_Compression",
            "read_at": None,
            "forwarded_at": None,
        },
    ]

    assembled = assemble_inbox_rows(rows)
    assert len(assembled) == 5

    m_ucs2 = next(m for m in assembled if m.id == 1)
    assert m_ucs2.coding == "UCS-2"
    assert m_ucs2.is_read is True
    assert m_ucs2.imported_from_spool is True

    m_oo = next(m for m in assembled if m.sender_number == "+447700000001")
    assert m_oo.text == "Hello World!"
    assert m_oo.part_ids == [4, 3]
    assert m_oo.forwarded_at == t0 + timedelta(seconds=10)

    incomplete = [m for m in assembled if m.sender_number == "+447700000002"]
    assert len(incomplete) == 2
    assert incomplete[0].parts_total == 3
    assert incomplete[0].parts_received == 1


def test_normalize_destination_and_to_iso_edges():
    with pytest.raises(ValueError, match="Destination number is required"):
        normalize_destination("   ")

    assert _to_iso(None) is None
    naive_dt = datetime(2026, 10, 18, 12, 30, 0)
    iso_str = _to_iso(naive_dt)
    assert iso_str is not None and "2026-10-18T12:30:00" in iso_str
    aware_dt = datetime(2026, 10, 18, 12, 30, 0, tzinfo=timezone.utc)
    assert _to_iso(aware_dt) == "2026-10-18T12:30:00+00:00"


# ---------------------------------------------------------------------------
# 2. Unit tests for EventHub (app/services/events.py) & SSE (app/routers/events.py)
# ---------------------------------------------------------------------------


def test_event_hub_and_sse_stream():
    async def _run():
        eh = EventHub()
        sub_admin = eh.subscribe(is_admin=True, allowed_sims=[])
        sub_scoped = eh.subscribe(is_admin=False, allowed_sims=["simA"])

        eh.broadcast({"type": "inbox_new", "phone_id": "simB"})
        assert sub_admin.queue.qsize() == 1
        assert sub_scoped.queue.qsize() == 0

        eh.broadcast({"type": "inbox_new", "phone_id": "simA"})
        assert sub_scoped.queue.qsize() == 1

        # Fill queue to test QueueFull handling
        for i in range(105):
            eh.broadcast({"type": "ping", "seq": i})
        assert sub_admin.queue.full()

        eh.unsubscribe(sub_admin)
        eh.unsubscribe(sub_scoped)

        # Test EventHub.start(), _run_loop(), and stop() with mocked psycopg.AsyncConnection
        class FakeNotify:
            def __init__(self, payload: str):
                self.payload = payload

        class FakeConn:
            def __init__(self):
                self.calls = 0

            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            async def execute(self, sql: str):
                return None

            async def notifies(self, timeout: float = 5.0):
                self.calls += 1
                if self.calls == 1:
                    yield FakeNotify(json.dumps({"type": "inbox_new", "phone_id": "simA"}))
                    yield FakeNotify("non-json-payload")
                else:
                    eh._stop.set()
                    raise RuntimeError("Simulated connection drop")

        conn_attempts = 0

        async def fake_connect(*args, **kwargs):
            nonlocal conn_attempts
            conn_attempts += 1
            return FakeConn()

        fwd_calls = 0

        async def fake_forwards(wait_for_multipart_seconds: float = 8.0):
            nonlocal fwd_calls
            fwd_calls += 1
            if fwd_calls == 1:
                raise RuntimeError("Initial sweep error")
            return 0

        with (
            patch("app.services.events.psycopg.AsyncConnection.connect", side_effect=fake_connect),
            patch("app.services.events.process_pending_forwards", side_effect=fake_forwards),
            patch("app.services.events.asyncio.sleep", new_callable=AsyncMock),
        ):
            await eh.start()
            assert eh._task is not None
            await asyncio.wait_for(eh._task, timeout=5.0)
            await eh.stop()
            assert fwd_calls >= 2
            assert conn_attempts >= 1

        # Test /api/events SSE endpoint generator directly
        disconnect_states = iter([False, False, True])
        mock_req = MagicMock()
        mock_req.is_disconnected = AsyncMock(side_effect=lambda: next(disconnect_states, True))
        user = CurrentUser(id=1, username="admin", role="admin", allowed_sims=["simA"])

        resp = await sse_events(mock_req, user)
        body_iter = resp.body_iterator

        first_chunk = await anext(body_iter)
        assert '"type": "connected"' in first_chunk

        # Broadcast an event to the active hub subscriber
        from app.services.events import hub as global_hub

        global_hub.broadcast({"type": "inbox_new", "phone_id": "simA"})
        second_chunk = await anext(body_iter)
        assert '"type": "inbox_new"' in second_chunk

        # Simulate timeout -> keepalive comment
        with patch("app.routers.events.asyncio.wait_for", side_effect=asyncio.TimeoutError):
            third_chunk = await anext(body_iter)
            assert third_chunk == ": keepalive\n\n"

        # Next iteration sees is_disconnected() == True and exits cleanly
        with pytest.raises(StopAsyncIteration):
            await anext(body_iter)

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Unit tests for Email Forwarding (app/services/forward_service.py)
# ---------------------------------------------------------------------------


def test_forward_service_smtp_and_pending_sweeps():
    async def _run():
        # 1. _send_smtp_sync and send_test_forward_email
        with patch("app.services.forward_service.smtplib.SMTP") as mock_smtp_cls:
            mock_server = MagicMock()
            mock_smtp_cls.return_value.__enter__.return_value = mock_server

            _send_smtp_sync("SMS <noreply@example.com>", ["a@example.com", "b@example.com"], "Subj", "Body text")
            assert mock_server.send_message.called

            with pytest.raises(ValueError, match="No recipient email addresses"):
                await send_test_forward_email("6900000000", "SMS <noreply@example.com>", [])

            await send_test_forward_email("6900000000", "SMS <noreply@example.com>", ["a@example.com"])
            assert mock_server.send_message.call_count == 2

        # 2. process_pending_forwards when no unforwarded rows exist
        mock_cur = AsyncMock()
        mock_cur.fetchall = AsyncMock(return_value=[])
        mock_conn = AsyncMock()
        mock_conn.cursor = MagicMock(
            return_value=AsyncMock(__aenter__=AsyncMock(return_value=mock_cur), __aexit__=AsyncMock())
        )

        @asynccontextmanager
        async def fake_get_conn():
            yield mock_conn

        with patch("app.services.forward_service.get_conn", fake_get_conn):
            count_empty = await process_pending_forwards()
            assert count_empty == 0

        # 3. process_pending_forwards with:
        #    - incomplete recent multipart (waits)
        #    - disabled forwarding SIM (marks forwarded_at without sending)
        #    - enabled SIM that succeeds
        #    - enabled SIM that raises SMTP error (records forward_error)
        now_utc = datetime.now(timezone.utc)
        inbox_rows = [
            {
                "ID": 101,
                "ReceivingDateTime": datetime(2026, 10, 18, 12, 0, 0),
                "SenderNumber": "+447711111111",
                "UDH": "050003AA0201",  # part 1 of 2 (incomplete!)
                "TextDecoded": "Part 1 only",
                "RecipientID": "sim_wait",
                "read_at": None,
                "forwarded_at": None,
                "imported_from_spool": False,
                "created_at": now_utc,
            },
            {
                "ID": 102,
                "ReceivingDateTime": datetime(2026, 10, 18, 12, 0, 1),
                "SenderNumber": "+447722222222",
                "UDH": "",
                "TextDecoded": "Disabled SIM msg",
                "RecipientID": "sim_disabled",
                "read_at": None,
                "forwarded_at": None,
                "imported_from_spool": False,
                "created_at": now_utc,
            },
            {
                "ID": 103,
                "ReceivingDateTime": datetime(2026, 10, 18, 12, 0, 2),
                "SenderNumber": "+447733333333",
                "UDH": "",
                "TextDecoded": "Enabled SIM ok msg",
                "RecipientID": "sim_ok",
                "read_at": None,
                "forwarded_at": None,
                "imported_from_spool": False,
                "created_at": now_utc,
            },
            {
                "ID": 104,
                "ReceivingDateTime": datetime(2026, 10, 18, 12, 0, 3),
                "SenderNumber": "+447744444444",
                "UDH": "",
                "TextDecoded": "Enabled SIM fail msg",
                "RecipientID": "sim_fail",
                "read_at": None,
                "forwarded_at": None,
                "imported_from_spool": False,
                "created_at": now_utc,
            },
        ]
        sim_rows = [
            {
                "phone_id": "sim_disabled",
                "forward_enabled": False,
                "forward_emails": ["disabled@example.com"],
                "forward_sender": "SMS <noreply@example.com>",
            },
            {
                "phone_id": "sim_ok",
                "forward_enabled": True,
                "forward_emails": ["ok@example.com"],
                "forward_sender": "SMS <noreply@example.com>",
            },
            {
                "phone_id": "sim_fail",
                "forward_enabled": True,
                "forward_emails": ["fail@example.com"],
                "forward_sender": "",
            },
        ]
        mock_cur.fetchall = AsyncMock(side_effect=[inbox_rows, sim_rows])

        def fake_smtp_send(sender: str, recipients: list[str], subject: str, body: str):
            if "fail@example.com" in recipients:
                raise RuntimeError("SMTP connection refused")

        with (
            patch("app.services.forward_service.get_conn", fake_get_conn),
            patch("app.services.forward_service._send_smtp_sync", side_effect=fake_smtp_send),
        ):
            forwarded = await process_pending_forwards(wait_for_multipart_seconds=30.0)
            assert forwarded == 1
            assert mock_conn.commit.call_count == 3

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 4. Comprehensive Router & Auth & Services Integration Tests
# ---------------------------------------------------------------------------


def test_routers_auth_users_sims_messages_and_health():
    test_sim_id = "9990009990"
    test_imei = "999000999000999"

    with TestClient(app) as client:
        try:
            # 0. Health check
            r_health = client.get("/api/health")
            assert r_health.status_code == 200
            h_json = r_health.json()
            assert h_json["status"] == "ok"
            assert "version" in h_json

            # 1. Test auth helpers & ensure_initial_admin when user doesn't exist
            assert verify_password(hash_password("secret123"), "wrongpass") is False

            async def _test_auth_internals():
                await delete_session(None)
                mock_cur = AsyncMock()
                mock_cur.fetchone = AsyncMock(return_value=None)
                mock_conn = AsyncMock()
                mock_conn.cursor = MagicMock(
                    return_value=AsyncMock(__aenter__=AsyncMock(return_value=mock_cur), __aexit__=AsyncMock())
                )

                @asynccontextmanager
                async def _fake_auth_conn():
                    yield mock_conn

                with (
                    patch("app.auth.get_conn", _fake_auth_conn),
                    patch.object(settings, "initial_admin_password", "BootstrapAdmin#2026"),
                ):
                    await ensure_initial_admin()
                    assert mock_conn.commit.called

                with pytest.raises(HTTPException) as exc_info:
                    await get_current_user(sms_session=None)
                assert exc_info.value.status_code == 401

            asyncio.run(_test_auth_internals())

            # 2. Unauthenticated access to /api/auth/me -> 401
            client.cookies.clear()
            assert client.get("/api/auth/me").status_code == 401

            # Invalid login -> 401
            r_bad_login = client.post(
                "/api/auth/login",
                json={"username": settings.initial_admin_user, "password": "wrong_password_123"},
            )
            assert r_bad_login.status_code == 401

            # Valid admin login -> 200
            r_login = client.post(
                "/api/auth/login",
                json={"username": settings.initial_admin_user, "password": settings.initial_admin_password},
            )
            assert r_login.status_code == 200
            admin_info = client.get("/api/auth/me").json()
            admin_id = admin_info["id"]
            assert admin_info["role"] == "admin"

            # Seed dedicated test SIM and phone row so we never touch real SIMs
            with psycopg.connect(settings.database_url) as conn:
                with conn.cursor() as cur:
                    cur.execute("DELETE FROM sim WHERE phone_id = %s", (test_sim_id,))
                    cur.execute(
                        """
                        INSERT INTO sim (phone_id, label, color, imsi, device_path, active, forward_enabled, forward_emails)
                        VALUES (%s, 'Test SIM', '#10b981', '234150000000001', 'agent://rpi-test/234150000000001', true, false, '{}')
                        """,
                        (test_sim_id,),
                    )
                    cur.execute('DELETE FROM phones WHERE "IMEI" = %s', (test_imei,))
                    cur.execute(
                        """
                        INSERT INTO phones ("ID", "IMEI", "IMSI", "NetCode", "NetName", "Client", "Battery", "Signal")
                        VALUES (%s, %s, '234150000000001', '23415', 'VODAFONE', 'Gammu', 100, 65)
                        """,
                        (test_sim_id, test_imei),
                    )
                    conn.commit()

            # 3. Users CRUD & RBAC edge cases
            r_create_u = client.post(
                "/api/users",
                json={
                    "username": "pytest_user_1",
                    "password": "password123",
                    "role": "user",
                    "allowed_sims": [test_sim_id],
                },
            )
            assert r_create_u.status_code == 201
            u1_id = r_create_u.json()["id"]

            # Duplicate username -> 400
            r_dup_u = client.post(
                "/api/users",
                json={"username": "pytest_user_1", "password": "password123", "role": "user"},
            )
            assert r_dup_u.status_code == 400

            # Admin self-protection checks on PATCH & DELETE
            assert client.patch(f"/api/users/{admin_id}", json={"is_active": False}).status_code == 400
            assert client.patch(f"/api/users/{admin_id}", json={"role": "user"}).status_code == 400
            assert client.delete(f"/api/users/{admin_id}").status_code == 400
            assert client.patch("/api/users/99999999", json={"role": "user"}).status_code == 404

            # Update user1 password, role, allowed_sims, is_active
            r_patch_u = client.patch(
                f"/api/users/{u1_id}",
                json={
                    "password": "password456",
                    "role": "user",
                    "is_active": True,
                    "allowed_sims": [test_sim_id],
                },
            )
            assert r_patch_u.status_code == 200

            # Switch to pytest_user_1 and test password change, RBAC, and scoped SIMs
            r_u1_login = client.post(
                "/api/auth/login",
                json={"username": "pytest_user_1", "password": "password456"},
            )
            assert r_u1_login.status_code == 200
            assert client.get("/api/auth/me").json()["allowed_sims"] == [test_sim_id]

            # Change password: wrong current password -> 400, valid -> 200
            assert (
                client.post(
                    "/api/auth/password",
                    json={"current_password": "wrong", "new_password": "password789"},
                ).status_code
                == 400
            )
            assert (
                client.post(
                    "/api/auth/password",
                    json={"current_password": "password456", "new_password": "password789"},
                ).status_code
                == 200
            )

            # Non-admin cannot access /api/users -> 403
            assert client.get("/api/users").status_code == 403

            # Non-admin cannot modify SIM hardware/active state -> 403
            assert client.patch(f"/api/sims/{test_sim_id}", json={"active": False}).status_code == 403
            # Non-admin cannot access unauthorized SIM -> 403
            assert client.patch("/api/sims/1000000001", json={"label": "Nope"}).status_code == 403
            assert client.post("/api/sims/1000000001/flush-sim").status_code == 403
            assert client.post("/api/sims/1000000001/reinit").status_code == 403
            assert client.get("/api/sims/1000000001/console-logs").status_code == 403
            assert client.post("/api/sims/1000000001/forward/test").status_code == 403
            assert client.get("/api/sims/1000000001/threads/1252").status_code == 403
            assert client.post("/api/sims/1000000001/threads/1252/read").status_code == 403
            assert client.post("/api/sims/1000000001/read-all").status_code == 403
            assert client.post("/api/sims/1000000001/messages", json={"to": "1252", "text": "Hi"}).status_code == 403
            assert client.delete("/api/sims/1000000001/threads/1252").status_code == 403
            assert (
                client.post("/api/sims/1000000001/threads-bulk-delete", json={"peers": ["1252"]}).status_code
                == 403
            )
            assert client.get("/api/compliance/logs?phone_id=1000000001").status_code == 403

            # Logout and re-login as admin
            assert client.post("/api/auth/logout").status_code == 200
            assert client.post("/api/auth/logout").status_code == 200  # without cookie

            client.post(
                "/api/auth/login",
                json={"username": settings.initial_admin_user, "password": settings.initial_admin_password},
            )

            # Test user with empty allowed_sims -> GET /api/sims returns []
            client.patch(f"/api/users/{u1_id}", json={"allowed_sims": []})
            client.post("/api/auth/login", json={"username": "pytest_user_1", "password": "password789"})
            assert client.get("/api/sims").json() == []

            # Deactivate user1 and verify session & login are rejected
            client.post(
                "/api/auth/login",
                json={"username": settings.initial_admin_user, "password": settings.initial_admin_password},
            )
            client.patch(f"/api/users/{u1_id}", json={"is_active": False, "allowed_sims": [test_sim_id]})
            assert (
                client.post("/api/auth/login", json={"username": "pytest_user_1", "password": "password789"}).status_code
                == 401
            )
            client.patch(f"/api/users/{u1_id}", json={"is_active": True})

            # 4. Test /api/sims endpoints (list, patch, flush-sim, reinit, console-logs, forward/test)
            sims_list = client.get("/api/sims").json()
            sim_item = next(s for s in sims_list if s["phone_id"] == test_sim_id)
            assert sim_item["device_type"] == "agent"

            assert client.patch("/api/sims/nonexistent_sim", json={"label": "X"}).status_code == 404

            r_sim_patch = client.patch(
                f"/api/sims/{test_sim_id}",
                json={
                    "label": "Updated Test SIM",
                    "color": "#ef4444",
                    "imsi": "234159999999999",
                    "forward_enabled": True,
                    "forward_emails": ["forward@example.com"],
                    "forward_sender": "SMS <test@example.com>",
                    "active": True,
                },
            )
            assert r_sim_patch.status_code == 200
            assert r_sim_patch.json()["device_path"] == "agent://rpi-test/234150000000001"

            r_sim_dev = client.patch(
                f"/api/sims/{test_sim_id}",
                json={"device_path": "agent://rpi-test/234159999999999"},
            )
            assert r_sim_dev.status_code == 200
            assert r_sim_dev.json()["device_path"] == "agent://rpi-test/234159999999999"

            # flush-sim & reinit: error (400) and mocked success (200)
            assert client.post(f"/api/sims/{test_sim_id}/flush-sim").status_code == 400
            with patch(
                "app.routers.sims.modem_manager.flush_sim_buffer",
                new=AsyncMock(return_value={"deleted": 3, "sim_used": 0, "sim_size": 30}),
            ):
                r_flush = client.post(f"/api/sims/{test_sim_id}/flush-sim")
                assert r_flush.status_code == 200
                assert r_flush.json()["deleted"] == 3

            assert client.post("/api/sims/nonexistent_sim/reinit").status_code == 400
            with patch(
                "app.routers.sims.modem_manager.reinitialize_modem",
                new=AsyncMock(return_value={"modem_state": "Idle"}),
            ):
                r_reinit = client.post(f"/api/sims/{test_sim_id}/reinit")
                assert r_reinit.status_code == 200
                assert r_reinit.json()["ok"] is True

            r_console = client.get(f"/api/sims/{test_sim_id}/console-logs?lines=50")
            assert r_console.status_code == 200
            assert r_console.json()["phone_id"] == test_sim_id

            # forward/test: 404, 200 (with mocked SMTP), and 400 (on SMTP failure)
            assert client.post("/api/sims/nonexistent_sim/forward/test").status_code == 404
            with patch("app.services.forward_service._send_smtp_sync"):
                r_fwd_ok = client.post(f"/api/sims/{test_sim_id}/forward/test")
                assert r_fwd_ok.status_code == 200
            with patch("app.services.forward_service._send_smtp_sync", side_effect=RuntimeError("SMTP fail")):
                r_fwd_err = client.post(f"/api/sims/{test_sim_id}/forward/test")
                assert r_fwd_err.status_code == 400

            # 5. Test /api/sms/estimate & /api/sims/{phone_id}/messages & threads & deletions
            r_est = client.get("/api/sms/estimate?text=Καλημέρα&gsm7_translit=true")
            assert r_est.status_code == 200
            assert r_est.json()["encoding"] == "GSM-7"

            # Sending to nonexistent SIM -> 404, invalid destination -> 400
            assert client.post("/api/sims/nonexistent_sim/messages", json={"to": "1252", "text": "Hi"}).status_code == 404
            assert (
                client.post(f"/api/sims/{test_sim_id}/messages", json={"to": "Vodafone", "text": "Hi"}).status_code
                == 400
            )

            # Empty text in queue_sms raises ValueError
            async def _test_empty_queue_sms():
                u = CurrentUser(id=admin_id, username="admin", role="admin", allowed_sims=[test_sim_id])
                with pytest.raises(ValueError, match="Message text is required"):
                    await queue_sms(test_sim_id, "1252", "   ", u)

            asyncio.run(_test_empty_queue_sms())

            # Mock queue_sms on POST /api/sims/{phone_id}/messages so we don't leave immutable rows in sms_status_log
            fake_queued = {
                "id": 998001,
                "gammu_id": 998001,
                "phone_id": test_sim_id,
                "destination": "+447700001111",
                "text_decoded": "Test outbound",
                "text_sha256": "a" * 64,
                "parts_count": 1,
                "created_by_username": "admin",
                "queued_at": datetime.now(timezone.utc).isoformat(),
                "current_status": "Queued",
            }
            with patch("app.routers.messages.queue_sms", new=AsyncMock(return_value=fake_queued)):
                r_send = client.post(
                    f"/api/sims/{test_sim_id}/messages",
                    json={"to": "+447700001111", "text": "Test outbound"},
                )
                assert r_send.status_code == 201
                assert r_send.json()["destination"] == "+447700001111"

            # Also test queue_sms body with a mocked DB cursor so lines 49-97 of send_service.py are 100% covered
            async def _test_queue_sms_db():
                mock_cur = AsyncMock()
                mock_cur.fetchone = AsyncMock(
                    side_effect=[
                        {"id": 998555},
                        {
                            "id": 1,
                            "gammu_id": 998555,
                            "phone_id": test_sim_id,
                            "destination": "+447700001111",
                            "text_decoded": "HELLO",
                            "text_sha256": "b" * 64,
                            "parts_count": 1,
                            "created_by_username": "admin",
                            "queued_at": datetime.now(timezone.utc),
                            "current_status": "Queued",
                        },
                    ]
                )
                mock_conn = AsyncMock()
                mock_conn.cursor = MagicMock(
                    return_value=AsyncMock(__aenter__=AsyncMock(return_value=mock_cur), __aexit__=AsyncMock())
                )

                @asynccontextmanager
                async def _fake_conn():
                    yield mock_conn

                u = CurrentUser(id=admin_id, username="admin", role="admin", allowed_sims=[test_sim_id])
                with patch("app.services.send_service.get_conn", _fake_conn):
                    res = await queue_sms(test_sim_id, "00447700001111", "Hello", u)
                    assert res["gammu_id"] == 998555
                    assert res["destination"] == "+447700001111"

            asyncio.run(_test_queue_sms_db())

            # Seed inbox (single + multipart) and outbound_message rows for test_sim_id
            with psycopg.connect(settings.database_url) as conn:
                with conn.cursor() as cur:
                    cur.execute('DELETE FROM inbox WHERE "ID" IN (998101, 998102, 998103)')
                    cur.execute("DELETE FROM outbound_message WHERE gammu_id IN (998201, 998202)")
                    cur.execute(
                        """
                        INSERT INTO inbox ("ID", "RecipientID", "SenderNumber", "Coding", "UDH", "Text", "TextDecoded", "Processed")
                        VALUES
                          (998101, %s, '+447700001111', 'Default_No_Compression', '050003DD0201', '', 'Multi part A - ', true),
                          (998102, %s, '+447700001111', 'Default_No_Compression', '050003DD0202', '', 'Multi part B', true),
                          (998103, %s, 'Vodafone', 'Default_No_Compression', '', '', 'Single inbox msg', true)
                        """,
                        (test_sim_id, test_sim_id, test_sim_id),
                    )
                    cur.execute(
                        "UPDATE inbox_meta SET read_at = NULL WHERE inbox_id IN (998101, 998102, 998103)"
                    )
                    cur.execute(
                        """
                        INSERT INTO outbound_message (
                            gammu_id, phone_id, destination, text_decoded, text_sha256,
                            parts_count, created_by, created_by_username, current_status
                        )
                        VALUES
                          (998201, %s, '+447700001111', 'Reply to mobile', %s, 1, %s, 'admin', 'DeliveryOK'),
                          (998202, %s, '1252', 'Shortcode query', %s, 1, %s, 'admin', 'SendingOK')
                        RETURNING id
                        """,
                        (test_sim_id, "c" * 64, admin_id, test_sim_id, "d" * 64, admin_id),
                    )
                    out_ids = [r[0] for r in cur.fetchall()]
                    conn.commit()

            # List threads & get thread messages
            threads = client.get(f"/api/sims/{test_sim_id}/threads").json()
            assert len(threads) >= 3

            timeline = client.get(f"/api/sims/{test_sim_id}/threads/%2B447700001111").json()
            assert len(timeline) == 2
            in_msg = next(m for m in timeline if m["direction"] == "in")
            assert in_msg["text"] == "Multi part A - Multi part B"
            assert in_msg["parts_total"] == 2

            # Mark single thread read & mark all read
            r_read_peer = client.post(f"/api/sims/{test_sim_id}/threads/%2B447700001111/read")
            assert r_read_peer.status_code == 200
            assert r_read_peer.json()["updated"] == 2

            r_read_all = client.post(f"/api/sims/{test_sim_id}/read-all")
            assert r_read_all.status_code == 200
            assert r_read_all.json()["updated"] == 1

            # Delete incoming & outgoing messages: 404, 403 (scoped user), 200 (multipart UDH & single)
            assert client.delete("/api/messages/in/999888777").status_code == 404
            assert client.delete("/api/messages/out/999888777").status_code == 404

            # Test 403 when user1 doesn't have access to test_sim_id
            client.patch(f"/api/users/{u1_id}", json={"allowed_sims": []})
            client.post("/api/auth/login", json={"username": "pytest_user_1", "password": "password789"})
            assert client.delete("/api/messages/in/998101").status_code == 403
            assert client.delete(f"/api/messages/out/{out_ids[0]}").status_code == 403

            # Back to admin for deletions
            client.post(
                "/api/auth/login",
                json={"username": settings.initial_admin_user, "password": settings.initial_admin_password},
            )
            # Delete multipart message (deletes both 998101 and 998102 via UDH prefix match)
            assert client.delete("/api/messages/in/998101").status_code == 200
            # Delete single-part message
            assert client.delete("/api/messages/in/998103").status_code == 200
            # Delete outgoing message
            assert client.delete(f"/api/messages/out/{out_ids[0]}").status_code == 200

            # Reset deleted_in_ui to test bulk-delete, delete_thread, and threads-bulk-delete
            with psycopg.connect(settings.database_url) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "UPDATE inbox_meta SET deleted_in_ui = false WHERE inbox_id IN (998101, 998102, 998103)"
                    )
                    cur.execute("UPDATE outbound_message SET deleted_in_ui = false WHERE id = ANY(%s)", (out_ids,))
                    conn.commit()

            r_bulk_empty = client.post("/api/messages/bulk-delete", json={"in_ids": [], "out_ids": []})
            assert r_bulk_empty.status_code == 200
            assert r_bulk_empty.json() == {"ok": True, "deleted_in": 0, "deleted_out": 0}

            r_bulk = client.post(
                "/api/messages/bulk-delete",
                json={"in_ids": [998103], "out_ids": [out_ids[1]]},
            )
            assert r_bulk.status_code == 200
            assert r_bulk.json()["deleted_in"] == 1
            assert r_bulk.json()["deleted_out"] == 1

            r_del_thread = client.delete(f"/api/sims/{test_sim_id}/threads/%2B447700001111")
            assert r_del_thread.status_code == 200
            assert r_del_thread.json()["deleted_in"] == 2
            assert r_del_thread.json()["deleted_out"] == 1

            # Reset again to test threads-bulk-delete
            with psycopg.connect(settings.database_url) as conn:
                with conn.cursor() as cur:
                    cur.execute("UPDATE inbox_meta SET deleted_in_ui = false WHERE inbox_id = 998103")
                    conn.commit()

            assert (
                client.post(f"/api/sims/{test_sim_id}/threads-bulk-delete", json={"peers": []}).json()["deleted_in"]
                == 0
            )
            r_tbulk = client.post(
                f"/api/sims/{test_sim_id}/threads-bulk-delete",
                json={"peers": ["Vodafone"]},
            )
            assert r_tbulk.status_code == 200
            assert r_tbulk.json()["deleted_in"] == 1

            # 6. Premade / Carrier Quick SMS Templates CRUD (/api/sms-templates)
            r_tpl_list = client.get("/api/sms-templates")
            assert r_tpl_list.status_code == 200
            assert len(r_tpl_list.json()) >= 5

            # Validation errors: empty label or body -> 400
            assert (
                client.post(
                    "/api/sms-templates",
                    json={"label": "  ", "carrier": "VODAFONE", "destination": "1252", "body": "Y"},
                ).status_code
                == 400
            )
            assert (
                client.post(
                    "/api/sms-templates",
                    json={"label": "Test", "carrier": "VODAFONE", "destination": "1252", "body": "   "},
                ).status_code
                == 400
            )

            # Create template -> 201
            r_tpl_create = client.post(
                "/api/sms-templates",
                json={
                    "label": "Pytest Custom Balance",
                    "carrier": "VODAFONE",
                    "destination": "1252",
                    "body": "Y",
                    "sort_order": 5,
                },
            )
            assert r_tpl_create.status_code == 201
            tpl_id = r_tpl_create.json()["id"]
            assert r_tpl_create.json()["label"] == "Pytest Custom Balance"

            # Update template -> 200, invalid -> 400, missing -> 404
            assert (
                client.put(
                    f"/api/sms-templates/{tpl_id}",
                    json={"label": "  ", "carrier": "VODAFONE", "destination": "1252", "body": "Y"},
                ).status_code
                == 400
            )
            assert (
                client.put(
                    "/api/sms-templates/99999999",
                    json={"label": "No", "carrier": "VODAFONE", "destination": "1252", "body": "Y"},
                ).status_code
                == 404
            )
            r_tpl_upd = client.put(
                f"/api/sms-templates/{tpl_id}",
                json={
                    "label": "Pytest Updated Balance",
                    "carrier": "Vodafone",
                    "destination": "1252",
                    "body": "ΥΠ",
                    "sort_order": 15,
                },
            )
            assert r_tpl_upd.status_code == 200
            assert r_tpl_upd.json()["destination"] == "1252"

            # Delete template -> 200, missing -> 404
            assert client.delete(f"/api/sms-templates/{tpl_id}").status_code == 200
            assert client.delete("/api/sms-templates/99999999").status_code == 404

            # 7. Web Push (VAPID + RFC 8291 aes128gcm) Router & Service tests (/api/push/*)
            from app.services.push_service import (
                b64url_decode,
                b64url_encode,
                create_vapid_auth_header,
                dispatch_push_for_inbox_event,
                encrypt_webpush_aes128gcm,
                generate_vapid_keypair,
                send_webpush_notification,
            )

            pub_k, priv_k = generate_vapid_keypair()
            assert len(b64url_decode(pub_k)) == 65
            assert len(b64url_decode(priv_k)) == 32

            vapid_hdr = create_vapid_auth_header(
                "https://fcm.googleapis.com/fcm/send/test-123",
                pub_k,
                priv_k,
                "mailto:admin@example.com",
            )
            assert vapid_hdr.startswith("vapid t=")
            assert f", k={pub_k}" in vapid_hdr

            ua_pub, _ = generate_vapid_keypair()
            ua_auth = b64url_encode(b"0123456789abcdef")
            encrypted_body = encrypt_webpush_aes128gcm(b'{"title":"Hi"}', ua_pub, ua_auth)
            assert len(encrypted_body) > 86

            with pytest.raises(ValueError, match="Invalid client p256dh"):
                encrypt_webpush_aes128gcm(b"test", b64url_encode(b"short"), ua_auth)
            with pytest.raises(ValueError, match="Invalid client auth"):
                encrypt_webpush_aes128gcm(b"test", ua_pub, b64url_encode(b"short"))

            # Test /api/push/vapid-public-key & /api/push/status
            r_vapid = client.get("/api/push/vapid-public-key")
            assert r_vapid.status_code == 200
            assert len(r_vapid.json()["public_key"]) > 40

            r_pstatus0 = client.get("/api/push/status")
            assert r_pstatus0.status_code == 200

            # Test /api/push/test when no subscriptions exist
            client.post(
                "/api/push/unsubscribe",
                json={"endpoint": "https://fcm.googleapis.com/fcm/send/pytest-sub-1"},
            )
            r_ptest_empty = client.post("/api/push/test")
            assert r_ptest_empty.status_code == 200

            # Subscribe device
            r_psub = client.post(
                "/api/push/subscribe",
                json={
                    "endpoint": "https://fcm.googleapis.com/fcm/send/pytest-sub-1",
                    "p256dh": ua_pub,
                    "auth": ua_auth,
                    "user_agent": "Pytest Android Chrome PWA",
                },
            )
            assert r_psub.status_code == 200
            assert r_psub.json()["ok"] is True

            r_pstatus1 = client.get("/api/push/status")
            assert r_pstatus1.status_code == 200
            assert r_pstatus1.json()["subscribed"] is True
            assert r_pstatus1.json()["subscription_count"] >= 1

            # Test /api/push/test with mocked httpx post (201 Created)
            mock_http_resp = MagicMock(status_code=201)
            with patch(
                "app.services.push_service.httpx.AsyncClient.post",
                new=AsyncMock(return_value=mock_http_resp),
            ):
                r_ptest_ok = client.post("/api/push/test")
                assert r_ptest_ok.status_code == 200
                assert r_ptest_ok.json()["ok"] is True
                assert r_ptest_ok.json()["sent"] >= 1

                # Also test dispatch_push_for_inbox_event with active subscription
                sent_cnt = asyncio.run(
                    dispatch_push_for_inbox_event(
                        {
                            "type": "inbox_new",
                            "id": 998103,
                            "phone_id": test_sim_id,
                            "sender": "Vodafone",
                        }
                    )
                )
                assert sent_cnt >= 1

            # Non-inbox event or missing phone_id returns 0
            assert asyncio.run(dispatch_push_for_inbox_event({"type": "outbox_status"})) == 0
            assert asyncio.run(dispatch_push_for_inbox_event({"type": "inbox_new", "phone_id": ""})) == 0

            # Invalid endpoint URL in send_webpush_notification raises ValueError
            with pytest.raises(ValueError, match="Invalid push subscription endpoint"):
                asyncio.run(
                    send_webpush_notification(
                        "ftp://bad-endpoint",
                        ua_pub,
                        ua_auth,
                        {"title": "T"},
                        {"public_key": pub_k, "private_key": priv_k},
                    )
                )

            # Test 410 Gone auto-prunes stale subscription on dispatch_push_for_inbox_event
            mock_gone_resp = MagicMock(status_code=410)
            with patch(
                "app.services.push_service.httpx.AsyncClient.post",
                new=AsyncMock(return_value=mock_gone_resp),
            ):
                sent_gone = asyncio.run(
                    dispatch_push_for_inbox_event(
                        {
                            "type": "inbox_new",
                            "id": 998103,
                            "phone_id": test_sim_id,
                            "sender": "Vodafone",
                        }
                    )
                )
                assert sent_gone == 0

            # Unsubscribe endpoint
            r_punsub = client.post(
                "/api/push/unsubscribe",
                json={"endpoint": "https://fcm.googleapis.com/fcm/send/pytest-sub-1"},
            )
            assert r_punsub.status_code == 200
            assert r_punsub.json()["ok"] is True

            # Delete test user via API
            assert client.delete(f"/api/users/{u1_id}").status_code == 200

        finally:
            with psycopg.connect(settings.database_url) as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        "DELETE FROM push_subscription WHERE endpoint LIKE 'https://fcm.googleapis.com/fcm/send/pytest%'"
                    )
                    cur.execute("DELETE FROM sms_template WHERE label = '' OR label LIKE 'Pytest%'")
                    cur.execute('DELETE FROM inbox WHERE "ID" IN (998101, 998102, 998103)')
                    cur.execute("DELETE FROM outbound_message WHERE gammu_id IN (998201, 998202)")
                    cur.execute('DELETE FROM phones WHERE "IMEI" = %s', (test_imei,))
                    cur.execute("DELETE FROM sim WHERE phone_id = %s", (test_sim_id,))
                    cur.execute(
                        "DELETE FROM app_user WHERE username IN ('pytest_user_1', 'pytest_init_admin_tmp')"
                    )
                    conn.commit()


