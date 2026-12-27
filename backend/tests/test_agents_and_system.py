from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import os
import time
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

os.environ.setdefault("DISABLE_MODEM_WORKERS", "1")

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from app.auth import CurrentUser, require_admin
from app.routers import agents as agents_router_mod
from app.routers import system as system_router_mod
from app.services import system_manager
from app.services.agent_manager import (
    AgentManager,
    AgentModemRuntime,
    AgentSession,
    generate_agent_api_key,
    generate_enroll_token,
    hash_secret,
    make_agent_uri,
    parse_agent_uri,
    sanitize_agent_id,
)


def _make_mock_get_conn(
    fetchall_side_effect: list[Any] | None = None,
    fetchone_side_effect: list[Any] | None = None,
):
    mock_cur = MagicMock()
    mock_cur.execute = AsyncMock()
    if fetchall_side_effect is not None:
        mock_cur.fetchall = AsyncMock(side_effect=fetchall_side_effect)
    else:
        mock_cur.fetchall = AsyncMock(return_value=[])
    if fetchone_side_effect is not None:
        mock_cur.fetchone = AsyncMock(side_effect=fetchone_side_effect)
    else:
        mock_cur.fetchone = AsyncMock(return_value=None)

    @asynccontextmanager
    async def _cursor_cm():
        yield mock_cur

    mock_conn = MagicMock()
    mock_conn.cursor = _cursor_cm
    mock_conn.commit = AsyncMock()

    @asynccontextmanager
    async def _conn_cm():
        yield mock_conn

    return _conn_cm, mock_conn, mock_cur


def test_agent_uri_and_secret_helpers():
    assert make_agent_uri("rpi-01", "202010000000001") == "agent://rpi-01/202010000000001"
    assert parse_agent_uri("agent://rpi-01/202010000000001") == ("rpi-01", "202010000000001")
    assert parse_agent_uri("esp32://node-1") is None
    assert parse_agent_uri("agent://invalid-no-slash") is None
    assert sanitize_agent_id("Pi #1 Office!") == "Pi-1-Office"

    tok, thash, tpre = generate_enroll_token()
    assert tok.startswith("agt_enroll_")
    assert thash == hash_secret(tok)
    assert tpre == tok[:18]

    key, khash, kpre = generate_agent_api_key()
    assert key.startswith("agt_")
    assert khash == hash_secret(key)
    assert kpre == key[:14]


def test_agent_enrollment_and_registration_flow():
    async def _run():
        mgr = AgentManager()
        now = datetime.now(timezone.utc)

        # 1. Create enrollment token
        conn_cm_c, _, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                {
                    "id": 7,
                    "label": "Office Pi",
                    "token_prefix": "agt_enroll_1234567",
                    "max_uses": 1,
                    "uses_count": 0,
                    "expires_at": now + timedelta(hours=24),
                    "revoked": False,
                    "created_at": now,
                }
            ]
        )
        with patch("app.services.agent_manager.get_conn", conn_cm_c):
            tok_res = await mgr.create_enrollment_token(
                label="Office Pi", max_uses=1, ttl_hours=24, created_by=1, server_origin="https://sms.cloud.test"
            )
        assert tok_res["ok"] is True
        assert tok_res["token"].startswith("agt_enroll_")
        assert "rasp-sms-agent --server https://sms.cloud.test --enroll-token" in tok_res["install_command"]

        # 2. Register agent with valid enrollment token
        raw_tok = tok_res["token"]
        conn_cm_reg, mock_conn_reg, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                {
                    "id": 7,
                    "token_hash": hash_secret(raw_tok),
                    "max_uses": 1,
                    "uses_count": 0,
                    "expires_at": now + timedelta(hours=24),
                    "revoked": False,
                },
                None,  # machine_id lookup
                None,  # collision check
            ]
        )
        with (
            patch("app.services.agent_manager.get_conn", conn_cm_reg),
            patch("app.services.agent_manager.hub.broadcast"),
        ):
            reg = await mgr.register_agent(
                raw_enroll_token=raw_tok,
                payload={
                    "hostname": "rpi-office-01",
                    "machine_id": "abc123def456",
                    "os": "linux",
                    "arch": "arm64",
                    "agent_version": "1.0.0",
                    "local_ip": "192.168.1.50",
                },
                server_origin="https://sms.cloud.test",
            )
        assert reg["ok"] is True
        assert reg["agent_id"] == "rpi-office-01"
        assert reg["api_key"].startswith("agt_")
        assert reg["ws_url"] == "wss://sms.cloud.test/api/agents/ws"
        assert mock_conn_reg.commit.called

        # 3. Reject revoked / expired / exhausted tokens
        for bad_row, match_txt in [
            (None, "Invalid"),
            ({"id": 7, "token_hash": hash_secret(raw_tok), "revoked": True, "expires_at": None, "max_uses": None, "uses_count": 0}, "revoked"),
            ({"id": 7, "token_hash": hash_secret(raw_tok), "revoked": False, "expires_at": now - timedelta(minutes=1), "max_uses": None, "uses_count": 0}, "expired"),
            ({"id": 7, "token_hash": hash_secret(raw_tok), "revoked": False, "expires_at": None, "max_uses": 1, "uses_count": 1}, "limit"),
        ]:
            conn_cm_bad, _, _ = _make_mock_get_conn(fetchone_side_effect=[bad_row])
            with patch("app.services.agent_manager.get_conn", conn_cm_bad):
                with pytest.raises(PermissionError, match=match_txt):
                    await mgr.register_agent(raw_tok, {"hostname": "bad"})

        # 4. Authenticate agent
        api_key = reg["api_key"]
        conn_cm_auth, _, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                {"agent_id": "rpi-office-01", "label": "Office", "api_key_hash": hash_secret(api_key), "enabled": True},
                {"agent_id": "rpi-office-01", "label": "Office", "api_key_hash": hash_secret(api_key), "enabled": False},
            ]
        )
        with patch("app.services.agent_manager.get_conn", conn_cm_auth):
            assert await mgr.authenticate_agent("rpi-office-01", api_key) is not None
            assert await mgr.authenticate_agent("rpi-office-01", api_key) is None
            assert await mgr.authenticate_agent("rpi-office-01", "") is None

    asyncio.run(_run())


def test_agent_events_ack_idempotency_and_commands():
    async def _run():
        mgr = AgentManager()
        ws_mock = AsyncMock()
        with patch("app.services.agent_manager.hub.broadcast"):
            sess = await mgr.attach_websocket("rpi-01", ws_mock)
        assert sess.is_online() is True

        # 1. Inventory event auto-binds / roams IMSI to existing SIM profile
        conn_cm_inv, mock_conn_inv, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                {"phone_id": None},  # INSERT agent_modem RETURNING phone_id
                {"phone_id": "306912345678", "device_path": "/dev/sim800_202010000000001"},  # auto-match by IMSI
            ]
        )
        with (
            patch("app.services.agent_manager.get_conn", conn_cm_inv),
            patch("app.services.agent_manager.hub.broadcast"),
            patch("app.services.modem_manager.modem_manager.reload_sim", new_callable=AsyncMock) as mock_reload,
        ):
            res = await mgr.handle_agent_event(
                "rpi-01",
                {
                    "type": "inventory",
                    "host": {"hostname": "rpi-01", "os": "linux", "arch": "arm64", "local_ip": "10.0.0.5", "uptime_sec": 120},
                    "modems": [
                        {
                            "modem_key": "202010000000001",
                            "tty_path": "/dev/ttyUSB0",
                            "usb_vid": "1a86",
                            "usb_pid": "7523",
                            "imsi": "202010000000001",
                            "imei": "861234567890123",
                            "csq_rssi": 24,
                            "network_state": "Registered (Home)",
                            "sim_used": 1,
                            "sim_size": 30,
                            "cpin": "READY",
                            "ready": True,
                        }
                    ],
                },
            )
            assert res["ok"] is True
            mock_reload.assert_awaited_once_with("306912345678")
            assert mock_conn_inv.commit.called
            assert mgr.is_modem_online("rpi-01", "202010000000001") is True
            assert sess.modems["202010000000001"].phone_id == "306912345678"
            assert sess.modems["202010000000001"].net_name == "Cosmote"

        # 2. sms_received fresh insert returns event_ack; duplicate event_id is deduplicated cleanly
        conn_cm_sms, _, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                None,        # source_event_id not seen yet
                {"ID": 901}, # INSERT inbox RETURNING ID
                {"inbox_id": 901},  # second call finds existing source_event_id!
            ]
        )
        with (
            patch("app.services.agent_manager.get_conn", conn_cm_sms),
            patch("app.services.agent_manager.esp32_manager.notify_incoming_sms") as mock_notify_sms,
        ):
            ack1 = await mgr.handle_agent_event(
                "rpi-01",
                {
                    "type": "sms_received",
                    "event_id": "evt_unique_1",
                    "modem_key": "202010000000001",
                    "sender": "+306987654321",
                    "text": "OTP 1234",
                },
            )
            assert ack1 == {"type": "event_ack", "event_id": "evt_unique_1", "ok": True, "inbox_id": 901, "deduplicated": False}
            mock_notify_sms.assert_called_once()
            assert "Received SMS id=901" in mgr.all_logs[-1] and "OTP" not in mgr.all_logs[-1]

            ack2 = await mgr.handle_agent_event(
                "rpi-01",
                {
                    "type": "sms_received",
                    "event_id": "evt_unique_1",
                    "modem_key": "202010000000001",
                    "sender": "+306987654321",
                    "text": "OTP 1234",
                },
            )
            assert ack2["ok"] is True and ack2["deduplicated"] is True and ack2["inbox_id"] == 901

        # 3. delivery_report + call_ring + at_log
        fake_w = MagicMock()
        fake_w._process_status_reports = AsyncMock()
        with (
            patch.dict("app.services.modem_manager.modem_manager.workers", {"306912345678": fake_w}, clear=False),
            patch("app.services.agent_manager.esp32_manager.notify_incoming_call") as mock_call,
            patch("app.services.agent_manager.hub.broadcast"),
        ):
            dr_ack = await mgr.handle_agent_event(
                "rpi-01",
                {
                    "type": "delivery_report",
                    "event_id": "evt_dr_1",
                    "modem_key": "202010000000001",
                    "tpmr": 55,
                    "destination": "+306987654321",
                    "status_text": "Delivered",
                    "delivery_status": 0,
                },
            )
            assert dr_ack["ok"] is True
            fake_w._process_status_reports.assert_awaited_once()

            await mgr.handle_agent_event(
                "rpi-01",
                {"type": "call_ring", "modem_key": "202010000000001", "caller": "+306911111111", "action": "hangup"},
            )
            mock_call.assert_called_once_with("306912345678", "+306911111111")

            await mgr.handle_agent_event(
                "rpi-01",
                {"type": "at_log", "modem_key": "202010000000001", "line": "<< +CSQ: 24,0"},
            )
            assert "CSQ: 24,0" in mgr.get_agent_logs("rpi-01")

        # 4. Command dispatch & send_sms_via_agent + flush_sim_via_agent
        async def _auto_reply_ws(envelope: dict[str, Any]):
            cmd_id = envelope["cmd_id"]
            if envelope["type"] == "send_sms":
                asyncio.get_running_loop().call_soon(
                    lambda: asyncio.create_task(
                        mgr.handle_agent_event("rpi-01", {"type": "cmd_result", "cmd_id": cmd_id, "ok": True, "tpmrs": [11, 12], "udh_ref": 9})
                    )
                )
            elif envelope["type"] == "flush_sim":
                asyncio.get_running_loop().call_soon(
                    lambda: asyncio.create_task(
                        mgr.handle_agent_event("rpi-01", {"type": "cmd_result", "cmd_id": cmd_id, "ok": True, "deleted": 2, "sim_used": 0, "sim_size": 30})
                    )
                )

        ws_mock.send_json = AsyncMock(side_effect=_auto_reply_ws)
        parts = await mgr.send_sms_via_agent("rpi-01", "202010000000001", "+306911111111", "A" * 170, False)
        assert len(parts) == 2 and parts[0]["tpmr"] == 11 and parts[1]["tpmr"] == 12
        assert parts[0]["udh"] == "050003090201"

        fl = await mgr.flush_sim_via_agent("rpi-01", "202010000000001")
        assert fl == {"deleted": 2, "sim_used": 0, "sim_size": 30}

        # 5. discover_phone_number on Go Agent modem (Stage 1 AT+CNUM)
        conn_cm_disc, _, _ = _make_mock_get_conn()
        with (
            patch("app.services.agent_manager.get_conn", conn_cm_disc),
            patch.object(mgr, "dispatch_command", new_callable=AsyncMock, return_value={"response": '+CNUM: "Own","+306912345678",145\r\nOK'}),
        ):
            disc = await mgr.discover_phone_number("rpi-01", "202010000000001")
            assert disc["found"] is True and disc["method"] == "cnum" and disc["phone_number"] == "+306912345678"

        # 6. Detach modem & disconnect websocket
        conn_cm_det, _, _ = _make_mock_get_conn(fetchone_side_effect=[{"phone_id": "306912345678"}])
        with (
            patch("app.services.agent_manager.get_conn", conn_cm_det),
            patch("app.services.agent_manager.hub.broadcast"),
        ):
            await mgr.handle_agent_event("rpi-01", {"type": "modem_detached", "modem_key": "202010000000001", "reason": "unplugged"})
            assert mgr.is_modem_online("rpi-01", "202010000000001") is False

            await mgr.detach_websocket("rpi-01", ws_mock)
            assert mgr.is_agent_online("rpi-01") is False

    asyncio.run(_run())


def test_agents_router_and_system_router_endpoints():
    app = FastAPI()
    app.include_router(agents_router_mod.router)
    app.include_router(system_router_mod.router)
    app.dependency_overrides[require_admin] = lambda: CurrentUser(id=1, username="admin", role="admin", allowed_sims=[])
    client = TestClient(app)

    # Admin token endpoints
    with (
        patch.object(agents_router_mod.agent_manager, "list_enrollment_tokens", new_callable=AsyncMock, return_value=[]),
        patch.object(
            agents_router_mod.agent_manager,
            "create_enrollment_token",
            new_callable=AsyncMock,
            return_value={"ok": True, "id": 1, "token": "agt_enroll_abc", "install_command": "rasp-sms-agent ..."},
        ),
        patch.object(agents_router_mod.agent_manager, "revoke_enrollment_token", new_callable=AsyncMock, side_effect=[True, False]),
    ):
        assert client.get("/api/agents/tokens").status_code == 200
        assert client.post("/api/agents/tokens", json={"label": "Pi 1"}).json()["token"] == "agt_enroll_abc"
        assert client.delete("/api/agents/tokens/1").status_code == 200
        assert client.delete("/api/agents/tokens/999").status_code == 404

    # Registration & HTTP heartbeat / events
    with (
        patch.object(
            agents_router_mod.agent_manager,
            "register_agent",
            new_callable=AsyncMock,
            side_effect=[{"ok": True, "agent_id": "rpi-01", "api_key": "agt_k1"}, PermissionError("bad token")],
        ),
    ):
        r_ok = client.post("/api/agents/register", headers={"Authorization": "Bearer agt_enroll_abc"}, json={"hostname": "rpi-01"})
        assert r_ok.status_code == 200 and r_ok.json()["agent_id"] == "rpi-01"
        r_err = client.post("/api/agents/register", headers={"Authorization": "Bearer bad"}, json={})
        assert r_err.status_code == 401

    sess = AgentSession(agent_id="rpi-01")
    sess.pending_commands.append({"type": "scan", "cmd_id": "c1"})
    with (
        patch.object(agents_router_mod.agent_manager, "authenticate_agent", new_callable=AsyncMock, return_value={"agent_id": "rpi-01"}),
        patch.object(agents_router_mod.agent_manager, "get_or_create_session", return_value=sess),
        patch.object(agents_router_mod.agent_manager, "handle_agent_event", new_callable=AsyncMock, return_value={"ok": True}),
    ):
        hb = client.post("/api/agents/heartbeat", headers={"Authorization": "Bearer agt_k1", "X-Agent-ID": "rpi-01"}, json={})
        assert hb.status_code == 200 and hb.json()["commands"][0]["cmd_id"] == "c1"
        ev = client.post("/api/agents/events", headers={"Authorization": "Bearer agt_k1", "X-Agent-ID": "rpi-01"}, json={"type": "at_log", "line": "hi"})
        assert ev.status_code == 200

    # WebSocket /api/agents/ws
    with (
        patch.object(agents_router_mod.agent_manager, "authenticate_agent", new_callable=AsyncMock, return_value={"agent_id": "rpi-01"}),
        patch.object(agents_router_mod.agent_manager, "attach_websocket", new_callable=AsyncMock),
        patch.object(agents_router_mod.agent_manager, "detach_websocket", new_callable=AsyncMock),
        patch.object(
            agents_router_mod.agent_manager,
            "handle_agent_event",
            new_callable=AsyncMock,
            return_value={"type": "event_ack", "event_id": "evt_1", "ok": True, "inbox_id": 5},
        ),
    ):
        with client.websocket_connect("/api/agents/ws?agent_id=rpi-01&token=agt_k1") as ws:
            hello = ws.receive_json()
            assert hello["type"] == "hello_ack"
            ws.send_json({"type": "ping"})
            assert ws.receive_json()["type"] == "pong"
            ws.send_json({"type": "sms_received", "event_id": "evt_1", "text": "hello"})
            ack = ws.receive_json()
            assert ack["type"] == "event_ack" and ack["inbox_id"] == 5

    # System logs & system_manager helpers
    async def _check_sys():
        res_all = await system_manager.get_system_logs("all", 50)
        assert res_all["source"] == "all"
        res_ag = await system_manager.get_system_logs("agent-all", 50)
        assert res_ag["source"] == "agent-all"
        res_ag1 = await system_manager.get_system_logs("agent:rpi-01", 50)
        assert res_ag1["unit"] == "agent@rpi-01"
        res_sim = await system_manager.get_system_logs("sim:1000000001", 50)
        assert "content" in res_sim
        with pytest.raises(ValueError):
            await system_manager.get_system_logs("unknown_source", 50)

    asyncio.run(_check_sys())


def test_agent_manager_admin_crud_and_discovery_stages():
    async def _run():
        mgr = AgentManager()
        now = datetime.now(timezone.utc)

        # ensure_agent_tables with optional bootstrap token
        conn_cm_init, mock_conn_init, _ = _make_mock_get_conn()
        with (
            patch("app.services.agent_manager.get_conn", conn_cm_init),
            patch("app.services.agent_manager.settings.agent_enrollment_token", "agt_enroll_boot"),
        ):
            await mgr.ensure_agent_tables()
            assert mock_conn_init.commit.called

        # list_enrollment_tokens & revoke_enrollment_token
        tok_rows = [
            {
                "id": 1,
                "label": "Active",
                "token_prefix": "agt_enroll_1",
                "max_uses": 5,
                "uses_count": 1,
                "expires_at": now + timedelta(hours=2),
                "revoked": False,
                "created_at": now,
            },
            {
                "id": 2,
                "label": "Expired",
                "token_prefix": "agt_enroll_2",
                "max_uses": 1,
                "uses_count": 1,
                "expires_at": now - timedelta(hours=1),
                "revoked": True,
                "created_at": now,
            },
        ]
        conn_cm_t, _, _ = _make_mock_get_conn(fetchall_side_effect=[tok_rows], fetchone_side_effect=[{"id": 1}, None])
        with patch("app.services.agent_manager.get_conn", conn_cm_t):
            toks = await mgr.list_enrollment_tokens()
            assert toks[0]["usable"] is True and toks[1]["usable"] is False
            assert await mgr.revoke_enrollment_token(1) is True
            assert await mgr.revoke_enrollment_token(999) is False

        # list_agents & list_modems (including live runtime overlay)
        sess = mgr.get_or_create_session("rpi-01")
        sess.transport = "http"
        sess.last_seen_mono = time.monotonic()
        sess.local_ip = "192.168.1.40"
        sess.modems["202010000000001"] = AgentModemRuntime(
            agent_id="rpi-01",
            modem_key="202010000000001",
            phone_id="306912345678",
            tty_path="/dev/ttyUSB0",
            imsi="202010000000001",
            imei="861234567890123",
            net_name="Cosmote",
            network_state="Registered (Home)",
            csq_rssi=24,
            signal=77,
            signal_dbm=-65,
            online=True,
        )
        assert "HTTP rpi-01" in (mgr.get_modem_endpoint_label("rpi-01", "202010000000001") or "")
        assert mgr.get_modem_telemetry("rpi-01", "202010000000001")["imei"] == "861234567890123"
        assert mgr.get_modem_telemetry("rpi-01", "missing")["signal"] == -1

        host_rows = [
            {
                "agent_id": "rpi-01",
                "label": "Office Pi",
                "hostname": "rpi-01",
                "machine_id": "m1",
                "api_key_prefix": "agt_abc",
                "os": "linux",
                "arch": "arm64",
                "agent_version": "1.0.0",
                "local_ip": "192.168.1.40",
                "enabled": True,
                "created_at": now,
                "last_seen_at": now,
            }
        ]
        modem_rows = [
            {
                "agent_id": "rpi-01",
                "modem_key": "202010000000001",
                "phone_id": "306912345678",
                "sim_label": "Cosmote 1",
                "sim_color": "#10b981",
                "sim_active": True,
                "tty_path": "/dev/ttyUSB0",
                "usb_vid": "1a86",
                "usb_pid": "7523",
                "usb_product": "CH340",
                "usb_path": "/sys/...",
                "imsi": "202010000000001",
                "imei": "861234567890123",
                "iccid": "8930",
                "msisdn": "+306912345678",
                "cpin": "READY",
                "net_code": "20201",
                "net_name": "Cosmote",
                "sim_used": 0,
                "sim_size": 30,
                "last_seen_at": now,
            }
        ]
        conn_cm_l, _, _ = _make_mock_get_conn(fetchall_side_effect=[host_rows, modem_rows, host_rows, modem_rows])
        with patch("app.services.agent_manager.get_conn", conn_cm_l):
            agents = await mgr.list_agents()
            assert len(agents) == 1 and agents[0]["online"] is True and agents[0]["online_modem_count"] == 1
            modems = await mgr.list_modems()
            assert len(modems) == 1 and modems[0]["agent_label"] == "Office Pi"

        # update_agent, rotate_agent_key, delete_agent, scan_agent
        sess.ws = AsyncMock()
        conn_cm_u, _, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                {"agent_id": "rpi-01", "label": "Office Pi", "enabled": True},
                None,
                {"agent_id": "rpi-01", "label": "Renamed Pi"},
                None,
                {"agent_id": "rpi-01"},
                None,
            ],
            fetchall_side_effect=[[{"phone_id": "306912345678"}], []],
        )
        with (
            patch("app.services.agent_manager.get_conn", conn_cm_u),
            patch("app.services.modem_manager.modem_manager.reload_sim", new_callable=AsyncMock) as mock_rel,
        ):
            upd = await mgr.update_agent("rpi-01", label="Renamed Pi", enabled=False)
            assert upd["enabled"] is False
            with pytest.raises(KeyError):
                await mgr.update_agent("missing", label="X")

            rot = await mgr.rotate_agent_key("rpi-01", "https://sms.cloud.test")
            assert rot["api_key"].startswith("agt_")
            with pytest.raises(KeyError):
                await mgr.rotate_agent_key("missing")

            assert await mgr.delete_agent("rpi-01") is True
            mock_rel.assert_awaited_once_with("306912345678")
            assert await mgr.delete_agent("rpi-01") is False

        # Re-create online session to exercise scan_agent & discover_phone_number Stages 2-5 + write_to_sim
        sess2 = mgr.get_or_create_session("rpi-02")
        sess2.ws = AsyncMock()
        sess2.modems["202010000000002"] = AgentModemRuntime(
            agent_id="rpi-02", modem_key="202010000000002", imsi="202010000000002", online=True
        )
        with (
            patch.object(mgr, "dispatch_command", new_callable=AsyncMock, return_value={"ok": True, "modems": []}),
            patch.object(mgr, "_sync_modems", new_callable=AsyncMock) as mock_sync,
        ):
            sc = await mgr.scan_agent("rpi-02")
            assert sc["ok"] is True
            mock_sync.assert_awaited_once()

        # Discovery Stage 2 (EF_MSISDN) + write_to_sim
        ef_hex = ("FF" * 14) + "07" + "91" + "039618325476" + ("FF" * 6)

        async def _fake_stage2(_aid, cmd_type, **_kw):
            cmd = (_kw.get("payload") or {}).get("command", "")
            if "CRSM" in cmd:
                return {"response": f'+CRSM: 144,0,"{ef_hex}"'}
            return {"response": "OK"}

        conn_cm_d2, _, _ = _make_mock_get_conn()
        with (
            patch("app.services.agent_manager.get_conn", conn_cm_d2),
            patch.object(mgr, "dispatch_command", side_effect=_fake_stage2),
        ):
            d2 = await mgr.discover_phone_number("rpi-02", "202010000000002", write_to_sim=True)
            assert d2["found"] is True and d2["method"] == "ef_msisdn" and d2["wrote_to_sim"] is True

        # Discovery Stage 3 (USSD)
        async def _fake_stage3(_aid, cmd_type, **_kw):
            if cmd_type == "ussd":
                return {"response": '+CUSD: 0,"Your number is +306987654321",15'}
            return {"response": "OK"}

        conn_cm_d3, _, _ = _make_mock_get_conn()
        with (
            patch("app.services.agent_manager.get_conn", conn_cm_d3),
            patch.object(mgr, "dispatch_command", side_effect=_fake_stage3),
        ):
            d3 = await mgr.discover_phone_number("rpi-02", "202010000000002", allow_ussd=True)
            assert d3["found"] is True and d3["method"] == "ussd"

        # Discovery Stage 4 (Missed Call +CLIP) & Stage 5 (SMS Loopback)
        from app.services.esp32_manager import esp32_manager

        async def _fake_stage4(_aid, cmd_type, **_kw):
            cmd = (_kw.get("payload") or {}).get("command", "")
            if cmd.startswith("ATD"):
                asyncio.get_running_loop().call_soon(esp32_manager.notify_incoming_call, "6980000099", "+306911223344")
            return {"response": "OK"}

        conn_cm_d4, _, _ = _make_mock_get_conn()
        with (
            patch("app.services.agent_manager.get_conn", conn_cm_d4),
            patch.object(esp32_manager, "_select_discovery_peer", new_callable=AsyncMock, return_value=("6980000099", None)),
            patch.object(mgr, "dispatch_command", side_effect=_fake_stage4),
        ):
            d4 = await mgr.discover_phone_number("rpi-02", "202010000000002", allow_ussd=False, allow_call=True)
            assert d4["found"] is True and d4["method"] == "missed_call"

        async def _fake_send_sms(_aid, _mk, _dest, text, *_a, **_kw):
            asyncio.get_running_loop().call_soon(esp32_manager.notify_incoming_sms, "6980000099", "+306955667788", text)
            return [{"seq_pos": 1, "tpmr": 1, "coding": "Default_No_Compression", "udh": "", "text": text}]

        conn_cm_d5, _, _ = _make_mock_get_conn()
        with (
            patch("app.services.agent_manager.get_conn", conn_cm_d5),
            patch.object(esp32_manager, "_select_discovery_peer", new_callable=AsyncMock, return_value=("6980000099", None)),
            patch.object(mgr, "dispatch_command", new_callable=AsyncMock, return_value={"response": "OK"}),
            patch.object(mgr, "send_sms_via_agent", side_effect=_fake_send_sms),
        ):
            d5 = await mgr.discover_phone_number("rpi-02", "202010000000002", allow_ussd=False, allow_call=False, allow_sms=True)
            assert d5["found"] is True and d5["method"] == "sms_loopback"

    asyncio.run(_run())


def test_agents_router_admin_endpoints_and_ws_hello_auth():
    app = FastAPI()
    app.include_router(agents_router_mod.router)
    app.include_router(system_router_mod.router)
    app.dependency_overrides[require_admin] = lambda: CurrentUser(id=1, username="admin", role="admin", allowed_sims=[])
    client = TestClient(app)

    with (
        patch.object(agents_router_mod.agent_manager, "list_agents", new_callable=AsyncMock, return_value=[{"agent_id": "rpi-01"}]),
        patch.object(agents_router_mod.agent_manager, "list_modems", new_callable=AsyncMock, return_value=[]),
        patch.object(agents_router_mod.agent_manager, "update_agent", new_callable=AsyncMock, side_effect=[{"ok": True}, KeyError("not found")]),
        patch.object(agents_router_mod.agent_manager, "rotate_agent_key", new_callable=AsyncMock, side_effect=[{"ok": True, "api_key": "agt_new"}, KeyError("not found")]),
        patch.object(agents_router_mod.agent_manager, "delete_agent", new_callable=AsyncMock, side_effect=[True, False]),
        patch.object(agents_router_mod.agent_manager, "scan_agent", new_callable=AsyncMock, side_effect=[{"ok": True, "modems": []}, RuntimeError("offline")]),
        patch.object(agents_router_mod.agent_manager, "dispatch_command", new_callable=AsyncMock, side_effect=[{"ok": True, "response": "OK"}, RuntimeError("offline")]),
        patch.object(agents_router_mod.agent_manager, "discover_phone_number", new_callable=AsyncMock, side_effect=[{"ok": True, "found": True}, RuntimeError("offline")]),
    ):
        assert client.get("/api/agents").status_code == 200
        assert client.get("/api/agents/modems").status_code == 200
        assert client.patch("/api/agents/rpi-01", json={"label": "Pi 1"}).status_code == 200
        assert client.patch("/api/agents/missing", json={"label": "X"}).status_code == 404
        assert client.post("/api/agents/rpi-01/rotate-key").status_code == 200
        assert client.post("/api/agents/missing/rotate-key").status_code == 404
        assert client.delete("/api/agents/rpi-01").status_code == 200
        assert client.delete("/api/agents/missing").status_code == 404
        assert client.post("/api/agents/rpi-01/scan").status_code == 200
        assert client.post("/api/agents/rpi-01/scan").status_code == 503
        assert client.post("/api/agents/rpi-01/modems/m1/command", json={"type": "bad_cmd"}).status_code == 400
        assert client.post("/api/agents/rpi-01/modems/m1/command", json={"type": "at", "payload": {"command": "AT"}}).status_code == 200
        assert client.post("/api/agents/rpi-01/modems/m1/command", json={"type": "at", "payload": {"command": "AT"}}).status_code == 503
        assert client.post("/api/agents/rpi-01/modems/m1/discover-number", json={}).status_code == 200
        assert client.post("/api/agents/rpi-01/modems/m1/discover-number", json={}).status_code == 503

    # WS hello-frame authentication (valid and invalid)
    with (
        patch.object(agents_router_mod.agent_manager, "authenticate_agent", new_callable=AsyncMock, return_value={"agent_id": "rpi-01"}),
        patch.object(agents_router_mod.agent_manager, "attach_websocket", new_callable=AsyncMock),
        patch.object(agents_router_mod.agent_manager, "detach_websocket", new_callable=AsyncMock),
        patch.object(agents_router_mod.agent_manager, "handle_agent_event", new_callable=AsyncMock, return_value={"ok": True}),
    ):
        with client.websocket_connect("/api/agents/ws") as ws:
            ws.send_json({"type": "hello", "agent_id": "rpi-01", "api_key": "agt_k1"})
            ack = ws.receive_json()
            assert ack["type"] == "hello_ack"
            ws.send_json({"type": "telemetry", "modems": []})
            assert ws.receive_json()["type"] == "ack"

    with patch.object(agents_router_mod.agent_manager, "authenticate_agent", new_callable=AsyncMock, return_value=None):
        with client.websocket_connect("/api/agents/ws") as ws:
            ws.send_json({"type": "hello", "agent_id": "rpi-01", "api_key": "wrong"})
            err = ws.receive_json()
            assert err["type"] == "error"

    # System router endpoints: create_sim, delete_sim, service action, logs, run_cmd
    conn_cm_sys, _, _ = _make_mock_get_conn(
        fetchone_side_effect=[
            None,  # create_sim not exists
            {"phone_id": "306900000001", "imsi": "20201", "device_path": "agent://rpi-01/20201"},  # service action
            {"phone_id": "306900000001", "imsi": "20201", "device_path": "agent://rpi-01/20201"},  # delete_sim
        ]
    )
    with (
        patch("app.routers.system.get_conn", conn_cm_sys),
        patch.object(system_router_mod.esp32_manager, "attach_device_to_profile", new_callable=AsyncMock, return_value={"ok": True, "service": {}}),
        patch("app.routers.system.control_sim_service", new_callable=AsyncMock, return_value={"action": "restart"}),
        patch("app.routers.system.modem_manager.remove_worker", new_callable=AsyncMock),
        patch("app.services.system_manager.run_cmd", new_callable=AsyncMock, return_value=(0, "log line", "")),
    ):
        r_cr = client.post("/api/system/sims", json={"phone_id": "306900000001", "device_type": "agent", "agent_id": "rpi-01", "modem_key": "20201"})
        assert r_cr.status_code == 200 and r_cr.json()["device_type"] == "agent"
        assert client.post("/api/system/sims/306900000001/service/restart").status_code == 200
        assert client.post("/api/system/sims/306900000001/service/badaction").status_code == 400
        assert client.delete("/api/system/sims/306900000001").status_code == 200
        assert client.get("/api/system/logs?source=backend&lines=20").status_code == 200
        assert client.get("/api/system/logs?source=invalid").status_code == 400
