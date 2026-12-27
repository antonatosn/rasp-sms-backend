from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
import os
import time
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

os.environ.setdefault("DISABLE_MODEM_WORKERS", "1")

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest

from app.auth import CurrentUser, get_current_user, require_admin
from app.routers import esp32 as esp32_router_mod
from app.routers import sims as sims_router_mod
from app.services.esp32_manager import (
    Esp32Manager,
    Esp32Session,
    _decode_ef_msisdn_hex,
    _extract_cnum_or_cpbr_number,
    _extract_ussd_number,
    generate_api_key,
    hash_api_key,
)
import app.services.modem_manager as mm
from app.services.modem_manager import ModemManager, SimModemWorker
from app.services.multipart import split_multipart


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


# ---------------------------------------------------------------------------
# 1. Multipart splitter tests (`split_multipart`)
# ---------------------------------------------------------------------------


def test_split_multipart_gsm7_and_ucs2():
    assert split_multipart("", unicode_flag=False) == [""]
    assert split_multipart("Short GSM7", unicode_flag=False) == ["Short GSM7"]

    # Long GSM-7 (>160 septets -> 153 septet chunks)
    long_gsm = "A" * 200
    parts_gsm = split_multipart(long_gsm, unicode_flag=False)
    assert len(parts_gsm) == 2
    assert len(parts_gsm[0]) == 153
    assert len(parts_gsm[1]) == 47

    # GSM-7 extended characters ('€' = 2 septets) cannot split across boundary
    euro_text = "€" * 85  # 170 septets
    parts_euro = split_multipart(euro_text, unicode_flag=False)
    assert len(parts_euro) == 2
    assert len(parts_euro[0]) == 76  # 76 * 2 = 152 septets (<= 153)
    assert len(parts_euro[1]) == 9

    # UCS-2 single and multipart (70 / 67 code units)
    short_uni = "Καλημέρα 🚀"
    assert split_multipart(short_uni, unicode_flag=True) == [short_uni]

    long_uni = "Ω" * 140
    parts_uni = split_multipart(long_uni, unicode_flag=True)
    assert len(parts_uni) == 3
    assert len(parts_uni[0]) == 67
    assert len(parts_uni[1]) == 67
    assert len(parts_uni[2]) == 6


# ---------------------------------------------------------------------------
# 2. Esp32Session & Esp32Manager Unit Tests
# ---------------------------------------------------------------------------


def test_esp32_keys_and_session_helpers():
    raw, khash, prefix = generate_api_key()
    assert raw.startswith("tcall_")
    assert khash == hash_api_key(raw)
    assert prefix == raw[:12]

    sess = Esp32Session(node_id="tcall-01", phone_id="1000000001")
    assert sess.is_online() is False
    assert sess.endpoint_label() is None

    # HTTP online within window
    sess.transport = "http"
    sess.last_seen_mono = time.monotonic()
    sess.local_ip = "192.168.1.50"
    sess.wifi_rssi = -62
    assert sess.is_online() is True
    assert sess.endpoint_label() == "HTTP 192.168.1.50 (-62 dBm)"

    # WebSocket online
    sess.ws = MagicMock()
    assert sess.is_online() is True
    assert sess.endpoint_label() == "WS 192.168.1.50 (-62 dBm)"

    mgr = Esp32Manager()
    assert mgr.is_node_online(None) is False
    assert mgr.get_node_endpoint_label(None) is None
    mgr.sessions["tcall-01"] = sess
    assert mgr.is_node_online("tcall-01") is True
    assert mgr.get_node_endpoint_label("tcall-01") == "WS 192.168.1.50 (-62 dBm)"

    # Update phone_id on existing session
    mgr.get_or_create_session("tcall-01", "1000000002")
    assert sess.phone_id == "1000000002"
    tel = mgr.get_node_telemetry("tcall-01")
    assert tel["imei"] == "ESP32-tcall-01"
    assert tel["wifi_rssi"] == -62


def test_esp32_manager_db_and_provisioning():
    async def _run():
        mgr = Esp32Manager()

        # 1. ensure_esp32_tables
        conn_cm, mock_conn, _ = _make_mock_get_conn()
        with patch("app.services.esp32_manager.get_conn", conn_cm):
            await mgr.ensure_esp32_tables()
            assert mock_conn.commit.called

        # 2. authenticate_node (empty, not found, wrong key, valid key)
        assert await mgr.authenticate_node("", "key") is None
        conn_cm_none, _, _ = _make_mock_get_conn(fetchone_side_effect=[None])
        with patch("app.services.esp32_manager.get_conn", conn_cm_none):
            assert await mgr.authenticate_node("tcall-1", "key") is None

        valid_hash = hash_api_key("secret_key_123")
        db_row = {
            "node_id": "tcall-1",
            "label": "Office Relay",
            "phone_id": "1011111111",
            "api_key_hash": valid_hash,
            "board_revision": "v1.4",
        }
        conn_cm_auth, _, _ = _make_mock_get_conn(fetchone_side_effect=[db_row, db_row])
        with patch("app.services.esp32_manager.get_conn", conn_cm_auth):
            assert await mgr.authenticate_node("tcall-1", "wrong_key") is None
            auth_ok = await mgr.authenticate_node("tcall-1", "secret_key_123")
            assert auth_ok is not None
            assert auth_ok["node_id"] == "tcall-1"

        # 3. provision_node validation & execution
        with pytest.raises(ValueError, match="node_id must be"):
            await mgr.provision_node("bad node id!")

        conn_cm_prov, mock_conn_prov, _ = _make_mock_get_conn()
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm_prov),
            patch.object(mm.modem_manager, "reload_sim", new_callable=AsyncMock) as mock_reload,
        ):
            res = await mgr.provision_node(
                node_id="tcall-node-01",
                label="Remote Relay",
                phone_id=None,
                board_revision="v1.4",
                server_origin="http://192.168.1.10:8000",
            )
            assert res["node_id"] == "tcall-node-01"
            assert res["phone_id"] == "tcall-node-01"
            assert "ws://192.168.1.10:8000/api/esp32/ws" in res["config_h"]
            assert res["firmware_config_h"] == res["config_h"]
            mock_reload.assert_awaited_once_with("tcall-node-01")
            assert mock_conn_prov.commit.called

        # Test generate_config_h with bare hostname
        cfg_bare = mgr.generate_config_h("node1", "key1", "v1.3", "sms.local")
        assert 'wss://sms.local/api/esp32/ws' in cfg_bare

        # 4. rotate_node_key (found & not found)
        conn_cm_rot, _, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                {"node_id": "tcall-node-01", "label": "Remote", "phone_id": "tcall-node-01", "board_revision": "v1.4"},
                None,
            ]
        )
        with patch("app.services.esp32_manager.get_conn", conn_cm_rot):
            rot = await mgr.rotate_node_key("tcall-node-01", "https://sms.example.com")
            assert rot["node_id"] == "tcall-node-01"
            assert "wss://sms.example.com/api/esp32/ws" in rot["config_h"]
            with pytest.raises(KeyError):
                await mgr.rotate_node_key("missing-node")

        # 5. list_nodes & delete_node
        now_dt = datetime(2026, 10, 18, 12, 0, 0, tzinfo=timezone.utc)
        list_rows = [
            {
                "node_id": "tcall-node-01",
                "label": "Remote Relay",
                "phone_id": "tcall-node-01",
                "api_key_prefix": "tcall_abc",
                "board_revision": "v1.4",
                "pmu_chip": "AXP192",
                "firmware_version": "1.2.0",
                "mac_address": "AA:BB:CC:DD:EE:FF",
                "local_ip": "192.168.1.77",
                "wifi_ssid": "OfficeWiFi",
                "wifi_rssi": -58,
                "free_heap": 180000,
                "uptime_sec": 3600,
                "battery_mv": 4120,
                "battery_pct": 94,
                "charging": True,
                "imei": "860000000000001",
                "imsi": "234150000000001",
                "iccid": "893001",
                "created_at": now_dt,
                "last_seen_at": now_dt,
                "sim_label": "Vodafone 1",
                "sim_color": "#10b981",
                "sim_active": True,
            }
        ]
        conn_cm_list, _, _ = _make_mock_get_conn(fetchall_side_effect=[list_rows])
        with patch("app.services.esp32_manager.get_conn", conn_cm_list):
            nodes = await mgr.list_nodes()
            assert len(nodes) == 1
            assert nodes[0]["pmu_chip"] == "AXP192"

        # Attach a mock WS before deleting (with cascade delete_sim=True)
        sess = mgr.get_or_create_session("tcall-node-01")
        sess.ws = AsyncMock()
        conn_cm_del, _, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                {"phone_id": "tcall-node-01"},
                {"phone_id": "tcall-node-01", "imsi": "", "device_path": "esp32://tcall-node-01"},
                None,
            ]
        )
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm_del),
            patch.object(mm.modem_manager, "remove_worker", new_callable=AsyncMock) as mock_rm,
        ):
            assert await mgr.delete_node("tcall-node-01", delete_sim=True) is True
            mock_rm.assert_awaited_once_with("tcall-node-01")
            assert await mgr.delete_node("tcall-node-01") is False

    asyncio.run(_run())


def test_esp32_ws_commands_and_events():
    async def _run():
        mgr = Esp32Manager()
        worker = MagicMock()
        worker.wake_event = MagicMock()
        worker._update_telemetry_db = AsyncMock()
        worker._mark_offline_db = AsyncMock()
        worker._process_incoming_messages = AsyncMock()
        worker._process_status_reports = AsyncMock()
        worker.started_at = None

        with patch.dict(mm.modem_manager.workers, {"1000000001": worker}, clear=False):
            ws1 = AsyncMock()
            ws2 = AsyncMock()

            # Pre-queue a pending command to verify attach_websocket flushes it
            sess = mgr.get_or_create_session("node-1", "1000000001")
            sess.pending_commands.append({"type": "ping", "cmd_id": "c1"})

            await mgr.attach_websocket("node-1", "1000000001", ws1)
            ws1.send_json.assert_awaited_once_with({"type": "ping", "cmd_id": "c1"})

            # Attaching a new ws closes the previous one
            await mgr.attach_websocket("node-1", "1000000001", ws2)
            ws1.close.assert_awaited_once_with(code=1001)

            # dispatch_command over active WebSocket
            async def _auto_ack(envelope: dict[str, Any]):
                cid = envelope["cmd_id"]
                await mgr.handle_node_event(
                    "node-1",
                    {
                        "type": "cmd_result",
                        "cmd_id": cid,
                        "ok": True,
                        "tpmrs": [42, 43],
                        "udh_ref": 7,
                        "deleted": 3,
                        "sim_used": 0,
                        "sim_size": 30,
                        "at_log": ">> AT+CMGS",
                    },
                )

            ws2.send_json.side_effect = _auto_ack

            # Test send_sms_via_node (multipart)
            sent_parts = await mgr.send_sms_via_node(
                node_id="node-1",
                destination="+447711111111",
                text="A" * 180,
                unicode_flag=False,
            )
            assert len(sent_parts) == 2
            assert sent_parts[0]["tpmr"] == 42
            assert sent_parts[0]["udh"] == "050003070201"
            assert sent_parts[1]["tpmr"] == 43
            assert sent_parts[1]["udh"] == "050003070202"

            # Test flush_sim_via_node
            flush_res = await mgr.flush_sim_via_node("node-1", worker=worker)
            assert flush_res == {"deleted": 3, "sim_used": 0, "sim_size": 30}
            assert worker.sim_used == 0

            # Test command failure when ok=False
            async def _fail_ack(envelope: dict[str, Any]):
                await mgr.handle_node_event(
                    "node-1",
                    {"type": "cmd_result", "cmd_id": envelope["cmd_id"], "ok": False, "error": "CMS ERROR 500"},
                )

            ws2.send_json.side_effect = _fail_ack
            with pytest.raises(RuntimeError, match="CMS ERROR 500"):
                await mgr.dispatch_command("node-1", "at", {"command": "AT"})

            # Detach websocket -> marks session offline until next HTTP poll or WS reconnect
            await mgr.detach_websocket("node-1", ws2)
            assert sess.ws is None
            assert sess.transport == "offline"
            sess.transport = "http"
            sess.last_seen_mono = time.monotonic()

            # Dispatch command in HTTP mode queues in pending_commands
            task = asyncio.create_task(mgr.dispatch_command("node-1", "ping", timeout=5.0))
            await asyncio.sleep(0.02)
            assert len(sess.pending_commands) == 1
            queued_cmd = sess.pending_commands.popleft()
            await mgr.handle_node_event("node-1", {"type": "cmd_result", "cmd_id": queued_cmd["cmd_id"], "ok": True})
            res_http = await task
            assert res_http["ok"] is True

            # Offline dispatch raises RuntimeError
            with pytest.raises(RuntimeError, match="is offline"):
                await mgr.dispatch_command("offline-node", "ping")

            # Test handle_node_event: at_log, call_ring, sms_received, delivery_report, telemetry
            await mgr.handle_node_event("node-1", {"type": "at_log", "line": "AT+CSQ -> 21,0"})
            await mgr.handle_node_event("node-1", {"type": "call_ring", "caller": "+447755555555", "action": "hangup"})
            await mgr.handle_node_event(
                "node-1",
                {"type": "sms_received", "sender": "+447744444444", "text": "Hello ESP32", "smsc": "+4497100000"},
            )
            worker._process_incoming_messages.assert_awaited_once()

            await mgr.handle_node_event(
                "node-1",
                {"type": "delivery_report", "tpmr": 42, "destination": "+447711111111", "delivery_status": 0},
            )
            worker._process_status_reports.assert_awaited_once()

            # Telemetry update with CSQ, IMSI network lookup, CREG state, and DB persistence
            conn_cm_tel, _, _ = _make_mock_get_conn(fetchone_side_effect=[{"phone_id": "1000000001"}])
            with patch("app.services.esp32_manager.get_conn", conn_cm_tel):
                tel_ack = await mgr.handle_node_event(
                    "node-1",
                    {
                        "type": "telemetry",
                        "board_revision": "v1.4",
                        "pmu_chip": "AXP192",
                        "firmware_version": "1.0.0",
                        "mac_address": "11:22:33:44:55:66",
                        "local_ip": "192.168.1.88",
                        "wifi_ssid": "MyWiFi",
                        "wifi_rssi": -55,
                        "free_heap": 195000,
                        "uptime_sec": 120,
                        "battery_mv": 4050,
                        "battery_pct": 88,
                        "charging": True,
                        "usb_power": True,
                        "battery_full": False,
                        "battery_present": True,
                        "vbus_mv": 4980,
                        "battery_ma": 320,
                        "sim_vbat_mv": 4120,
                        "power_source": "USB (Charging)",
                        "imei": "861111222233334",
                        "imsi": "234159999999999",
                        "iccid": "8930019999",
                        "csq_rssi": 20,
                        "creg_stat": 1,
                        "sim_used": 2,
                        "sim_size": 30,
                        "modem_state": "Idle",
                        "locating": True,
                        "locate_remaining_sec": 18,
                    },
                )
                assert tel_ack["ok"] is True
                assert sess.net_name == "Vodafone"
                assert sess.network_state == "Registered (Home)"
                assert sess.signal_dbm == -73
                assert sess.usb_power is True
                assert sess.vbus_mv == 4980
                assert sess.battery_ma == 320
                assert sess.sim_vbat_mv == 4120
                assert sess.power_source == "USB (Charging)"
                assert sess.locating is True
                assert sess.locate_remaining_sec == 18
                worker._update_telemetry_db.assert_awaited()

            # IP5306 UPS battery failover telemetry (battery_mv=0 -> None, battery_pct/charging still preserved!)
            conn_cm_ip5306, _, _ = _make_mock_get_conn(fetchone_side_effect=[{"phone_id": "1000000001"}])
            with patch("app.services.esp32_manager.get_conn", conn_cm_ip5306):
                await mgr.handle_node_event(
                    "node-1",
                    {
                        "type": "telemetry",
                        "pmu_chip": "IP5306 (v1.3)",
                        "battery_mv": 0,
                        "battery_pct": 75,
                        "charging": False,
                        "usb_power": False,
                        "battery_full": False,
                        "battery_present": True,
                        "sim_vbat_mv": 3980,
                        "power_source": "Battery",
                    },
                )
                assert sess.battery_mv is None
                assert sess.battery_pct == 75
                assert sess.charging is False
                assert sess.usb_power is False
                assert sess.sim_vbat_mv == 3980
                assert sess.power_source == "Battery"
                tel_ip5306 = mgr.get_node_telemetry("node-1")
                assert tel_ip5306["battery"] == 75
                assert tel_ip5306["usb_power"] is False
                assert tel_ip5306["power_source"] == "Battery"

        # Test sms_received fallback DB insert when worker is not running, and telemetry IMSI auto-matching
        sess_unbound = mgr.get_or_create_session("node-unbound", None)
        conn_cm_fb, mock_conn_fb, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                {"phone_id": None},
                {"phone_id": "1000000099"},
            ]
        )
        with patch("app.services.esp32_manager.get_conn", conn_cm_fb):
            await mgr.handle_node_event(
                "node-unbound",
                {"type": "telemetry", "imsi": "234101234567890", "csq_rssi": 99, "battery": 75},
            )
            assert sess_unbound.phone_id == "1000000099"
            assert sess_unbound.net_name == "O2"
            assert sess_unbound.signal == 0

            await mgr.handle_node_event(
                "node-unbound",
                {"type": "sms_received", "sender": "1252", "text": "Καλημέρα", "coding": "Unicode_No_Compression"},
            )
            assert mock_conn_fb.commit.call_count >= 2

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 3. Router Tests (`/api/esp32/*` & `/api/sims/*` hardware commands)
# ---------------------------------------------------------------------------


def test_esp32_and_sims_hardware_routers():
    test_app = FastAPI()
    test_app.include_router(esp32_router_mod.router)
    test_app.include_router(sims_router_mod.router)

    admin_user = CurrentUser(id=1, username="admin", role="admin", allowed_sims=[])
    test_app.dependency_overrides[require_admin] = lambda: admin_user
    test_app.dependency_overrides[get_current_user] = lambda: admin_user

    client = TestClient(test_app)

    # 1. GET /api/esp32/nodes
    with patch.object(esp32_router_mod.esp32_manager, "list_nodes", new_callable=AsyncMock, return_value=[{"node_id": "n1"}]):
        r = client.get("/api/esp32/nodes")
        assert r.status_code == 200
        assert r.json() == [{"node_id": "n1"}]

    # 2. POST /api/esp32/nodes (success & 400 ValueError)
    with patch.object(
        esp32_router_mod.esp32_manager,
        "provision_node",
        new_callable=AsyncMock,
        return_value={"node_id": "n1", "api_key": "k", "config_h": "// cfg", "firmware_config_h": "// cfg"},
    ):
        r_prov = client.post("/api/esp32/nodes", json={"node_id": "n1", "label": "Node 1", "color": "#10b981"})
        assert r_prov.status_code == 200
        assert r_prov.json()["ok"] is True

    with patch.object(
        esp32_router_mod.esp32_manager,
        "provision_node",
        new_callable=AsyncMock,
        side_effect=ValueError("invalid node_id"),
    ):
        r_prov_err = client.post("/api/esp32/nodes", json={"node_id": "n1"})
        assert r_prov_err.status_code == 400

    # 3. POST /api/esp32/nodes/{node_id}/rotate-key (success & 404 KeyError)
    with patch.object(
        esp32_router_mod.esp32_manager,
        "rotate_node_key",
        new_callable=AsyncMock,
        return_value={"node_id": "n1", "api_key": "k2", "config_h": "// cfg2"},
    ):
        r_rot = client.post("/api/esp32/nodes/n1/rotate-key", json={"server_origin": "https://sms.test"})
        assert r_rot.status_code == 200
        assert r_rot.json()["api_key"] == "k2"

    with patch.object(
        esp32_router_mod.esp32_manager,
        "rotate_node_key",
        new_callable=AsyncMock,
        side_effect=KeyError("not found"),
    ):
        assert client.post("/api/esp32/nodes/missing/rotate-key").status_code == 404

    # 4. DELETE /api/esp32/nodes/{node_id} (success with delete_sim & 404)
    with patch.object(esp32_router_mod.esp32_manager, "delete_node", new_callable=AsyncMock, side_effect=[True, False]) as mock_del:
        r_del = client.delete("/api/esp32/nodes/n1?delete_sim=true")
        assert r_del.status_code == 200
        assert r_del.json()["delete_sim"] is True
        mock_del.assert_any_await("n1", delete_sim=True)
        assert client.delete("/api/esp32/nodes/n1").status_code == 404

    # 4b. PATCH /api/esp32/nodes/{node_id} & POST /api/esp32/nodes/{node_id}/discover-number
    with patch.object(
        esp32_router_mod.esp32_manager,
        "rename_node",
        new_callable=AsyncMock,
        return_value={"ok": True, "old_node_id": "n1", "node_id": "n2", "label": "Roof", "phone_id": "6980000001"},
    ):
        r_ren = client.patch("/api/esp32/nodes/n1", json={"new_node_id": "n2", "label": "Roof", "phone_id": "6980000001"})
        assert r_ren.status_code == 200
        assert r_ren.json()["node_id"] == "n2"

    with patch.object(
        esp32_router_mod.esp32_manager,
        "discover_phone_number",
        new_callable=AsyncMock,
        return_value={"ok": True, "found": True, "phone_number": "+306980000001", "method": "cnum", "steps": []},
    ):
        r_disc = client.post("/api/esp32/nodes/n2/discover-number", json={"allow_ussd": True})
        assert r_disc.status_code == 200
        assert r_disc.json()["phone_number"] == "+306980000001"

    # 5. POST /api/esp32/nodes/{node_id}/command (valid, invalid type 400, runtime error 503)
    r_bad_cmd = client.post("/api/esp32/nodes/n1/command", json={"type": "invalid_cmd"})
    assert r_bad_cmd.status_code == 400

    with patch.object(
        esp32_router_mod.esp32_manager,
        "dispatch_command",
        new_callable=AsyncMock,
        return_value={"ok": True, "response": "OK"},
    ):
        r_cmd = client.post("/api/esp32/nodes/n1/command", json={"type": "at", "payload": {"command": "AT"}})
        assert r_cmd.status_code == 200
        assert r_cmd.json()["result"]["response"] == "OK"

    with (
        patch.object(
            esp32_router_mod.esp32_manager,
            "dispatch_command",
            new_callable=AsyncMock,
            return_value={
                "ok": False,
                "deleted": 1,
                "sim_used": 1,
                "sim_size": 30,
                "remaining": [{"index": 2, "pdu": "00040A", "pdu_hash": "1234abcd"}],
            },
        ),
        patch.object(
            esp32_router_mod.esp32_manager,
            "archive_sim_pdus",
            new_callable=AsyncMock,
            return_value=[{"index": 2, "pdu_hash": "1234abcd"}],
        ) as mock_arch,
    ):
        r_fl1 = client.post("/api/esp32/nodes/n1/command", json={"type": "flush_sim", "payload": {}})
        assert r_fl1.status_code == 200
        assert r_fl1.json()["result"]["archived"] == 1
        assert r_fl1.json()["result"]["remaining"][0]["pdu_hash"] == "1234abcd"
        mock_arch.assert_awaited_once()

    with patch.object(
        esp32_router_mod.esp32_manager,
        "flush_sim_via_node",
        new_callable=AsyncMock,
        return_value={"deleted": 2, "sim_used": 0, "sim_size": 30, "archived": 1, "deleted_indexes": [2]},
    ) as mock_fl2:
        r_fl2 = client.post("/api/esp32/nodes/n1/command", json={"type": "flush_sim", "payload": {"force": True}})
        assert r_fl2.status_code == 200
        assert r_fl2.json()["result"]["archived"] == 1
        mock_fl2.assert_awaited_once_with(node_id="n1", force=True)

    # U2: Admin SIM archive list & delete routes
    with patch.object(
        esp32_router_mod.esp32_manager,
        "list_sim_archive",
        new_callable=AsyncMock,
        return_value={
            "total": 1,
            "limit": 100,
            "offset": 0,
            "retention_days": 90,
            "items": [{"id": 7, "node_id": "n1", "sim_slot": 3, "pdu_hash": "1234abcd", "text_decoded": "Hello"}],
        },
    ):
        r_arc = client.get("/api/esp32/nodes/n1/sim-archive")
        assert r_arc.status_code == 200
        assert r_arc.json()["total"] == 1
        assert r_arc.json()["items"][0]["text_decoded"] == "Hello"

    with patch.object(
        esp32_router_mod.esp32_manager,
        "delete_sim_archive_entry",
        new_callable=AsyncMock,
        side_effect=[True, False],
    ):
        r_del_ok = client.delete("/api/esp32/nodes/n1/sim-archive/7")
        assert r_del_ok.status_code == 200
        assert r_del_ok.json()["deleted_id"] == 7
        assert client.delete("/api/esp32/nodes/n1/sim-archive/999").status_code == 404

    with patch.object(
        esp32_router_mod.esp32_manager,
        "dispatch_command",
        new_callable=AsyncMock,
        side_effect=RuntimeError("offline"),
    ):
        assert client.post("/api/esp32/nodes/n1/command", json={"type": "ping"}).status_code == 503

    # 6. POST /api/esp32/heartbeat & /api/esp32/events
    sess = esp32_router_mod.esp32_manager.get_or_create_session("n1", "1000000001")
    sess.pending_commands.append({"type": "ping", "cmd_id": "hb-1"})

    with (
        patch.object(
            esp32_router_mod.esp32_manager,
            "authenticate_node",
            new_callable=AsyncMock,
            side_effect=[None, {"node_id": "n1", "phone_id": "1000000001"}, {"node_id": "n1", "phone_id": "1000000001"}],
        ),
        patch.object(
            esp32_router_mod.esp32_manager,
            "handle_node_event",
            new_callable=AsyncMock,
            return_value={"ok": True},
        ),
    ):
        assert client.post("/api/esp32/heartbeat", json={}).status_code == 401
        r_hb = client.post(
            "/api/esp32/heartbeat",
            headers={"X-ESP32-Node": "n1", "Authorization": "Bearer secret"},
            json={"csq_rssi": 18},
        )
        assert r_hb.status_code == 200
        assert len(r_hb.json()["commands"]) == 1

        r_ev = client.post(
            "/api/esp32/events",
            headers={"X-ESP32-Node": "n1", "X-ESP32-Key": "secret"},
            json={"type": "at_log", "line": "OK"},
        )
        assert r_ev.status_code == 200

    assert client.post("/api/esp32/events", content=b"not-json").status_code == 400

    # 7. WebSocket /api/esp32/ws (header auth + ping + event, and hello frame auth)
    with (
        patch.object(
            esp32_router_mod.esp32_manager,
            "authenticate_node",
            new_callable=AsyncMock,
            return_value={"node_id": "n1", "phone_id": "1000000001"},
        ),
        patch.object(esp32_router_mod.esp32_manager, "handle_node_event", new_callable=AsyncMock, return_value={"ok": True}),
    ):
        with client.websocket_connect("/api/esp32/ws?node_id=n1&token=secret") as ws:
            ack = ws.receive_json()
            assert ack["type"] == "hello_ack"
            ws.send_json({"type": "ping"})
            assert ws.receive_json() == {"type": "pong"}
            ws.send_json({"type": "telemetry", "csq_rssi": 22})

    # WebSocket first-frame hello auth (success and unauthorized)
    with (
        patch.object(
            esp32_router_mod.esp32_manager,
            "authenticate_node",
            new_callable=AsyncMock,
            side_effect=[{"node_id": "n1", "phone_id": "1000000001"}, None],
        ),
        patch.object(esp32_router_mod.esp32_manager, "handle_node_event", new_callable=AsyncMock, return_value={"ok": True}),
    ):
        with client.websocket_connect("/api/esp32/ws") as ws:
            ws.send_json({"type": "hello", "node_id": "n1", "api_key": "secret"})
            ack = ws.receive_json()
            assert ack["type"] == "hello_ack"

        with client.websocket_connect("/api/esp32/ws") as ws:
            ws.send_json({"type": "hello", "node_id": "n1", "api_key": "bad"})
            err = ws.receive_json()
            assert err["type"] == "error"

    # 8. /api/sims/{phone_id}/hard-reset, /ussd, /at-command
    with patch.object(sims_router_mod.modem_manager, "hard_reset_modem", new_callable=AsyncMock, return_value={"ok": True, "action": "hard_reset"}):
        assert client.post("/api/sims/1000000001/hard-reset").status_code == 200

    with patch.object(sims_router_mod.modem_manager, "send_ussd", new_callable=AsyncMock, return_value={"ok": True, "code": "*131#", "reply": "Balance 10 EUR"}):
        r_ussd = client.post("/api/sims/1000000001/ussd", json={"code": "*131#"})
        assert r_ussd.status_code == 200
        assert r_ussd.json()["reply"] == "Balance 10 EUR"

    with patch.object(sims_router_mod.modem_manager, "send_at_command", new_callable=AsyncMock, return_value={"ok": True, "command": "AT+CSQ", "response": "+CSQ: 20,0"}):
        r_at = client.post("/api/sims/1000000001/at-command", json={"command": "AT+CSQ"})
        assert r_at.status_code == 200
        assert r_at.json()["response"] == "+CSQ: 20,0"


# ---------------------------------------------------------------------------
# 4. ModemManager ESP32 Worker & Hardware Methods Tests
# ---------------------------------------------------------------------------


def test_modem_manager_esp32_worker_and_hardware_methods():
    async def _run():
        mgr = ModemManager()
        w_esp = SimModemWorker(mgr, "1000000001", "2341500001", "esp32://tcall-01", enabled=True)
        assert w_esp.is_esp32 is True
        assert w_esp.esp32_node_id == "tcall-01"
        mgr.workers["1000000001"] = w_esp

        # 1. get_worker_status for ESP32 node
        with (
            patch("app.services.esp32_manager.esp32_manager.is_node_online", return_value=True),
            patch("app.services.esp32_manager.esp32_manager.get_node_endpoint_label", return_value="WS 192.168.1.50"),
        ):
            st = mgr.get_worker_status("1000000001", "esp32://tcall-01")
            assert st["is_esp32"] is True
            assert st["esp32_node_id"] == "tcall-01"
            assert st["device_present"] is True
            assert st["symlink_target"] == "WS 192.168.1.50"

        # 2. reinitialize_modem, flush_sim_buffer, hard_reset_modem, send_ussd, send_at_command on ESP32 worker
        with (
            patch("app.services.esp32_manager.esp32_manager.is_node_online", return_value=True),
            patch("app.services.esp32_manager.esp32_manager.dispatch_command", new_callable=AsyncMock) as mock_disp,
        ):
            mock_disp.return_value = {"ok": True, "reply": "USSD OK", "response": "+CSQ: 21,0"}

            await mgr.reinitialize_modem("1000000001")
            mock_disp.assert_awaited_with("tcall-01", "reinit", timeout=25.0)

            hr = await mgr.hard_reset_modem("1000000001")
            assert hr["action"] == "hard_reset"

            ussd_res = await mgr.send_ussd("1000000001", "*131#")
            assert ussd_res["reply"] == "+CSQ: 21,0"

            at_res = await mgr.send_at_command("1000000001", "AT+CSQ")
            assert at_res["response"] == "+CSQ: 21,0"

        with patch("app.services.esp32_manager.esp32_manager.flush_sim_via_node", new_callable=AsyncMock) as mock_flush:
            mock_flush.return_value = {"deleted": 2, "sim_used": 0, "sim_size": 30}
            f_res = await mgr.flush_sim_buffer("1000000001")
            assert f_res["deleted"] == 2

        # 3. Validation errors on send_ussd / send_at_command / missing SIM
        with pytest.raises(ValueError, match="cannot be empty"):
            await mgr.send_ussd("1000000001", "   ")
        with pytest.raises(ValueError, match="must start with 'AT'"):
            await mgr.send_at_command("1000000001", "HELP")
        with (
            patch("app.services.modem_manager.get_conn", _make_mock_get_conn(fetchone_side_effect=[None])[0]),
            pytest.raises(RuntimeError, match="not found"),
        ):
            await mgr.hard_reset_modem("missing")

        # 4. Detached worker rejects hardware commands cleanly
        w_det = SimModemWorker(mgr, "1000000002", "2341500002", "", enabled=True)
        mgr.workers["1000000002"] = w_det

        conn_cm_det, _, _ = _make_mock_get_conn(fetchone_side_effect=[{"device_path": ""}] * 3)
        with patch("app.services.modem_manager.get_conn", conn_cm_det):
            with pytest.raises(RuntimeError):
                await mgr.hard_reset_modem("1000000002")
            with pytest.raises(RuntimeError):
                await mgr.send_ussd("1000000002", "*131#")
            with pytest.raises(RuntimeError):
                await mgr.send_at_command("1000000002", "AT")

        # 6. ESP32 _process_outbound_queue and _run_loop (offline -> online -> stop)
        queued_rows = [
            {
                "id": 10,
                "gammu_id": 500,
                "destination": "+447711111111",
                "text_decoded": "Hello from ESP32 worker",
                "created_by_username": "admin",
            }
        ]
        conn_cm_q, mock_conn_q, _ = _make_mock_get_conn(fetchall_side_effect=[queued_rows])
        with (
            patch("app.services.modem_manager.get_conn", conn_cm_q),
            patch(
                "app.services.esp32_manager.esp32_manager.send_sms_via_node",
                new_callable=AsyncMock,
                return_value=[{"seq_pos": 1, "tpmr": 12, "coding": "Default_No_Compression", "udh": "", "text": "Hello from ESP32 worker"}],
            ) as mock_send_via,
        ):
            await w_esp._process_outbound_queue()
            mock_send_via.assert_awaited_once()
            assert mock_conn_q.commit.called

        # Test _run_loop ESP32 branch (first iteration offline, second iteration online, then stop)
        online_states = iter([False, True])

        def _fake_online(_nid: str):
            try:
                return next(online_states)
            except StopIteration:
                w_esp._stop_requested = True
                return True

        w_esp._connected = True
        w_esp.wake_event.set()
        with (
            patch("app.services.esp32_manager.esp32_manager.is_node_online", side_effect=_fake_online),
            patch("app.services.esp32_manager.esp32_manager.get_node_telemetry", return_value={"imei": "123"}),
            patch.object(w_esp, "_mark_offline_db", new_callable=AsyncMock),
            patch.object(w_esp, "_update_telemetry_db", new_callable=AsyncMock),
            patch.object(w_esp, "_process_outbound_queue", new_callable=AsyncMock, side_effect=lambda: setattr(w_esp, "_stop_requested", True)),
            patch("app.services.modem_manager.asyncio.wait_for", new_callable=AsyncMock),
        ):
            await w_esp._run_loop()
            assert w_esp.active_state == "active"

    asyncio.run(_run())


def test_esp32_rename_and_five_stage_phone_discovery():
    # Unit-test MSISDN parsers
    assert _extract_cnum_or_cpbr_number('+CNUM: "Own","+306981234567",145\r\nOK') == "+306981234567"
    assert _extract_cnum_or_cpbr_number('+CPBR: 1,"6981234567",129,"MySIM"\r\nOK') == "6981234567"
    # EF_MSISDN (0x6F40) BCD decode: +306981234567 -> len=7 (1 TON + 6 BCD bytes), TON=91, BCD=03 96 18 32 54 76
    ef_hex = ("FF" * 14) + "07" + "91" + "039618325476" + ("FF" * 6)
    assert _decode_ef_msisdn_hex(f'+CRSM: 144,0,"{ef_hex}"\r\nOK') == "+306981234567"
    # USSD UCS-2 hex decode ("Your number is +306981234567")
    ucs2_hex = "Your number is +306981234567".encode("utf-16-be").hex().upper()
    num, readable = _extract_ussd_number(f'+CUSD: 0,"{ucs2_hex}",72')
    assert num == "+306981234567"
    assert "Your number is" in readable

    async def _run():
        mgr = Esp32Manager()
        sess = mgr.get_or_create_session("tcall-old", "tcall-old")
        sess.ws = AsyncMock()
        sess.imsi = "202010000000001"
        sess.net_name = "Cosmote"

        # 1. rename_node (label + node_id + phone_id + live NVS push)
        conn_cm_ren, mock_conn_ren, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                {"node_id": "tcall-old", "label": "Old", "phone_id": "tcall-old", "imsi": "202010000000001"},
                None,  # new_node_id free
                None,  # new_phone_id free
                {
                    "phone_id": "tcall-old",
                    "label": "Old",
                    "color": "#10b981",
                    "imsi": "202010000000001",
                    "active": True,
                    "forward_enabled": True,
                    "forward_emails": [],
                    "forward_sender": "SMS <noreply@example.com>",
                    "created_at": datetime.now(timezone.utc),
                },
            ]
        )
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm_ren),
            patch.object(mgr, "dispatch_command", new_callable=AsyncMock, return_value={"ok": True}) as mock_disp,
            patch.object(mm.modem_manager, "remove_worker", new_callable=AsyncMock) as mock_rm_w,
            patch.object(mm.modem_manager, "reload_sim", new_callable=AsyncMock) as mock_rel_w,
        ):
            ren = await mgr.rename_node("tcall-old", new_node_id="tcall-roof", label="Roof SIM", phone_id="6981234567")
            assert ren["ok"] is True
            assert ren["node_id"] == "tcall-roof"
            assert ren["phone_id"] == "6981234567"
            assert ren["pushed_to_device"] is True
            assert "tcall-roof" in mgr.sessions and "tcall-old" not in mgr.sessions
            mock_disp.assert_awaited_with("tcall-old", "set_config", {"node_id": "tcall-roof"}, timeout=12.0, raise_on_error=False)
            mock_rm_w.assert_awaited_once_with("tcall-old")
            mock_rel_w.assert_awaited_once_with("6981234567")
            assert mock_conn_ren.commit.called

        # 2. discover_phone_number Stage 1 (AT+CNUM)
        with patch.object(mgr, "dispatch_command", new_callable=AsyncMock, return_value={"response": '+CNUM: "Own","+306981234567",145\r\nOK'}):
            d1 = await mgr.discover_phone_number("tcall-roof")
            assert d1["found"] is True
            assert d1["method"] == "cnum"
            assert d1["phone_number"] == "+306981234567"

        # 3. discover_phone_number Stage 4 (Missed Call +CLIP) when Stages 1-3 empty
        peer_w = MagicMock()
        peer_w.enabled = True
        peer_w._connected = True
        peer_w.is_esp32 = False
        peer_w.wake_event = MagicMock()

        async def _fake_dispatch_call(_nid: str, cmd_type: str, payload: dict[str, Any] | None = None, **_kw: Any):
            cmd = (payload or {}).get("cmd") or (payload or {}).get("command") or ""
            if cmd.startswith("ATD"):
                asyncio.get_running_loop().call_soon(mgr.notify_incoming_call, "6980000099", "+306987654321")
                return {"response": "OK"}
            return {"response": "OK"}

        with (
            patch.dict(mm.modem_manager.workers, {"6980000099": peer_w}, clear=False),
            patch.object(mgr, "dispatch_command", side_effect=_fake_dispatch_call),
        ):
            d4 = await mgr.discover_phone_number("tcall-roof", peer_phone_id="6980000099", allow_ussd=False, allow_call=True, allow_sms=True)
            assert d4["found"] is True
            assert d4["method"] == "missed_call"
            assert d4["phone_number"] == "+306987654321"

        # 4. discover_phone_number Stage 5 (SMS Loopback fallback)
        async def _fake_send_sms(_nid: str, _dest: str, text: str, **_kw: Any):
            asyncio.get_running_loop().call_soon(mgr.notify_incoming_sms, "6980000099", "+306989999999", text)
            return [{"seq_pos": 1, "tpmr": 1, "coding": "Default_No_Compression", "udh": "", "text": text}]

        with (
            patch.dict(mm.modem_manager.workers, {"6980000099": peer_w}, clear=False),
            patch.object(mgr, "dispatch_command", new_callable=AsyncMock, return_value={"response": "OK"}),
            patch.object(mgr, "send_sms_via_node", side_effect=_fake_send_sms),
        ):
            d5 = await mgr.discover_phone_number("tcall-roof", peer_phone_id="6980000099", allow_ussd=False, allow_call=False, allow_sms=True)
            assert d5["found"] is True
            assert d5["method"] == "sms_loopback"
            assert d5["phone_number"] == "+306989999999"

    asyncio.run(_run())


# ---------------------------------------------------------------------------
# 7. Phone Profile Device Attachment (ESP32 / Go Agent Modem / Detached)
# ---------------------------------------------------------------------------


def test_attach_and_detach_profile_device_preserves_messages_and_settings():
    from app.routers import system as system_router_mod

    async def _run():
        mgr = Esp32Manager()
        base_sim = {
            "phone_id": "306981234567",
            "label": "Vodafone Main",
            "color": "#10b981",
            "imsi": "202051234567890",
            "device_path": "agent://rpi-01/202051234567890",
            "active": True,
            "forward_enabled": True,
            "forward_emails": ["ops@example.com"],
            "forward_sender": "SMS <sms@example.com>",
        }

        # 1. Attach existing ESP32 node (cleaning empty auto-created placeholder 'tcall-01')
        updated_esp_sim = {**base_sim, "device_path": "esp32://tcall-01"}
        conn_cm, _, mock_cur = _make_mock_get_conn(
            fetchone_side_effect=[
                base_sim,  # SELECT * FROM sim WHERE phone_id
                {"node_id": "tcall-01", "label": "Roof", "phone_id": "tcall-01", "board_revision": "v1.4", "imsi": ""},
                {"total_refs": 0},  # empty placeholder check
                updated_esp_sim,  # UPDATE sim RETURNING *
            ],
            fetchall_side_effect=[
                [],  # previously bound esp32 nodes for pid
                [],  # extra sim rows pointing to esp32://tcall-01
            ],
        )

        sess = mgr.get_or_create_session("tcall-01", "tcall-01")
        sess.transport = "http"
        sess.last_seen_mono = time.monotonic()

        with (
            patch("app.services.esp32_manager.get_conn", conn_cm),
            patch("app.services.esp32_manager.hub.broadcast"),
            patch("app.services.modem_manager.modem_manager.reload_sim", new_callable=AsyncMock) as mock_reload,
            patch("app.services.modem_manager.modem_manager.remove_worker", new_callable=AsyncMock) as mock_remove_worker,
            patch("app.services.system_manager.get_sim_service_status", new_callable=AsyncMock, return_value={"service_active": "active", "is_esp32": True}),
        ):
            res = await mgr.attach_device_to_profile(
                "306981234567",
                "esp32",
                esp32_node_id="tcall-01",
                remove_empty_placeholder=True,
            )

        assert res["ok"] is True
        assert res["old_device_type"] == "agent"
        assert res["device_type"] == "esp32"
        assert res["device_path"] == "esp32://tcall-01"
        assert res["removed_placeholder_phone_id"] == "tcall-01"
        assert res["sim"]["label"] == "Vodafone Main"
        assert res["sim"]["forward_emails"] == ["ops@example.com"]
        assert mgr.sessions["tcall-01"].phone_id == "306981234567"
        mock_remove_worker.assert_awaited_once_with("tcall-01")
        mock_reload.assert_awaited_once_with("306981234567")

        sqls = [str(call.args[0]) for call in mock_cur.execute.call_args_list]
        update_sim_sql = [s for s in sqls if "UPDATE sim" in s and "RETURNING *" in s][0]
        assert "label" not in update_sim_sql
        assert "forward_" not in update_sim_sql
        assert not any("UPDATE inbox" in s or "DELETE FROM inbox" in s or ("sms_status_log" in s and "UPDATE" in s) for s in sqls)

        # 2. Attach ESP32 node bound to a profile that HAS messages (must detach cleanly, NEVER delete)
        conn_cm2, _, mock_cur2 = _make_mock_get_conn(
            fetchone_side_effect=[
                base_sim,
                {"node_id": "tcall-02", "label": "Backup", "phone_id": "tcall-02", "board_revision": "v1.3", "imsi": ""},
                {"total_refs": 14},
                {**base_sim, "device_path": "esp32://tcall-02"},
            ],
            fetchall_side_effect=[[], []],
        )
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm2),
            patch("app.services.esp32_manager.hub.broadcast"),
            patch("app.services.modem_manager.modem_manager.reload_sim", new_callable=AsyncMock) as mock_reload2,
            patch("app.services.modem_manager.modem_manager.remove_worker", new_callable=AsyncMock) as mock_remove2,
            patch("app.services.system_manager.get_sim_service_status", new_callable=AsyncMock, return_value={"service_active": "active", "is_esp32": True}),
        ):
            res2 = await mgr.attach_device_to_profile("306981234567", "esp32", esp32_node_id="tcall-02")

        assert res2["removed_placeholder_phone_id"] is None
        assert res2["detached_previous_phone_ids"] == ["tcall-02"]
        mock_remove2.assert_not_awaited()
        assert mock_reload2.await_count == 2
        assert not any("DELETE FROM sim" in str(c.args[0]) for c in mock_cur2.execute.call_args_list)

        # 3. Attach brand-new ESP32 node inline (returns config_h + API key)
        conn_cm3, _, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                base_sim,
                None,
                {**base_sim, "device_path": "esp32://tcall-new"},
            ],
            fetchall_side_effect=[[]],
        )
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm3),
            patch("app.services.esp32_manager.hub.broadcast"),
            patch("app.services.modem_manager.modem_manager.reload_sim", new_callable=AsyncMock),
            patch("app.services.system_manager.get_sim_service_status", new_callable=AsyncMock, return_value={"service_active": "active", "is_esp32": True}),
        ):
            res3 = await mgr.attach_device_to_profile(
                "306981234567",
                "esp32",
                esp32_node_id="tcall-new",
                create_new_node=True,
                board_revision="v1.4",
                server_origin="https://sms.test.local",
            )
        assert res3["created_node"] is True
        assert res3["api_key"].startswith("tcall_")
        assert '#define TCALL_NODE_ID       "tcall-new"' in res3["config_h"]
        assert 'wss://sms.test.local/api/esp32/ws' in res3["config_h"]

        # 4. Detach device ('none') — keeps profile, messages & settings; unbinds ESP32 cleanly
        detached_sim = {**base_sim, "device_path": ""}
        conn_cm_det, _, _ = _make_mock_get_conn(
            fetchone_side_effect=[updated_esp_sim, detached_sim],
            fetchall_side_effect=[[{"node_id": "tcall-01"}]],
        )
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm_det),
            patch("app.services.esp32_manager.hub.broadcast"),
            patch("app.services.modem_manager.modem_manager.reload_sim", new_callable=AsyncMock) as mock_reload_det,
            patch("app.services.system_manager.get_sim_service_status", new_callable=AsyncMock, return_value={"service_active": "inactive", "device_type": "none"}),
        ):
            res_det = await mgr.attach_device_to_profile("306981234567", "none", keep_esp32_node=True)

        assert res_det["ok"] is True
        assert res_det["old_device_type"] == "esp32"
        assert res_det["device_type"] == "none"
        assert res_det["device_path"] == ""
        assert res_det["unbound_esp32_nodes"] == ["tcall-01"]
        assert mgr.sessions["tcall-01"].phone_id is None
        mock_reload_det.assert_awaited_once_with("306981234567")

        # 5. Attach Go Agent modem (carries forward IMSI, unbinds ESP32, detaches conflicting profile)
        esp_sim_no_imsi = {**base_sim, "imsi": "", "device_path": "esp32://tcall-01"}
        agent_sim_after = {**base_sim, "imsi": "202059999999999", "device_path": "agent://rpi-01/202059999999999"}
        conn_cm4, _, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                esp_sim_no_imsi,
                {"agent_id": "rpi-01", "modem_key": "202059999999999", "imsi": "202059999999999", "phone_id": "306900000000"},
                agent_sim_after,
            ],
            fetchall_side_effect=[
                [{"node_id": "tcall-01"}],  # bound esp32 nodes
                [],  # extra sim rows pointing to agent://rpi-01/202059999999999
            ],
        )
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm4),
            patch("app.services.esp32_manager.hub.broadcast"),
            patch("app.services.modem_manager.modem_manager.reload_sim", new_callable=AsyncMock) as mock_reload_conflict,
            patch("app.services.system_manager.get_sim_service_status", new_callable=AsyncMock, return_value={"service_active": "active", "is_agent": True}),
        ):
            res4 = await mgr.attach_device_to_profile(
                "306981234567",
                "agent",
                agent_id="rpi-01",
                modem_key="202059999999999",
                keep_esp32_node=True,
            )

        assert res4["ok"] is True
        assert res4["old_device_type"] == "esp32"
        assert res4["device_type"] == "agent"
        assert res4["device_path"] == "agent://rpi-01/202059999999999"
        assert res4["imsi"] == "202059999999999"
        assert res4["unbound_esp32_nodes"] == ["tcall-01"]
        assert res4["detached_previous_phone_ids"] == ["306900000000"]
        assert mock_reload_conflict.await_count == 2

        # 6. Reject invalid agent_id
        with pytest.raises(ValueError, match="agent_id"):
            await mgr.attach_device_to_profile("306981234567", "agent", agent_id="../bad", modem_key="123")

        # 7. Unattached ESP32 provisioning (create_sim=False does NOT create dummy SIM profile)
        conn_cm_unatt, _, mock_cur_unatt = _make_mock_get_conn()
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm_unatt),
            patch("app.services.modem_manager.modem_manager.reload_sim", new_callable=AsyncMock) as mock_reload_u,
        ):
            res_u = await mgr.provision_node(node_id="tcall-bare", label="Bench", phone_id=None, create_sim=False)
        assert res_u["phone_id"] is None
        mock_reload_u.assert_not_awaited()
        assert not any("INSERT INTO sim" in str(c.args[0]) for c in mock_cur_unatt.execute.call_args_list)

        # 8. Router HTTP tests for PUT /api/system/sims/{phone_id}/device (200, 404, 409)
        app = FastAPI()
        app.include_router(system_router_mod.router)
        app.dependency_overrides[require_admin] = lambda: CurrentUser(id=1, username="admin", role="admin", allowed_sims=[])
        client = TestClient(app)

        with patch.object(
            system_router_mod.esp32_manager,
            "attach_device_to_profile",
            new_callable=AsyncMock,
            return_value={"ok": True, "phone_id": "306981234567", "device_type": "esp32", "device_path": "esp32://tcall-01"},
        ):
            r_ok = client.put("/api/system/sims/306981234567/device", json={"device_type": "esp32", "esp32_node_id": "tcall-01"})
            assert r_ok.status_code == 200
            assert r_ok.json()["device_path"] == "esp32://tcall-01"

        with patch.object(
            system_router_mod.esp32_manager,
            "attach_device_to_profile",
            new_callable=AsyncMock,
            side_effect=KeyError("Phone profile not found"),
        ):
            assert client.put("/api/system/sims/missing/device", json={"device_type": "none"}).status_code == 404

        with patch.object(
            system_router_mod.esp32_manager,
            "attach_device_to_profile",
            new_callable=AsyncMock,
            side_effect=FileExistsError("already exists"),
        ):
            assert client.put(
                "/api/system/sims/306981234567/device",
                json={"device_type": "esp32", "esp32_node_id": "tcall-01", "create_new_node": True},
            ).status_code == 409

        # 9. Rename phone profile preserving messages, RBAC, settings, and attached device
        conn_cm_ren, _, mock_cur_ren = _make_mock_get_conn(
            fetchone_side_effect=[
                updated_esp_sim,  # SELECT * FROM sim WHERE phone_id = old
                None,             # SELECT phone_id FROM sim WHERE phone_id = new
            ]
        )
        mgr.sessions["tcall-01"].phone_id = "306981234567"
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm_ren),
            patch("app.services.modem_manager.modem_manager.remove_worker", new_callable=AsyncMock) as mock_rm_ren,
            patch("app.services.modem_manager.modem_manager.reload_sim", new_callable=AsyncMock) as mock_rl_ren,
        ):
            ren = await mgr.rename_phone_profile("306981234567", "6981234567")
        assert ren["ok"] is True
        assert ren["old_phone_id"] == "306981234567"
        assert ren["phone_id"] == "6981234567"
        assert mgr.sessions["tcall-01"].phone_id == "6981234567"
        mock_rm_ren.assert_awaited_once_with("306981234567")
        mock_rl_ren.assert_awaited_once_with("6981234567")
        ren_sqls = [str(c.args[0]) for c in mock_cur_ren.execute.call_args_list]
        assert any('UPDATE inbox SET "RecipientID"' in s for s in ren_sqls)
        assert any("UPDATE outbound_message SET phone_id" in s for s in ren_sqls)
        assert any("UPDATE agent_modem SET phone_id" in s for s in ren_sqls)
        assert not any("sms_status_log" in s for s in ren_sqls)

        with patch.object(
            system_router_mod.esp32_manager,
            "rename_phone_profile",
            new_callable=AsyncMock,
            return_value={"ok": True, "old_phone_id": "306981234567", "phone_id": "6981234567", "device_path": "esp32://tcall-01"},
        ):
            r_ren = client.post("/api/system/sims/306981234567/rename", json={"new_phone_id": "6981234567"})
            assert r_ren.status_code == 200
            assert r_ren.json()["phone_id"] == "6981234567"

    asyncio.run(_run())


def test_patch_sim_imsi_preserves_esp32_and_detached_device_path():
    app = FastAPI()
    app.include_router(sims_router_mod.router)
    app.dependency_overrides[get_current_user] = lambda: CurrentUser(id=1, username="admin", role="admin", allowed_sims=[])
    client = TestClient(app)

    for dev_path in ("esp32://tcall-01", "agent://rpi-01/202051234567890", ""):
        sim_row = {
            "phone_id": "306981234567",
            "label": "Roof SIM",
            "color": "#10b981",
            "imsi": "202051234567890",
            "device_path": dev_path,
            "active": True,
            "forward_enabled": True,
            "forward_emails": ["ops@example.com"],
            "forward_sender": "sms@example.com",
        }
        conn_cm, _, mock_cur = _make_mock_get_conn(fetchone_side_effect=[sim_row, sim_row])

        with (
            patch("app.routers.sims.get_conn", conn_cm),
            patch("app.routers.sims.modem_manager.reload_sim", new_callable=AsyncMock),
        ):
            r = client.patch("/api/sims/306981234567", json={"label": "Roof SIM", "imsi": "202051234567890"})
            assert r.status_code == 200

        sqls = [str(c.args[0]) for c in mock_cur.execute.call_args_list]
        assert not any("SET device_path" in s for s in sqls)


def test_unbound_esp32_telemetry_does_not_steal_usb_sim():
    """An unbound ESP32 node reporting the same IMSI as a USB SIM must not rebind or overwrite USB telemetry."""
    async def _run():
        mgr = Esp32Manager()
        # Simulate stale in-memory binding before DB tells us node was unbound (phone_id=None)
        sess = mgr.get_or_create_session("tcall-unbound", "306981234567")
        usb_worker = MagicMock()
        usb_worker.is_esp32 = False
        usb_worker.esp32_node_id = None
        usb_worker.network_state = "Registered (Home)"
        usb_worker._update_telemetry_db = AsyncMock()
        fake_mm = MagicMock()
        fake_mm.workers = {"306981234567": usb_worker}

        conn_cm, _, mock_cur = _make_mock_get_conn(
            fetchone_side_effect=[
                {"phone_id": None},  # UPDATE esp32_node RETURNING phone_id (unbound in DB)
                None,                # SELECT phone_id FROM sim ... (USB SIM excluded by SQL filter)
            ]
        )
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm),
            patch("app.services.esp32_manager.hub.broadcast"),
            patch("app.services.modem_manager.modem_manager", fake_mm),
        ):
            await mgr.handle_node_event(
                "tcall-unbound",
                {
                    "type": "telemetry",
                    "imsi": "202051234567890",
                    "network_state": "Searching...",
                    "signal": 0,
                },
            )

        assert sess.phone_id is None
        assert usb_worker.network_state == "Registered (Home)"
        usb_worker._update_telemetry_db.assert_not_awaited()
        # Confirm the auto-match SQL explicitly excludes local USB device_paths
        sqls = [str(c.args[0]) for c in mock_cur.execute.call_args_list]
        match_sql = [s for s in sqls if "SELECT phone_id FROM sim" in s][0]
        assert "device_path LIKE 'esp32://%%'" in match_sql

        # Even if DB still returned a phone_id whose worker is now USB, telemetry sync must skip it
        conn_cm_race, _, _ = _make_mock_get_conn(fetchone_side_effect=[{"phone_id": "306981234567"}])
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm_race),
            patch("app.services.esp32_manager.hub.broadcast"),
            patch("app.services.modem_manager.modem_manager", fake_mm),
        ):
            await mgr.handle_node_event(
                "tcall-unbound",
                {"type": "telemetry", "network_state": "Offline", "signal": 0},
            )
        assert usb_worker.network_state == "Registered (Home)"
        usb_worker._update_telemetry_db.assert_not_awaited()

    asyncio.run(_run())


def test_esp32_sim_removed_clears_stale_imsi_carrier_and_signal():
    """When an ESP32 node has no SIM (or board is swapped), stale IMSI/carrier/signal/Ready must be cleared."""
    async def _run():
        mgr = Esp32Manager()
        sess = mgr.get_or_create_session("tcall-3")
        sess.ws = AsyncMock()
        sess.imei = "860000000000103"
        sess.imsi = "202050000000103"
        sess.iccid = "89300500000000000103"
        sess.net_name = "Vodafone GR"
        sess.net_code = "20205"
        sess.signal = 48
        sess.csq_rssi = 15
        sess.modem_state = "Ready"
        sess.network_state = "Registered (Home)"

        conn_cm, _, mock_cur = _make_mock_get_conn(fetchone_side_effect=[{"phone_id": None}])
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm),
            patch("app.services.esp32_manager.hub.broadcast"),
        ):
            await mgr.handle_node_event(
                "tcall-3",
                {
                    "type": "heartbeat",
                    "modem_ready": True,
                    "cpin": "NO_SIM_OR_ERROR",
                    "imei": "860000000000109",
                    "imsi": "",
                    "iccid": "",
                    "net_name": "",
                    "csq_rssi": 16,
                    "creg": "0,0",
                    "cell_registered": False,
                },
            )

        assert sess.imei == "860000000000109"
        assert sess.imsi == ""
        assert sess.iccid == ""
        assert sess.net_name == ""
        assert sess.net_code == ""
        assert sess.signal == 0
        assert sess.csq_rssi is None
        assert sess.modem_state == "No SIM"
        assert sess.network_state == "No SIM"

        # Verify UPDATE esp32_node passes clear_sim_identity=True so DB stale IMSI/ICCID are overwritten
        update_call = mock_cur.execute.call_args_list[0]
        params = update_call.args[1]
        assert params[24] is True and params[25] == ""  # clear_sim_identity + empty imsi
        assert params[27] is True and params[28] == ""  # clear_iccid_identity + empty iccid

        # Verify list_nodes returns live empty IMSI/ICCID even if DB row still had stale values
        db_row = {
            "node_id": "tcall-3",
            "label": "tcall-3",
            "phone_id": None,
            "api_key_prefix": "tcall_abc",
            "board_revision": "v1.3",
            "pmu_chip": "IP5306",
            "firmware_version": "2.7.0-ipv6",
            "mac_address": "02:00:00:00:00:03",
            "local_ip": "192.0.2.218",
            "wifi_ssid": "LabWiFi",
            "wifi_rssi": -60,
            "free_heap": 180000,
            "uptime_sec": 300,
            "battery_mv": 4200,
            "battery_pct": 100,
            "charging": False,
            "imei": "860000000000103",
            "imsi": "202050000000103",
            "iccid": "89300500000000000103",
            "created_at": None,
            "last_seen_at": None,
            "sim_label": None,
            "sim_color": None,
            "sim_active": None,
        }
        conn_cm_list, _, _ = _make_mock_get_conn(fetchall_side_effect=[[db_row]])
        with patch("app.services.esp32_manager.get_conn", conn_cm_list):
            nodes = await mgr.list_nodes()
        assert len(nodes) == 1
        assert nodes[0]["imsi"] == ""
        assert nodes[0]["iccid"] == ""
        assert nodes[0]["net_name"] == ""
        assert nodes[0]["signal"] == 0
        assert nodes[0]["modem_state"] == "No SIM"
        assert nodes[0]["network_state"] == "No SIM"

        # Registration Denied (CREG=0,3) with unlocked SIM must NOT fabricate carrier or show "Ready"
        conn_cm_denied, _, _ = _make_mock_get_conn(fetchone_side_effect=[{"phone_id": None}, None])
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm_denied),
            patch("app.services.esp32_manager.hub.broadcast"),
        ):
            await mgr.handle_node_event(
                "tcall-2",
                {
                    "type": "heartbeat",
                    "modem_ready": True,
                    "cpin": "READY",
                    "imei": "860000000000102",
                    "imsi": "202050000000101",
                    "iccid": "89300500000000000101",
                    "net_name": "",
                    "csq_rssi": 25,
                    "creg": "0,3",
                    "cell_registered": False,
                },
            )
        sess2 = mgr.get_or_create_session("tcall-2")
        assert sess2.imsi == "202050000000101"
        assert sess2.net_name == ""
        assert sess2.network_state == "Registration Denied"
        assert sess2.modem_state == "Registration Denied"

    asyncio.run(_run())


def test_esp32_sim_swap_rebinds_exclusively_without_duplicate_phone_id():
    """Swapping a SIM from tcall-2 into tcall-1 detaches stale binding on tcall-2 and moves phone_id exclusively."""
    async def _run():
        mgr = Esp32Manager()
        sess1 = mgr.get_or_create_session("tcall-1")
        sess2 = mgr.get_or_create_session("tcall-2", "6900000101")

        # 1. tcall-2 now reports SIM ...102 while DB still had it bound to 6900000101 (...101) -> detaches 6900000101 & binds 6900000102
        conn_cm_2, _, mock_cur_2 = _make_mock_get_conn(
            fetchone_side_effect=[
                {"phone_id": "6900000101", "bound_sim_imsi": "202050000000101"},
                {"phone_id": "6900000102"},
            ]
        )
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm_2),
            patch("app.services.esp32_manager.hub.broadcast"),
            patch.object(mm.modem_manager, "reload_sim", new_callable=AsyncMock) as mock_reload,
        ):
            await mgr.handle_node_event(
                "tcall-2",
                {
                    "type": "heartbeat",
                    "modem_ready": True,
                    "cpin": "READY",
                    "imsi": "202050000000102",
                    "creg": "0,1",
                    "cell_registered": True,
                },
            )
            assert sess2.phone_id == "6900000102"
            sqls_2 = [str(c.args[0]) for c in mock_cur_2.execute.call_args_list]
            assert any("SET phone_id = NULL WHERE node_id = %s" in s for s in sqls_2)
            assert any("SET phone_id = NULL WHERE phone_id = %s AND node_id <> %s" in s for s in sqls_2)
            assert mock_reload.await_count == 2

        # 2. Simulate duplicate in-memory stale holder, then tcall-1 reports SIM ...101 -> claims 6900000101 exclusively
        sess2.phone_id = "6900000101"
        conn_cm_1, _, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                {"phone_id": None, "bound_sim_imsi": None},
                {"phone_id": "6900000101"},
            ]
        )
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm_1),
            patch("app.services.esp32_manager.hub.broadcast"),
            patch.object(mm.modem_manager, "reload_sim", new_callable=AsyncMock),
        ):
            await mgr.handle_node_event(
                "tcall-1",
                {
                    "type": "heartbeat",
                    "modem_ready": True,
                    "cpin": "READY",
                    "imsi": "202050000000101",
                    "creg": "0,1",
                    "cell_registered": True,
                },
            )
        assert sess1.phone_id == "6900000101"
        assert sess2.phone_id is None

    asyncio.run(_run())


def test_decode_deliver_pdu_alphanumeric_greek_gsm7_and_udh():
    from app.services.multipart import (
        decode_deliver_pdu,
        rescue_legacy_esp32_gsm7_text,
        rescue_legacy_esp32_sender,
    )

    # 1. Legacy 2.7.0 rescue: Viva nibble-swapped hex + raw GSM-7 Greek/EUR control bytes
    assert rescue_legacy_esp32_sender("6D4BD3C0") == "Viva"
    assert rescue_legacy_esp32_sender("1252") == "1252"
    assert rescue_legacy_esp32_sender("+306900000101") == "+306900000101"
    # 0x10=Δ, 0x15=Ω, 0x16=Π, 0x18=Σ, 0x1B 0x65=€
    raw_legacy = "\x10\x15PO 10\x1be"
    assert rescue_legacy_esp32_gsm7_text(raw_legacy) == "ΔΩPO 10€"

    # 2. Full 3GPP SMS-DELIVER PDU: alphanumeric sender "Viva" (D6B43D0C), GSM-7 with UDH 0500032A0201 + "ΔΩPO 10€"
    def pack_gsm7_with_udh(udh_bytes: bytes, septets: list[int]) -> tuple[int, bytes]:
        fill_bits = (7 - ((len(udh_bytes) * 8) % 7)) % 7
        skip_septets = (len(udh_bytes) * 8 + fill_bits) // 7
        udl = skip_septets + len(septets)
        bitstream = 0
        bitpos = fill_bits
        for s in septets:
            bitstream |= (s & 0x7F) << bitpos
            bitpos += 7
        body_len = (bitpos + 7) // 8
        body_bytes = bitstream.to_bytes(body_len, "little")
        return udl, udh_bytes + body_bytes

    udh = bytes.fromhex("0500032A0201")
    # Δ(0x10) Ω(0x15) P O ' ' 1 0 ESC(0x1B) e(0x65)
    septets = [0x10, 0x15, ord("P"), ord("O"), ord(" "), ord("1"), ord("0"), 0x1B, 0x65]
    udl, ud = pack_gsm7_with_udh(udh, septets)
    pdu = (
        "00"  # SMSC len 0
        "44"  # SMS-DELIVER (0x04) + UDHI (0x40)
        "07"  # OA semi-octets (7 -> 4 bytes = 28 bits -> 4 septets "Viva")
        "D0"  # Alphanumeric TOA
        "D6B43D0C"  # "Viva"
        "00"  # PID
        "00"  # DCS GSM-7
        "62213171030080"  # SCTS
        f"{udl:02X}"
        + ud.hex().upper()
    )
    decoded = decode_deliver_pdu(pdu)
    assert decoded is not None
    assert decoded["sender"] == "Viva"
    assert decoded["text"] == "ΔΩPO 10€"
    assert decoded["udh"] == "0500032A0201"
    assert decoded["coding"] == "Default_No_Compression"

    # 3. UCS-2 Greek + Emoji surrogate pair PDU
    msg_ucs2 = "Καλημέρα 🚀".encode("utf-16-be")
    pdu_ucs2 = (
        "00"
        "04"
        "04"
        "81"
        "2125"  # 1252
        "00"
        "08"  # DCS UCS-2
        "62213171030080"
        f"{len(msg_ucs2):02X}"
        + msg_ucs2.hex().upper()
    )
    dec_ucs2 = decode_deliver_pdu(pdu_ucs2)
    assert dec_ucs2 is not None
    assert dec_ucs2["sender"] == "1252"
    assert dec_ucs2["text"] == "Καλημέρα 🚀"
    assert dec_ucs2["coding"] == "Unicode_No_Compression"


def test_esp32_ws_accepts_unescaped_gsm7_control_chars_without_disconnect():
    app = FastAPI()
    app.include_router(esp32_router_mod.router)
    client = TestClient(app)

    received_payloads: list[dict[str, Any]] = []

    async def fake_handle_event(node_id: str, payload: dict[str, Any]):
        received_payloads.append(payload)
        return {"ok": True}

    with (
        patch.object(
            esp32_router_mod.esp32_manager,
            "authenticate_node",
            new_callable=AsyncMock,
            return_value={"node_id": "tcall-3", "phone_id": "6900000103"},
        ),
        patch.object(esp32_router_mod.esp32_manager, "attach_websocket", new_callable=AsyncMock),
        patch.object(esp32_router_mod.esp32_manager, "detach_websocket", new_callable=AsyncMock),
        patch.object(
            esp32_router_mod.esp32_manager,
            "handle_node_event",
            new_callable=AsyncMock,
            side_effect=fake_handle_event,
        ),
    ):
        with client.websocket_connect("/api/esp32/ws?node_id=tcall-3&token=test_key") as ws:
            hello = ws.receive_json()
            assert hello["type"] == "hello_ack"

            # Raw JSON with unescaped GSM-7 control chars (exact ArduinoJson 7 bug on 2.7.0-ipv6!)
            raw_json = (
                '{"type":"sms_received","event_id":"ev-42","sender":"6D4BD3C0",'
                '"text":"\x10\x15PO 10\x1be"}'
            )
            ws.send_text(raw_json)
            ack = ws.receive_json()
            assert ack["type"] == "ack"
            assert ack["ok"] is True
            assert ack["event_id"] == "ev-42"

            # Follow-up ping confirms socket stayed alive!
            ws.send_text('{"type":"ping"}')
            assert ws.receive_json() == {"type": "pong"}

    assert len(received_payloads) == 1
    assert received_payloads[0]["sender"] == "6D4BD3C0"


def test_esp32_worker_waits_for_cellular_registration_before_sending_outbound():
    async def _run():
        w = SimModemWorker(ModemManager(), "6900000103", "202050000000103", "esp32://tcall-3", True)
        # 1st loop: Searching... (must NOT dispatch outbound); 2nd loop: Registered (Home) (dispatches & stops)
        tels = iter(
            [
                {"imei": "860000000000103", "network_state": "Searching..."},
                {"imei": "860000000000103", "network_state": "Registered (Home)"},
            ]
        )
        observed_states: list[str] = []

        async def fake_wait_for(_coro, timeout=2.0):
            _coro.close()
            observed_states.append(w.modem_state)

        with (
            patch("app.services.esp32_manager.esp32_manager.is_node_online", return_value=True),
            patch("app.services.esp32_manager.esp32_manager.get_node_telemetry", side_effect=lambda _nid: next(tels)),
            patch.object(w, "_update_telemetry_db", new_callable=AsyncMock),
            patch.object(
                w,
                "_process_outbound_queue",
                new_callable=AsyncMock,
                side_effect=lambda: setattr(w, "_stop_requested", True),
            ) as mock_process,
            patch("app.services.modem_manager.asyncio.wait_for", side_effect=fake_wait_for),
        ):
            await w._run_loop()

        assert mock_process.await_count == 1
        assert observed_states[0] == "Waiting for Network (Searching...)"
        assert w.modem_state == "Idle"

    asyncio.run(_run())


def test_esp32_sms_received_deduplicates_by_event_id_fallback():
    async def _run():
        mgr = Esp32Manager()
        mgr.get_or_create_session("tcall-dedup", None)

        # 1st attempt: not in inbox_meta -> inserts inbox and stamps source_event_id
        conn_cm_1, mock_conn_1, mock_cur_1 = _make_mock_get_conn(
            fetchone_side_effect=[None, {"ID": 777}]
        )
        with patch("app.services.esp32_manager.get_conn", conn_cm_1):
            res1 = await mgr.handle_node_event(
                "tcall-dedup",
                {
                    "type": "sms_received",
                    "event_id": "sms-0123456789abcdef0123456789abcdef",
                    "sender": "+306912345678",
                    "text": "OTP 123456",
                },
            )
        assert res1 == {"ok": True}
        assert mock_conn_1.commit.await_count == 1
        sqls_1 = [str(c.args[0]) for c in mock_cur_1.execute.call_args_list]
        assert any("SELECT inbox_id FROM inbox_meta WHERE source_event_id" in s for s in sqls_1)
        assert any("INSERT INTO inbox" in s for s in sqls_1)
        assert any("UPDATE inbox_meta SET source_event_id" in s for s in sqls_1)

        # 2nd attempt (retry after dropped ACK): found in inbox_meta -> returns ok=True without INSERT
        conn_cm_2, mock_conn_2, mock_cur_2 = _make_mock_get_conn(
            fetchone_side_effect=[{"inbox_id": 777}]
        )
        with patch("app.services.esp32_manager.get_conn", conn_cm_2):
            res2 = await mgr.handle_node_event(
                "tcall-dedup",
                {
                    "type": "sms_received",
                    "event_id": "sms-0123456789abcdef0123456789abcdef",
                    "sender": "+306912345678",
                    "text": "OTP 123456",
                },
            )
        assert res2["ok"] is True
        assert res2["deduplicated"] is True
        assert res2["inbox_id"] == 777
        assert mock_conn_2.commit.await_count == 0
        sqls_2 = [str(c.args[0]) for c in mock_cur_2.execute.call_args_list]
        assert not any("INSERT INTO inbox" in s for s in sqls_2)

        # 3rd attempt: concurrent race hits inbox_meta_source_event_idx -> rollback & return ok=True
        class UniqueViolation(Exception):
            pass

        conn_cm_3, mock_conn_3, mock_cur_3 = _make_mock_get_conn(
            fetchone_side_effect=[None, {"ID": 778}]
        )
        mock_conn_3.rollback = AsyncMock()
        orig_execute = mock_cur_3.execute

        async def racing_execute(sql, params=None):
            if "UPDATE inbox_meta SET source_event_id" in str(sql):
                raise UniqueViolation("duplicate key value violates unique constraint inbox_meta_source_event_idx")
            return await orig_execute(sql, params)

        mock_cur_3.execute = AsyncMock(side_effect=racing_execute)
        with patch("app.services.esp32_manager.get_conn", conn_cm_3):
            res3 = await mgr.handle_node_event(
                "tcall-dedup",
                {
                    "type": "sms_received",
                    "event_id": "sms-0123456789abcdef0123456789abcdef",
                    "sender": "+306912345678",
                    "text": "OTP 123456",
                },
            )
        assert res3 == {"ok": True, "deduplicated": True}
        assert mock_conn_3.rollback.await_count == 1
        assert mock_conn_3.commit.await_count == 0

    asyncio.run(_run())


def test_esp32_worker_process_incoming_deduplicates_by_source_event_id():
    async def _run():
        w = SimModemWorker(ModemManager(), "6900000101", "202050000000101", "esp32://tcall-1", True)
        msg = {
            "sender": "+306912345678",
            "text": "OTP 999888",
            "dt": datetime(2026, 12, 14, 14, 0, 0),
            "coding": "Default_No_Compression",
            "udh": "",
            "smsc": "",
            "class": -1,
            "parts_count": 1,
            "source_event_id": "sms-abcdef0123456789abcdef0123456789",
        }

        # Fresh insert writes inbox + source_event_id + phones.Received
        conn_cm_1, mock_conn_1, mock_cur_1 = _make_mock_get_conn(
            fetchone_side_effect=[None, {"ID": 901}]
        )
        with patch("app.services.modem_manager.get_conn", conn_cm_1):
            await w._process_incoming_messages([msg])
        assert mock_conn_1.commit.await_count == 1
        sqls_1 = [str(c.args[0]) for c in mock_cur_1.execute.call_args_list]
        assert any("UPDATE inbox_meta SET source_event_id" in s for s in sqls_1)

        # Retried duplicate is skipped without INSERT or phones increment
        conn_cm_2, mock_conn_2, mock_cur_2 = _make_mock_get_conn(
            fetchone_side_effect=[{"inbox_id": 901}]
        )
        with patch("app.services.modem_manager.get_conn", conn_cm_2):
            await w._process_incoming_messages([msg])
        assert mock_conn_2.commit.await_count == 0
        sqls_2 = [str(c.args[0]) for c in mock_cur_2.execute.call_args_list]
        assert not any("INSERT INTO inbox" in s for s in sqls_2)
        assert not any("UPDATE phones" in s for s in sqls_2)

    asyncio.run(_run())


def test_decode_deliver_pdu_mwi_dcs_and_scts():
    from app.services.multipart import decode_deliver_pdu

    # SMS-DELIVER with DCS=0xC8 (message waiting voicemail, GSM-7 — must NOT decode as UCS-2),
    # SCTS = 26-12-14 18:10:05 +02:00 (swapped nibbles: 62 21 41 81 01 50 80), text = "hellohello"
    pdu_mwi = (
        "00"              # SMSC len 0
        "04"              # SMS-DELIVER, no UDHI
        "0A910396000000"  # OA: +3069000000
        "00"              # PID
        "C8"              # DCS: MWI discard, GSM-7
        "62214181015080"  # SCTS: 2026-12-14T18:10:05+02:00
        "0A"              # UDL = 10 septets
        "E8329BFD4697D9EC37"  # "hellohello"
    )
    decoded = decode_deliver_pdu(pdu_mwi)
    assert decoded is not None
    assert decoded["coding"] == "Default_No_Compression"
    assert decoded["text"] == "hellohello"
    assert decoded["sent_at"] == "2026-12-14T18:10:05+02:00"

    # Negative timezone offset in SCTS: 0x0A -> sign bit 3 set (0x08), quarters=20 -> -05:00
    pdu_neg_tz = (
        "00"
        "04"
        "0A910396000000"
        "00"
        "00"
        "6221412100000A"  # 2026-12-14T12:00:00-05:00 (0x0A: lo&7=2, hi=0 -> 20 quarters? wait: lo=2, hi=0 -> 2*10+0=20 quarters = 300m = -05:00)
        "0A"
        "E8329BFD4697D9EC37"
    )
    decoded_neg = decode_deliver_pdu(pdu_neg_tz)
    assert decoded_neg is not None
    assert decoded_neg["sent_at"] == "2026-12-14T12:00:00-05:00"


def test_esp32_undecodable_sms_modem_event_and_sent_at():
    async def _run():
        mgr = Esp32Manager()
        worker = MagicMock()
        worker.wake_event = MagicMock()
        worker.append_at_log = MagicMock()
        worker._process_incoming_messages = AsyncMock()
        sess = mgr.get_or_create_session("tcall-2", "6900000102")

        with patch.dict(mm.modem_manager.workers, {"6900000102": worker}, clear=False):
            # L6: sms_undecodable returns ok=True so ESP32 deletes corrupted slot
            res_u = await mgr.handle_node_event(
                "tcall-2",
                {
                    "type": "sms_undecodable",
                    "event_id": "sms-deadbeef00000000deadbeef00000000",
                    "sim_index": 4,
                    "raw_pdu": "ABCD",
                    "reason": "pdu_too_short",
                },
            )
            assert res_u == {"ok": True, "logged": True}

            # H3/M1: modem_event updates cpin and returns ok=True
            res_m = await mgr.handle_node_event(
                "tcall-2",
                {
                    "type": "modem_event",
                    "event": "cpin_changed",
                    "detail": "SIM PIN",
                    "cpin": "SIM PIN",
                },
            )
            assert res_m == {"ok": True}
            assert sess.cpin == "SIM PIN"

            # L7: sent_at ISO timestamp from SCTS is stored as naive UTC dt
            res_s = await mgr.handle_node_event(
                "tcall-2",
                {
                    "type": "sms_received",
                    "event_id": "sms-11112222333344445555666677778888",
                    "sender": "+3069000000",
                    "text": "Delayed SMS",
                    "sent_at": "2026-12-14T18:10:05+02:00",
                },
            )
            assert res_s == {"ok": True}
            pushed = worker._process_incoming_messages.await_args.args[0][0]
            assert pushed["dt"] == datetime(2026, 12, 14, 16, 10, 5)

    asyncio.run(_run())


def test_esp32_291_telemetry_and_cmd_queued():
    async def _run():
        mgr = Esp32Manager()
        sess = mgr.get_or_create_session("tcall-9")
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        sess.pending_futures["cmd-99"] = fut

        # cmd_queued must acknowledge cleanly WITHOUT resolving the pending future
        q_res = await mgr.handle_node_event(
            "tcall-9",
            {"type": "cmd_queued", "cmd_id": "cmd-99", "queued": 1},
        )
        assert q_res == {"ok": True, "queued": True}
        assert not fut.done()

        # 2.9.x telemetry fields parse and populate session state
        conn_cm, _, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                {"phone_id": None, "bound_sim_imsi": None},
                {"phone_id": None, "bound_sim_imsi": None},
            ]
        )
        with patch("app.services.esp32_manager.get_conn", conn_cm):
            hb_res = await mgr.handle_node_event(
                "tcall-9",
                {
                    "type": "hello",
                    "firmware_version": "2.9.5",
                    "fw_seq": 20905,
                    "ota_pending_verify": True,
                    "signed_ota_enforced": True,
                    "stack_hwm_bytes": 2480,
                    "offline_reboots": 2,
                    "sms_quarantined_count": 1,
                    "sms_config_error": "HTTP 401",
                    "last_power_urc": "UNDER-VOLTAGE POWER DOWN",
                    "has_ap_pass": True,
                    "has_custom_ca": True,
                    "custom_ca_len": 1824,
                },
            )
            assert hb_res["ok"] is True
            assert sess.fw_seq == 20905
            assert sess.ota_pending_verify is True
            assert sess.signed_ota_enforced is True
            assert sess.stack_hwm_bytes == 2480
            assert sess.offline_reboots == 2
            assert sess.sms_quarantined_count == 1
            assert sess.sms_config_error == "HTTP 401"
            assert sess.last_power_urc == "UNDER-VOLTAGE POWER DOWN"
            assert sess.has_ap_pass is True
            assert sess.custom_ca_len == 1824

            # Omitting sms_config_error in subsequent heartbeat clears stale config error
            await mgr.handle_node_event(
                "tcall-9",
                {
                    "type": "hello",
                    "sms_quarantined_count": 0,
                    "nvs_used_entries": 180,
                    "nvs_available_entries": 324,
                },
            )
            assert sess.sms_quarantined_count == 0
            assert sess.sms_config_error == ""
            assert sess.nvs_used_entries == 180
            assert sess.nvs_available_entries == 324

        # V4: list_nodes surfaces fw_seq, ota_pending_verify, and signed_ota_enforced
        v4_row = {
            "node_id": "tcall-9",
            "label": "tcall-9",
            "phone_id": None,
            "api_key_prefix": "tcall_9",
            "board_revision": "v1.4",
            "pmu_chip": "AXP192",
            "firmware_version": "2.9.5",
            "fw_seq": 20905,
            "ota_pending_verify": True,
            "signed_ota_enforced": True,
            "mac_address": "",
            "local_ip": "",
            "wifi_ssid": "",
            "wifi_rssi": None,
            "free_heap": None,
            "uptime_sec": None,
            "battery_mv": None,
            "battery_pct": None,
            "charging": False,
            "imei": "",
            "imsi": "",
            "iccid": "",
            "created_at": None,
            "last_seen_at": None,
            "sim_label": None,
            "sim_color": None,
            "sim_active": None,
        }
        conn_cm_v4, _, _ = _make_mock_get_conn(fetchall_side_effect=[[v4_row]])
        with patch("app.services.esp32_manager.get_conn", conn_cm_v4):
            listed = await mgr.list_nodes()
        assert listed[0]["fw_seq"] == 20905
        assert listed[0]["ota_pending_verify"] is True
        assert listed[0]["signed_ota_enforced"] is True

        # W5: Rollback to <=2.9.3 (heartbeat has firmware_version without fw_seq / ota_pending_verify)
        # clears stale fw_seq & ota_pending_verify in session, DB UPDATE, and list_nodes().
        conn_cm_rb, _, cur_rb = _make_mock_get_conn(
            fetchone_side_effect=[{"phone_id": None, "bound_sim_imsi": None}]
        )
        with patch("app.services.esp32_manager.get_conn", conn_cm_rb):
            await mgr.handle_node_event(
                "tcall-9",
                {
                    "type": "hello",
                    "firmware_version": "2.9.3",
                    "signed_ota_enforced": True,
                },
            )
        assert sess.firmware_version == "2.9.3"
        assert sess.fw_seq is None
        assert sess.ota_pending_verify is None
        assert sess.ota_seq_cleared is True
        rb_params = cur_rb.execute.call_args_list[0].args[1]
        assert rb_params[5] is True and rb_params[6] is None  # clear_ota_seq_state + fw_seq=None
        assert rb_params[7] is True and rb_params[8] is None  # clear_ota_seq_state + ota_pending_verify=None
        conn_cm_v4_rb, _, _ = _make_mock_get_conn(fetchall_side_effect=[[v4_row]])
        with patch("app.services.esp32_manager.get_conn", conn_cm_v4_rb):
            listed_rb = await mgr.list_nodes()
        assert listed_rb[0]["firmware_version"] == "2.9.3"
        assert listed_rb[0]["fw_seq"] is None
        assert listed_rb[0]["ota_pending_verify"] is None

        # S2 & T3: result_unknown=True raises RuntimeError when raise_on_error=True,
        # AND normalizes to ok=False + error even when raise_on_error=False!
        ws = MagicMock()
        async def _send_unknown(env):
            await mgr.handle_node_event(
                "tcall-9",
                {"type": "cmd_result", "cmd_id": env["cmd_id"], "duplicate": True, "result_unknown": True},
            )
        ws.send_json = AsyncMock(side_effect=_send_unknown)
        sess.ws = ws
        try:
            await mgr.dispatch_command("tcall-9", "send_sms", {"destination": "+3069000000", "text": "hi"})
            raise AssertionError("Expected RuntimeError on result_unknown")
        except RuntimeError as exc:
            assert "unknown outcome" in str(exc)

        non_throw_res = await mgr.dispatch_command("tcall-9", "set_config", {"node_id": "tcall-9"}, raise_on_error=False)
        assert non_throw_res["ok"] is False
        assert non_throw_res["result_unknown"] is True
        assert "unknown outcome" in non_throw_res["error"]

        # T3: rename_node sets pushed_to_device=False and records push_error when set_config fails/result_unknown
        conn_cm_rn, _, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                {"node_id": "tcall-9", "label": "Old", "phone_id": None, "imsi": ""},
                None,
            ]
        )
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm_rn),
            patch.object(mm.modem_manager, "reload_sim", new_callable=AsyncMock),
        ):
            rn_res = await mgr.rename_node("tcall-9", new_node_id="tcall-9b")
            assert rn_res["pushed_to_device"] is False
            assert "unknown outcome" in (rn_res["push_error"] or "")
        # Restore session key for subsequent checks
        sess = mgr.sessions.pop("tcall-9b")
        sess.node_id = "tcall-9"
        mgr.sessions["tcall-9"] = sess

        # S4, T2, T4, U1, U2 & U7: Two-phase confirmed flush_sim verifies FNV-1a PDU hash (U7),
        # encrypts raw_pdu + text_decoded when SMS_ENCRYPTION_KEY is set (U1), logs zero PII,
        # persists into esp32_sim_archive before sending confirm=[{index, pdu_hash}], and decrypts via list_sim_archive (U2).
        from app.config import settings as app_settings
        from app.services.esp32_manager import _fnv1a32_hex
        from app.services.sms_crypto import generate_sms_encryption_key, is_encrypted_value, reset_sms_crypto_cache

        calls: list[dict[str, Any]] = []
        # Valid GSM-7 DELIVER PDU (sender "+306912345678" / text "Hello")
        sample_pdu = "00040C9103962143658700006221412100008005C8329BFD06"
        sample_hash = _fnv1a32_hex(sample_pdu)
        short_pdu = "00040A"
        short_hash = _fnv1a32_hex(short_pdu)

        async def _send_flush(env):
            calls.append(env)
            if not env.get("force"):
                await mgr.handle_node_event(
                    "tcall-9",
                    {
                        "type": "cmd_result",
                        "cmd_id": env["cmd_id"],
                        "ok": False,
                        "deleted": 1,
                        "sim_used": 1,
                        "sim_size": 30,
                        "remaining": [
                            {"index": 3, "pdu": sample_pdu, "pdu_hash": sample_hash},
                            # U7: mismatched hash & empty PDU must be rejected and NOT confirmed
                            {"index": 4, "pdu": sample_pdu, "pdu_hash": "00000000"},
                            {"index": 5, "pdu": "", "pdu_hash": "deadbeef"},
                        ],
                    },
                )
            else:
                assert env.get("confirm") == [{"index": 3, "pdu_hash": sample_hash}]
                await mgr.handle_node_event(
                    "tcall-9",
                    {
                        "type": "cmd_result",
                        "cmd_id": env["cmd_id"],
                        "ok": True,
                        "deleted": 1,
                        "undelivered_deleted": 1,
                        "deleted_indexes": [3],
                        "kept_indexes": [],
                        "mismatched_indexes": [],
                        "sim_used": 0,
                        "sim_size": 30,
                    },
                )
        ws.send_json = AsyncMock(side_effect=_send_flush)
        enc_key = generate_sms_encryption_key()
        conn_cm_arch, mock_conn_arch, mock_cur_arch = _make_mock_get_conn()
        with (
            patch.object(app_settings, "sms_encryption_key", enc_key),
            patch("app.services.esp32_manager.get_conn", conn_cm_arch),
            patch("app.services.esp32_manager.logger.warning") as mock_warn,
        ):
            reset_sms_crypto_cache()
            flushed = await mgr.flush_sim_via_node("tcall-9", force=True)
            arch_calls = [c for c in mock_cur_arch.execute.await_args_list if "INSERT INTO esp32_sim_archive" in str(c.args[0])]
            assert len(arch_calls) == 1
            stored_pdu = arch_calls[0].args[1][4]
            stored_text = arch_calls[0].args[1][6]
            assert is_encrypted_value(stored_pdu)
            assert is_encrypted_value(stored_text)
            assert sample_pdu not in stored_pdu
            assert "Hello" not in stored_text

            # U2: list_sim_archive decrypts stored raw_pdu and text_decoded transparently
            conn_cm_list, _, _ = _make_mock_get_conn(
                fetchone_side_effect=[{"total": 1}],
                fetchall_side_effect=[
                    [
                        {
                            "id": 1,
                            "node_id": "tcall-9",
                            "phone_id": None,
                            "sim_slot": 3,
                            "pdu_hash": sample_hash,
                            "raw_pdu": stored_pdu,
                            "sender": "+306912345678",
                            "text_decoded": stored_text,
                            "source": "flush_sim_recovered",
                            "archived_at": datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc),
                        }
                    ]
                ],
            )
            with patch("app.services.esp32_manager.get_conn", conn_cm_list):
                listed = await mgr.list_sim_archive("tcall-9")
            assert listed["total"] == 1
            assert listed["items"][0]["raw_pdu"] == sample_pdu
            assert listed["items"][0]["text_decoded"] == "Hello"
            assert listed["retention_days"] == 90

            # U2: delete_sim_archive_entry
            conn_cm_del_a, _, _ = _make_mock_get_conn(fetchone_side_effect=[{"id": 1}, None])
            with patch("app.services.esp32_manager.get_conn", conn_cm_del_a):
                assert await mgr.delete_sim_archive_entry("tcall-9", 1) is True
                assert await mgr.delete_sim_archive_entry("tcall-9", 999) is False
        reset_sms_crypto_cache()

        assert len(calls) == 2
        assert mock_conn_arch.commit.called
        # Ensure raw PDU / decoded text PII never leaks into application logs
        warn_text = " ".join(str(a) for call in mock_warn.call_args_list for a in call.args)
        assert sample_hash in warn_text
        assert sample_pdu not in warn_text
        assert "Hello" not in warn_text
        assert flushed == {
            "deleted": 2,
            "sim_used": 0,
            "sim_size": 30,
            "archived": 1,
            "deleted_indexes": [3],
        }

        # T4: Phase-2 reply with ok=True but unconfirmed kept_indexes=[5] still reports remaining=1
        async def _send_flush_kept(env):
            if not env.get("force"):
                await mgr.handle_node_event(
                    "tcall-9",
                    {
                        "type": "cmd_result",
                        "cmd_id": env["cmd_id"],
                        "ok": False,
                        "deleted": 0,
                        "sim_used": 2,
                        "sim_size": 30,
                        "remaining": [{"index": 3, "pdu": short_pdu, "pdu_hash": short_hash}],
                    },
                )
            else:
                await mgr.handle_node_event(
                    "tcall-9",
                    {
                        "type": "cmd_result",
                        "cmd_id": env["cmd_id"],
                        "ok": True,
                        "deleted": 1,
                        "undelivered_deleted": 1,
                        "deleted_indexes": [3],
                        "kept_indexes": [5],
                        "mismatched_indexes": [],
                        "sim_used": 1,
                        "sim_size": 30,
                    },
                )
        ws.send_json = AsyncMock(side_effect=_send_flush_kept)
        conn_cm_arch_k, _, _ = _make_mock_get_conn()
        with patch("app.services.esp32_manager.get_conn", conn_cm_arch_k):
            flushed_kept = await mgr.flush_sim_via_node("tcall-9", force=True)
        assert flushed_kept["remaining"] == 1
        assert flushed_kept["kept_indexes"] == [5]
        assert "partial" not in flushed_kept

        # T4: Phase-2 reply with mismatched_indexes (ok=False, partial=True) or unconfirmed kept_indexes (ok=True)
        # accurately reports remaining count instead of assuming 0.
        async def _send_flush_mismatch(env):
            if not env.get("force"):
                await mgr.handle_node_event(
                    "tcall-9",
                    {
                        "type": "cmd_result",
                        "cmd_id": env["cmd_id"],
                        "ok": False,
                        "deleted": 0,
                        "sim_used": 2,
                        "sim_size": 30,
                        "remaining": [{"index": 3, "pdu": short_pdu, "pdu_hash": short_hash}],
                    },
                )
            else:
                await mgr.handle_node_event(
                    "tcall-9",
                    {
                        "type": "cmd_result",
                        "cmd_id": env["cmd_id"],
                        "ok": False,
                        "partial": True,
                        "deleted": 0,
                        "undelivered_deleted": 0,
                        "deleted_indexes": [],
                        "kept_indexes": [3, 5],
                        "mismatched_indexes": [3],
                        "sim_used": 2,
                        "sim_size": 30,
                    },
                )
        ws.send_json = AsyncMock(side_effect=_send_flush_mismatch)
        conn_cm_arch2, _, _ = _make_mock_get_conn()
        with patch("app.services.esp32_manager.get_conn", conn_cm_arch2):
            flushed_mm = await mgr.flush_sim_via_node("tcall-9", force=True)
        assert flushed_mm["remaining"] == 2
        assert flushed_mm["kept_indexes"] == [3, 5]
        assert flushed_mm["mismatched_indexes"] == [3]
        assert flushed_mm["partial"] is True

    asyncio.run(_run())


def test_esp32_ws_keepalive_ping_and_pong():
    test_app = FastAPI()
    test_app.include_router(esp32_router_mod.router)
    client = TestClient(test_app)

    # Direct manager test: pong updates last_seen without invoking _update_session_telemetry / DB
    async def _run_mgr():
        mgr = Esp32Manager()
        sess = mgr.get_or_create_session("n-ka", "1000000001")
        sess.last_seen_mono = 0.0
        with patch.object(mgr, "_update_session_telemetry", new_callable=AsyncMock) as mock_upd:
            res = await mgr.handle_node_event("n-ka", {"type": "pong", "ok": True})
            assert res == {"ok": True}
            assert sess.last_seen_mono > 0.0
            mock_upd.assert_not_awaited()

    asyncio.run(_run_mgr())

    # WebSocket router test: server sends periodic {"type":"ping"}, client replies {"type":"pong"} without echo ack
    with (
        patch.object(esp32_router_mod, "ESP32_WS_KEEPALIVE_SEC", 0.05),
        patch.object(
            esp32_router_mod.esp32_manager,
            "authenticate_node",
            new_callable=AsyncMock,
            return_value={"node_id": "n-ka", "phone_id": "1000000001"},
        ),
        patch.object(
            esp32_router_mod.esp32_manager,
            "handle_node_event",
            new_callable=AsyncMock,
            return_value={"ok": True},
        ) as mock_ev,
    ):
        with client.websocket_connect("/api/esp32/ws?node_id=n-ka&token=secret") as ws:
            ack = ws.receive_json()
            assert ack["type"] == "hello_ack"
            ka = ws.receive_json()
            assert ka == {"type": "ping"}
            ws.send_json({"type": "pong", "ok": True})
            ws.send_json({"type": "ping"})
            reply = ws.receive_json()
            # Skip any extra scheduled server ping if it raced ahead of the pong reply
            if reply == {"type": "ping"}:
                reply = ws.receive_json()
            assert reply == {"type": "pong"}
        assert any(call.args[1].get("type") == "pong" for call in mock_ev.await_args_list)


def test_esp32_modem_cooldown_and_resume():
    from app.auth import CurrentUser, require_admin

    test_app = FastAPI()
    test_app.include_router(esp32_router_mod.router)
    test_app.dependency_overrides[require_admin] = lambda: CurrentUser(
        id=1, username="admin", role="admin", allowed_sims=[]
    )
    client = TestClient(test_app)

    # 1. Command router validation & dispatch for modem_cooldown and modem_resume
    with patch.object(
        esp32_router_mod.esp32_manager,
        "dispatch_command",
        new_callable=AsyncMock,
        return_value={"ok": True, "modem_cooldown": True, "modem_cooldown_remaining_sec": 300},
    ) as mock_disp:
        r_cd = client.post(
            "/api/esp32/nodes/tcall-2/command",
            json={"type": "modem_cooldown", "payload": {"duration_sec": 300}},
        )
        assert r_cd.status_code == 200
        assert r_cd.json()["result"]["modem_cooldown"] is True
        mock_disp.assert_awaited_once_with(
            node_id="tcall-2",
            cmd_type="modem_cooldown",
            payload={"duration_sec": 300},
            timeout=30.0,
            raise_on_error=False,
        )

        r_res = client.post("/api/esp32/nodes/tcall-2/command", json={"type": "modem_resume"})
        assert r_res.status_code == 200

        r_bad = client.post(
            "/api/esp32/nodes/tcall-2/command",
            json={"type": "modem_cooldown", "payload": {"duration_sec": 9999}},
        )
        assert r_bad.status_code == 400

        r_bad_bool = client.post(
            "/api/esp32/nodes/tcall-2/command",
            json={"type": "modem_cooldown", "payload": {"duration_sec": True}},
        )
        assert r_bad_bool.status_code == 400

    # 2. Telemetry handling preserves IMSI/ICCID and formats Cool-down state cleanly
    async def _run_mgr():
        mgr = Esp32Manager()
        sess = mgr.get_or_create_session("tcall-2", "6900000102")
        sess.imsi = "202050000000102"
        sess.iccid = "89300500000000000102"
        conn_cm, _, _ = _make_mock_get_conn(fetchone_side_effect=[{"phone_id": "6900000102"}])
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm),
            patch.object(mm.modem_manager, "reload_sim", new_callable=AsyncMock),
        ):
            await mgr._update_session_telemetry(
                sess,
                {
                    "modem_ready": False,
                    "cpin": "COOLDOWN",
                    "creg": "0,0",
                    "modem_cooldown": True,
                    "modem_cooldown_remaining_sec": 285,
                    "imsi": "",
                    "iccid": "",
                },
                mm.modem_manager,
            )
        assert sess.modem_cooldown is True
        assert sess.modem_cooldown_remaining_sec == 285
        assert sess.imsi == "202050000000102"
        assert sess.iccid == "89300500000000000102"
        assert sess.modem_state == "Cool-down (4m 45s)"
        assert sess.network_state == "Paused (Cool-down)"

        # Resume telemetry clears cooldown cleanly
        conn_cm2, _, _ = _make_mock_get_conn(fetchone_side_effect=[{"phone_id": "6900000102"}])
        with (
            patch("app.services.esp32_manager.get_conn", conn_cm2),
            patch.object(mm.modem_manager, "reload_sim", new_callable=AsyncMock),
        ):
            await mgr._update_session_telemetry(
                sess,
                {
                    "modem_ready": True,
                    "cpin": "READY",
                    "creg": "0,1",
                    "modem_cooldown": False,
                    "modem_cooldown_remaining_sec": 0,
                    "imsi": "202050000000102",
                },
                mm.modem_manager,
            )
        assert sess.modem_cooldown is False
        assert sess.modem_cooldown_remaining_sec == 0

    asyncio.run(_run_mgr())


def test_esp32_ad1_restart_logging(caplog):
    async def _run():
        mgr = Esp32Manager()
        sess = mgr.get_or_create_session("tcall-test", "1000000001")

        async def _send(payload: dict[str, Any]):
            conn_cm, _, _ = _make_mock_get_conn(fetchone_side_effect=[{"phone_id": "1000000001"}])
            with (
                patch("app.services.esp32_manager.get_conn", conn_cm),
                patch.object(mm.modem_manager, "reload_sim", new_callable=AsyncMock),
            ):
                await mgr._update_session_telemetry(sess, payload, mm.modem_manager)

        with caplog.at_level("WARNING", logger="sms.esp32_manager"):
            # 1. First telemetry after backend start (sess.uptime_sec is None) logs once
            await _send(
                {
                    "uptime_sec": 30,
                    "boot_reason": "Power-On Reset",
                    "firmware_version": "2.9.12",
                    "last_wdt_event": "CREG Denied (0,3) >3m",
                    "last_power_urc": "NORMAL POWER DOWN",
                }
            )
            assert len(caplog.records) == 1
            msg0 = caplog.records[0].getMessage()
            assert "ESP32 tcall-test boot/restart:" in msg0
            assert "boot_reason='Power-On Reset'" in msg0
            assert "fw=2.9.12" in msg0
            assert "uptime_sec=30" in msg0
            assert "prev_uptime_sec=none" in msg0
            assert "prev_last_wdt_event='none'" in msg0
            assert "prev_last_power_urc='none'" in msg0

            # 2. Normal monotonic heartbeats (increasing, equal) and partial telemetry (no uptime_sec) do NOT log
            await _send({"uptime_sec": 30, "boot_reason": "Power-On Reset", "firmware_version": "2.9.12"})
            await _send({"uptime_sec": 45, "boot_reason": "Power-On Reset", "firmware_version": "2.9.12"})
            await _send({"uptime_sec": 3600, "boot_reason": "Power-On Reset", "firmware_version": "2.9.12"})
            await _send({"csq_rssi": 20})
            await _send({"uptime_sec": "bad"})
            await _send({"uptime_sec": True})
            assert len(caplog.records) == 1
            assert sess.uptime_sec == 3600

            # 3. Restart (uptime drops) logs new boot_reason/fw/uptime alongside PRIOR uptime/wdt/power_urc
            # even when the new telemetry immediately clears last_wdt_event and last_power_urc.
            await _send(
                {
                    "uptime_sec": 12,
                    "boot_reason": "Brownout Reset (Check 5V/2A Power)",
                    "firmware_version": "2.9.14",
                    "last_wdt_event": "",
                    "last_power_urc": "",
                }
            )
            assert len(caplog.records) == 2
            msg1 = caplog.records[1].getMessage()
            assert "ESP32 tcall-test boot/restart:" in msg1
            assert "boot_reason='Brownout Reset (Check 5V/2A Power)'" in msg1
            assert "fw=2.9.14" in msg1
            assert "uptime_sec=12" in msg1
            assert "prev_uptime_sec=3600" in msg1
            assert "prev_last_wdt_event='CREG Denied (0,3) >3m'" in msg1
            assert "prev_last_power_urc='NORMAL POWER DOWN'" in msg1
            assert sess.uptime_sec == 12
            assert sess.last_wdt_event == ""
            assert sess.last_power_urc == ""

            # 4. CR/LF characters in node_id, message fields, and prior session fields are stripped
            sess.node_id = "tcall-test\r\ninjected"
            sess.last_wdt_event = "wdt\r\nforged"
            sess.last_power_urc = "pwr\nforged"
            await _send(
                {
                    "uptime_sec": 5,
                    "boot_reason": "Panic\r\nFAKE",
                    "firmware_version": "2.9.14\nX",
                }
            )
            assert len(caplog.records) == 3
            msg2 = caplog.records[2].getMessage()
            assert "\r" not in msg2 and "\n" not in msg2
            assert "ESP32 tcall-testinjected boot/restart:" in msg2
            assert "boot_reason='PanicFAKE'" in msg2
            assert "fw=2.9.14X" in msg2
            assert "prev_uptime_sec=12" in msg2
            assert "prev_last_wdt_event='wdtforged'" in msg2
            assert "prev_last_power_urc='pwrforged'" in msg2

            # 5. Multi-boot sequence emits exactly one warning per restart, zero duplicates
            sess.node_id = "tcall-test"
            for boot_idx in range(3):
                for u in (10, 25, 40, 55, 70):
                    await _send(
                        {
                            "uptime_sec": u,
                            "boot_reason": f"Boot-{boot_idx}",
                            "firmware_version": "2.9.14",
                        }
                    )
            # First boot had u=10 (>5 from step 4) -> no log; boots 1 and 2 drop 70 -> 10 -> 2 logs
            assert len(caplog.records) == 5

    asyncio.run(_run())


def test_esp32_ae4_sms_timeout_and_retry_cmd_id():
    async def _run():
        # 1. dispatch_command uses caller-supplied cmd_id when provided
        mgr = Esp32Manager()
        sess = mgr.get_or_create_session("tcall-test", "1000000001")
        ws = AsyncMock()
        sess.ws = ws

        sent_envelopes: list[dict[str, Any]] = []

        async def _reply_ok(env: dict[str, Any]):
            sent_envelopes.append(env)
            await mgr.handle_node_event(
                "tcall-test",
                {"type": "cmd_result", "cmd_id": env["cmd_id"], "ok": True, "tpmrs": [7]},
            )

        ws.send_json = AsyncMock(side_effect=_reply_ok)
        res = await mgr.dispatch_command("tcall-test", "ping", cmd_id="fixed-cmd-123")
        assert res["ok"] is True
        assert sent_envelopes[-1]["cmd_id"] == "fixed-cmd-123"

        # 2. send_sms_via_node scales timeout to max(timeout, 15 + 10 * parts) and forwards cmd_id
        with patch.object(
            mgr,
            "dispatch_command",
            new_callable=AsyncMock,
            return_value={"ok": True, "tpmrs": [1, 2, 3, 4, 5], "udh_ref": 9},
        ) as mock_disp:
            long_text = "A" * (153 * 5)  # 5 GSM-7 parts -> 15 + 50 = 65.0s > 45.0s
            parts = await mgr.send_sms_via_node(
                "tcall-test", "+447711111111", long_text, unicode_flag=False, timeout=45.0, cmd_id="sms-fixed-1"
            )
            assert len(parts) == 5
            assert mock_disp.await_args.kwargs["timeout"] == 65.0
            assert mock_disp.await_args.kwargs["cmd_id"] == "sms-fixed-1"

            short_parts = await mgr.send_sms_via_node(
                "tcall-test", "+447711111111", "hi", unicode_flag=False, timeout=45.0, cmd_id="sms-fixed-2"
            )
            assert len(short_parts) == 1
            assert mock_disp.await_args.kwargs["timeout"] == 45.0
            assert mock_disp.await_args.kwargs["cmd_id"] == "sms-fixed-2"

        # 3. _process_outbound_queue keeps the same cmd_id across TimeoutError retries (dedup on board)
        #    and clears it upon success or terminal 2nd failure.
        mm_inst = ModemManager()
        w = SimModemWorker(mm_inst, "1000000001", "001010000000001", "esp32://tcall-test", enabled=True)
        row_to = {
            "id": 101,
            "gammu_id": 1001,
            "destination": "+447711111111",
            "text_decoded": "Timeout retry dedup test",
            "created_by_username": "admin",
        }
        seen_timeout_ids: list[str] = []

        async def _timeout_then_ok(_nid, _dest, _text, _uni, *, timeout=45.0, cmd_id=None):
            seen_timeout_ids.append(cmd_id)
            if len(seen_timeout_ids) == 1:
                raise asyncio.TimeoutError()
            return [{"seq_pos": 1, "tpmr": 42, "coding": "Default_No_Compression", "udh": "", "text": _text}]

        conn_cm1, _, _ = _make_mock_get_conn(fetchall_side_effect=[[row_to], [row_to]])
        with (
            patch("app.services.modem_manager.get_conn", conn_cm1),
            patch("app.services.esp32_manager.esp32_manager.send_sms_via_node", side_effect=_timeout_then_ok),
        ):
            await w._process_outbound_queue()
            w = SimModemWorker(mm_inst, "1000000001", "001010000000001", "esp32://tcall-test", enabled=True)
            await w._process_outbound_queue()
        assert len(seen_timeout_ids) == 2
        assert seen_timeout_ids[0] == seen_timeout_ids[1]
        assert seen_timeout_ids[0].endswith("-sms-101-0")
        assert 101 not in w._sms_errors
        assert 101 not in w._send_retries

        # 4. _process_outbound_queue drops cmd_id on RuntimeError (modem error / offline) so retry uses a new ID
        row_err = {
            "id": 102,
            "gammu_id": 1002,
            "destination": "+447711111111",
            "text_decoded": "Runtime error retry test",
            "created_by_username": "admin",
        }
        seen_err_ids: list[str] = []

        async def _runtime_err_then_ok(_nid, _dest, _text, _uni, *, timeout=45.0, cmd_id=None):
            seen_err_ids.append(cmd_id)
            if len(seen_err_ids) == 1:
                raise RuntimeError("CMS ERROR 500")
            return [{"seq_pos": 1, "tpmr": 43, "coding": "Default_No_Compression", "udh": "", "text": _text}]

        conn_cm2, _, _ = _make_mock_get_conn(fetchall_side_effect=[[row_err], [row_err]])
        with (
            patch("app.services.modem_manager.get_conn", conn_cm2),
            patch("app.services.esp32_manager.esp32_manager.send_sms_via_node", side_effect=_runtime_err_then_ok),
        ):
            await w._process_outbound_queue()
            assert w._sms_errors[102] == 1
            await w._process_outbound_queue()
        assert len(seen_err_ids) == 2
        assert seen_err_ids[0] != seen_err_ids[1]
        assert 102 not in w._sms_errors

        # 5. Double TimeoutError clears both _send_retries and _sms_errors when marking SendingError
        row_fail = {
            "id": 103,
            "gammu_id": 1003,
            "destination": "+447711111111",
            "text_decoded": "Double timeout test",
            "created_by_username": "admin",
        }
        seen_fail_ids: list[str] = []

        async def _always_timeout(_nid, _dest, _text, _uni, *, timeout=45.0, cmd_id=None):
            seen_fail_ids.append(cmd_id)
            raise asyncio.TimeoutError()

        conn_cm3, _, _ = _make_mock_get_conn(fetchall_side_effect=[[row_fail], [row_fail]])
        with (
            patch("app.services.modem_manager.get_conn", conn_cm3),
            patch("app.services.esp32_manager.esp32_manager.send_sms_via_node", side_effect=_always_timeout),
        ):
            await w._process_outbound_queue()
            await w._process_outbound_queue()
        assert len(seen_fail_ids) == 2
        assert seen_fail_ids[0] == seen_fail_ids[1]
        assert 103 not in w._sms_errors
        assert 103 not in w._send_retries

    asyncio.run(_run())


def test_esp32_ag1_clears_stale_last_power_urc(caplog):
    async def _run():
        mgr = Esp32Manager()
        sess = mgr.get_or_create_session("tcall-test", "1000000001")

        async def _send(payload: dict[str, Any]):
            conn_cm, _, _ = _make_mock_get_conn(fetchone_side_effect=[{"phone_id": "1000000001"}])
            with (
                patch("app.services.esp32_manager.get_conn", conn_cm),
                patch.object(mm.modem_manager, "reload_sim", new_callable=AsyncMock),
            ):
                await mgr._update_session_telemetry(sess, payload, mm.modem_manager)

        with caplog.at_level("WARNING", logger="sms.esp32_manager"):
            # 1. Boot with a real power URC present
            await _send(
                {
                    "uptime_sec": 300,
                    "boot_reason": "Power-On Reset",
                    "firmware_version": "2.9.15",
                    "sms_quarantined_count": 0,
                    "last_power_urc": "NORMAL POWER DOWN",
                }
            )
            assert sess.last_power_urc == "NORMAL POWER DOWN"

            # 2. Partial telemetry (omits sms_quarantined_count) preserves last_power_urc
            await _send({"csq_rssi": 22})
            assert sess.last_power_urc == "NORMAL POWER DOWN"

            # 3. Restart after that run logs the real prior power URC, then clears it because
            #    the fresh telemetry includes sms_quarantined_count without last_power_urc.
            await _send(
                {
                    "uptime_sec": 5,
                    "boot_reason": "Software Restart / OTA",
                    "firmware_version": "2.9.15",
                    "sms_quarantined_count": 0,
                }
            )
            assert len(caplog.records) == 2
            assert "prev_last_power_urc='NORMAL POWER DOWN'" in caplog.records[1].getMessage()
            assert sess.last_power_urc == ""

            # 4. Next restart logs prev_last_power_urc='none' rather than repeating the old URC
            await _send(
                {
                    "uptime_sec": 195,
                    "boot_reason": "Software Restart / OTA",
                    "firmware_version": "2.9.15",
                    "sms_quarantined_count": 0,
                }
            )
            await _send(
                {
                    "uptime_sec": 5,
                    "boot_reason": "Software Restart / OTA",
                    "firmware_version": "2.9.15",
                    "sms_quarantined_count": 0,
                }
            )
            assert len(caplog.records) == 3
            assert "prev_last_power_urc='none'" in caplog.records[2].getMessage()

    asyncio.run(_run())
