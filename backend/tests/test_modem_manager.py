from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import app.services.modem_manager as mm
from app.services.modem_manager import ModemManager, SimModemWorker, _strip_tz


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


def test_strip_tz():
    dt_aware = datetime(2026, 10, 18, 14, 30, 0, tzinfo=timezone.utc)
    res = _strip_tz(dt_aware)
    assert res == datetime(2026, 10, 18, 14, 30, 0)
    assert res.tzinfo is None
    assert _strip_tz(None).tzinfo is None
    assert _strip_tz("invalid").tzinfo is None


def test_worker_properties_and_status():
    mgr = ModemManager()
    w_agent = SimModemWorker(mgr, "1000000001", "202010000000001", "agent://rpi-01/202010000000001", enabled=True)
    assert w_agent.is_agent is True
    assert w_agent.agent_id == "rpi-01"
    assert w_agent.modem_key == "202010000000001"
    assert w_agent.is_esp32 is False
    assert w_agent.unit_name == "agent@rpi-01"

    w_esp = SimModemWorker(mgr, "1000000002", "202010000000002", "esp32://tcall-1", enabled=True)
    assert w_esp.is_esp32 is True
    assert w_esp.esp32_node_id == "tcall-1"
    assert w_esp.is_agent is False
    assert w_esp.unit_name == "esp32@tcall-1"

    w_none = SimModemWorker(mgr, "1000000003", "", "", enabled=False)
    assert w_none.is_agent is False and w_none.is_esp32 is False
    assert w_none.unit_name == "sim@1000000003"

    with (
        patch("app.services.agent_manager.agent_manager.is_modem_online", return_value=True),
        patch("app.services.agent_manager.agent_manager.get_modem_endpoint_label", return_value="WS rpi-01 (/dev/ttyUSB0)"),
        patch("app.services.agent_manager.agent_manager.get_modem_runtime", return_value=MagicMock(tty_path="/dev/ttyUSB0")),
    ):
        st = w_agent.get_status()
        assert st["device_type"] == "agent"
        assert st["device_present"] is True
        assert st["tty_path"] == "/dev/ttyUSB0"
        assert st["endpoint_label"] == "WS rpi-01 (/dev/ttyUSB0)"

    st_detached = mgr.get_worker_status("1000000003", "")
    assert st_detached["device_type"] == "none"
    assert st_detached["modem_state"] == "No Device Attached"

    with (
        patch("app.services.agent_manager.agent_manager.is_modem_online", return_value=False),
        patch("app.services.agent_manager.agent_manager.get_modem_endpoint_label", return_value=None),
        patch("app.services.agent_manager.agent_manager.get_modem_runtime", return_value=None),
    ):
        st_off = mgr.get_worker_status("untracked", "agent://rpi-01/202010000000009")
        assert st_off["device_type"] == "agent"
        assert st_off["device_present"] is False


def test_worker_outbound_queue_agent_success_and_retry_failure():
    async def _run():
        mgr = ModemManager()
        w = SimModemWorker(mgr, "1000000001", "202010000000001", "agent://rpi-01/202010000000001", enabled=True)

        queued_rows = [
            {
                "id": 10,
                "gammu_id": 500,
                "destination": "+306912345678",
                "text_decoded": "Hello Go Agent",
                "text_sha256": "abc",
                "created_by_username": "admin",
            }
        ]
        conn_cm, mock_conn, _ = _make_mock_get_conn(fetchall_side_effect=[queued_rows])
        with (
            patch("app.services.modem_manager.get_conn", conn_cm),
            patch("app.services.modem_manager.hub.broadcast"),
            patch(
                "app.services.agent_manager.agent_manager.send_sms_via_agent",
                new_callable=AsyncMock,
                return_value=[{"seq_pos": 1, "tpmr": 77, "coding": "Default_No_Compression", "udh": "", "text": "Hello Go Agent"}],
            ) as mock_send,
        ):
            await w._process_outbound_queue()
            mock_send.assert_awaited_once()
            assert mock_conn.commit.called
            assert w.modem_state == "Idle"

        # Two consecutive errors mark message SendingError in sentitems
        for attempt in range(2):
            conn_cm_err, mock_conn_err, mock_cur_err = _make_mock_get_conn(fetchall_side_effect=[queued_rows])
            with (
                patch("app.services.modem_manager.get_conn", conn_cm_err),
                patch("app.services.modem_manager.hub.broadcast"),
                patch(
                    "app.services.agent_manager.agent_manager.send_sms_via_agent",
                    new_callable=AsyncMock,
                    side_effect=RuntimeError("Agent offline"),
                ),
            ):
                await w._process_outbound_queue()
                if attempt == 1:
                    sqls = [str(c.args[0]) for c in mock_cur_err.execute.call_args_list]
                    assert any("SendingError" in s for s in sqls)
                    assert mock_conn_err.commit.called

    asyncio.run(_run())


def test_worker_status_reports_and_incoming_and_telemetry_db():
    async def _run():
        mgr = ModemManager()
        w = SimModemWorker(mgr, "1000000001", "202010000000001", "agent://rpi-01/202010000000001", enabled=True)

        # Telemetry DB upsert + mark offline
        conn_cm_t, mock_conn_t, _ = _make_mock_get_conn()
        with patch("app.services.modem_manager.get_conn", conn_cm_t):
            await w._update_telemetry_db(
                {"imei": "86123", "imsi": "202010000000099", "net_code": "20201", "net_name": "Cosmote", "signal": 80, "battery": 100}
            )
            await w._mark_offline_db()
            assert mock_conn_t.commit.await_count == 2

        # Delivery reports: primary TPMR match, fallback destination match, and unmatched
        conn_cm_r, mock_conn_r, _ = _make_mock_get_conn(
            fetchone_side_effect=[
                {"ID": 500, "SequencePosition": 1, "DestinationNumber": "+306912345678"},  # primary hit
                None,  # primary miss
                {"ID": 501, "SequencePosition": 1, "DestinationNumber": "+306999999999"},  # fallback hit
                None,  # primary miss
                None,  # fallback miss
            ]
        )
        with patch("app.services.modem_manager.get_conn", conn_cm_r):
            await w._process_status_reports(
                [
                    {"MessageReference": 77, "Number": "+306912345678", "Text": "Delivered", "DeliveryStatus": 0},
                    {"MessageReference": 78, "Number": "+306999999999", "Text": "Failed", "DeliveryStatus": 68},
                    {"MessageReference": 79, "Number": "+306900000000", "Text": "Pending", "DeliveryStatus": 32},
                ]
            )
            assert mock_conn_r.commit.await_count == 3

        # Incoming messages
        conn_cm_in, mock_conn_in, _ = _make_mock_get_conn(fetchone_side_effect=[{"ID": 42}])
        with (
            patch("app.services.modem_manager.get_conn", conn_cm_in),
            patch("app.services.esp32_manager.esp32_manager.notify_incoming_sms") as mock_notify,
        ):
            await w._process_incoming_messages(
                [
                    {
                        "sender": "+306912345678",
                        "text": "Hi",
                        "dt": datetime(2026, 12, 12, 10, 0, 0),
                        "coding": "Default_No_Compression",
                        "smsc": "+3097",
                        "class": -1,
                        "parts_count": 1,
                    }
                ]
            )
            mock_notify.assert_called_once_with("1000000001", "+306912345678", "Hi")
            assert "Received SMS id=42" in w.logs[-1] and "Hi" not in w.logs[-1]
            assert mock_conn_in.commit.called

    asyncio.run(_run())


def test_manager_agent_commands_lifecycle_and_logs():
    async def _run():
        mgr = ModemManager()
        mgr._started = True

        # sync_from_db creates agent worker, removes detached worker
        rows = [
            {"phone_id": "1000000001", "imsi": "202010000000001", "device_path": "agent://rpi-01/202010000000001", "active": True},
            {"phone_id": "1000000002", "imsi": "", "device_path": "", "active": False},
        ]
        conn_cm_s, _, _ = _make_mock_get_conn(fetchall_side_effect=[rows])
        with (
            patch("app.services.modem_manager.get_conn", conn_cm_s),
            patch.object(SimModemWorker, "start_task"),
        ):
            await mgr.sync_from_db()
            assert "1000000001" in mgr.workers
            assert "1000000002" not in mgr.workers

        # Flush, Reinit, Hard Reset, USSD, Raw AT via Go Agent
        with (
            patch("app.services.agent_manager.agent_manager.flush_sim_via_agent", new_callable=AsyncMock, return_value={"deleted": 4, "sim_used": 0, "sim_size": 30}),
            patch("app.services.agent_manager.agent_manager.is_modem_online", return_value=True),
            patch("app.services.agent_manager.agent_manager.dispatch_command", new_callable=AsyncMock, return_value={"ok": True, "response": "+CSQ: 25,0", "message": "AT+CFUN=1,1 complete"}),
        ):
            fl = await mgr.flush_sim_buffer("1000000001")
            assert fl["deleted"] == 4
            reinit_st = await mgr.reinitialize_modem("1000000001")
            assert reinit_st["device_type"] == "agent"
            hr = await mgr.hard_reset_modem("1000000001")
            assert hr["action"] == "hard_reset"
            ussd = await mgr.send_ussd("1000000001", "*133#")
            assert ussd["ok"] is True
            at_res = await mgr.send_at_command("1000000001", "AT+CSQ")
            assert at_res["response"] == "+CSQ: 25,0"

        # Detached SIM rejects hardware commands cleanly
        w_det = SimModemWorker(mgr, "1000000009", "", "", enabled=False)
        mgr.workers["1000000009"] = w_det
        conn_cm_det, _, _ = _make_mock_get_conn(fetchone_side_effect=[{"device_path": ""}] * 4)
        with patch("app.services.modem_manager.get_conn", conn_cm_det):
            with pytest.raises(RuntimeError):
                await mgr.flush_sim_buffer("1000000009")
            with pytest.raises(RuntimeError):
                await mgr.reinitialize_modem("1000000009")
            with pytest.raises(RuntimeError):
                await mgr.send_ussd("1000000009", "*100#")
            with pytest.raises(RuntimeError):
                await mgr.send_at_command("1000000009", "AT")

        # control_worker actions + logs + stop
        with (
            patch.object(SimModemWorker, "_mark_offline_db", new_callable=AsyncMock),
            patch.object(SimModemWorker, "start_task"),
        ):
            st_stop = await mgr.control_worker("1000000001", "202010000000001", "agent://rpi-01/202010000000001", "stop")
            assert st_stop["action"] == "stop"
            st_start = await mgr.control_worker("1000000001", "202010000000001", "agent://rpi-01/202010000000001", "start")
            assert st_start["action"] == "start"
            with pytest.raises(ValueError):
                await mgr.control_worker("1000000001", None, None, "invalid_action")

        assert "1000000001" in mgr.get_logs("1000000001")
        assert "No worker logs yet" in mgr.get_logs("unknown_sim")
        assert len(mgr.get_logs(None)) > 0

        # Agent _run_loop offline -> online -> stop
        w_loop = SimModemWorker(mgr, "1000000001", "202010000000001", "agent://rpi-01/202010000000001", enabled=True)
        w_loop._connected = True
        states = iter([False, True])

        def _fake_online(_a: str, _m: str):
            try:
                return next(states)
            except StopIteration:
                w_loop._stop_requested = True
                return True

        with (
            patch("app.services.agent_manager.agent_manager.is_modem_online", side_effect=_fake_online),
            patch("app.services.agent_manager.agent_manager.get_modem_telemetry", return_value={"imei": "86123"}),
            patch.object(w_loop, "_mark_offline_db", new_callable=AsyncMock),
            patch.object(w_loop, "_update_telemetry_db", new_callable=AsyncMock),
            patch.object(w_loop, "_process_outbound_queue", new_callable=AsyncMock, side_effect=lambda: setattr(w_loop, "_stop_requested", True)),
            patch("app.services.modem_manager.asyncio.wait_for", new_callable=AsyncMock),
        ):
            await w_loop._run_loop()
            assert w_loop.active_state == "active"

        await mgr.stop()
        assert mgr.workers == {}

    asyncio.run(_run())
