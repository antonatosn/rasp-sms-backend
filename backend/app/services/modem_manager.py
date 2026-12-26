"""Hardware-free async multi-SIM worker manager dispatching over Go Agents and ESP32 relays.

Replaces local `libGammu` / `python-gammu` and `udev` serial handling entirely so the
FastAPI backend can run in the cloud, Docker, or locally without any serial device access.
"""
from __future__ import annotations

import asyncio
from collections import deque
from datetime import datetime
import logging
import os
from typing import Any

from app.db import get_conn
from app.services.agent_manager import parse_agent_uri
from app.services.events import hub
from app.services.multipart import is_gsm7
from app.services.sms_crypto import decrypt_sms_text_safe, encrypt_sms_text

logger = logging.getLogger("sms.modem")


def _strip_tz(dt: Any) -> datetime:
    if isinstance(dt, datetime):
        return dt.replace(tzinfo=None)
    return datetime.now().replace(microsecond=0)


def _is_network_ready_for_tx(network_state: str | None) -> bool:
    """
    Return False when telemetry explicitly reports an unregistered cellular state
    (e.g. Searching..., Registration Denied, No SIM, No Modem, Not Registered)
    so queued SMSes wait for tower registration instead of hammering AT+CMGS.
    """
    if not network_state:
        return True
    ns = str(network_state).strip().lower()
    if not ns:
        return True
    return ns in ("ready", "registered (home)", "roaming", "registered (roaming)")


class SimModemWorker:
    """Async per-SIM outbound dispatcher and telemetry bridge for Go Agent or ESP32 modems."""

    def __init__(
        self,
        manager: ModemManager,
        phone_id: str,
        imsi: str,
        device_path: str,
        enabled: bool,
    ) -> None:
        self.manager = manager
        self.phone_id = phone_id
        self.imsi = (imsi or "").strip()
        self.device_path = (device_path or "").strip()
        self.enabled: bool = bool(enabled)
        self.desired_running: bool = bool(enabled)

        self.active_state: str = "activating" if enabled else "inactive"
        self.sub_state: str = "waiting-device" if enabled else "dead"
        self.last_result: str = "success"
        self.started_at: str | None = None

        self.logs: deque[str] = deque(maxlen=400)
        self.wake_event = asyncio.Event()
        self._stop_requested = False
        self._task: asyncio.Task[None] | None = None

        self._connected = False
        self.modem_state: str = "Connecting..." if enabled else "Stopped"
        self.network_state: str = "Searching..."
        self.signal_dbm: int | None = None
        self.csq_rssi: int | None = None
        self.sim_used: int = 0
        self.sim_size: int = 30
        self._send_retries: dict[int, int] = {}
        self._sms_errors: dict[int, int] = {}

    @property
    def is_esp32(self) -> bool:
        return self.device_path.startswith("esp32://")

    @property
    def esp32_node_id(self) -> str | None:
        if not self.is_esp32:
            return None
        return self.device_path[len("esp32://") :].strip() or None

    @property
    def is_agent(self) -> bool:
        return parse_agent_uri(self.device_path) is not None

    @property
    def agent_id(self) -> str | None:
        parsed = parse_agent_uri(self.device_path)
        return parsed[0] if parsed else None

    @property
    def modem_key(self) -> str | None:
        parsed = parse_agent_uri(self.device_path)
        return parsed[1] if parsed else None

    @property
    def unit_name(self) -> str:
        if self.is_agent and self.agent_id:
            return f"agent@{self.agent_id}"
        if self.is_esp32 and self.esp32_node_id:
            return f"esp32@{self.esp32_node_id}"
        return f"sim@{self.phone_id}"

    def log(self, msg: str, level: int = logging.INFO) -> None:
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"{ts} [{self.unit_name}/{self.phone_id}] {msg}"
        self.logs.append(line)
        self.manager.all_logs.append(line)
        safe_pid = str(self.phone_id).replace("\r", "").replace("\n", "")
        safe_msg = str(msg).replace("\r", "").replace("\n", "")
        logger.log(level, "[%s] %s", safe_pid, safe_msg)
        try:
            hub.broadcast(
                {
                    "type": "modem_log",
                    "phone_id": self.phone_id,
                    "line": line,
                    "modem_state": self.modem_state,
                }
            )
        except Exception:
            pass

    def start_task(self) -> None:
        if self._task is None or self._task.done():
            self._stop_requested = False
            self._task = asyncio.create_task(self._run_loop(), name=f"modem-worker-{self.phone_id}")

    async def stop_task(self) -> None:
        self._stop_requested = True
        self.wake_event.set()
        if self._task and not self._task.done():
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        self._connected = False
        await self._mark_offline_db()
        self.active_state = "inactive"
        self.sub_state = "dead"
        self.modem_state = "Stopped"
        self.started_at = None

    async def _update_telemetry_db(self, tel: dict[str, Any]) -> None:
        imei = str(tel.get("imei") or self.phone_id)[:35]
        imsi = str(tel.get("imsi") or self.imsi)[:35]
        net_code = str(tel.get("net_code") or "")[:10]
        net_name = str(tel.get("net_name") or "")[:35]
        signal_pct = int(tel.get("signal", -1)) if tel.get("signal") is not None else -1
        battery_pct = int(tel.get("battery", 100)) if tel.get("battery") is not None else 100
        client_tag = "go-agent" if self.is_agent else ("esp32-relay" if self.is_esp32 else "remote-worker")

        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SET LOCAL synchronous_commit = off")
                await cur.execute(
                    'DELETE FROM phones WHERE "ID" = %s AND "IMEI" <> %s',
                    (self.phone_id, imei),
                )
                await cur.execute(
                    """
                    INSERT INTO phones (
                        "ID", "UpdatedInDB", "InsertIntoDB", "TimeOut",
                        "Send", "Receive", "IMEI", "IMSI",
                        "NetCode", "NetName", "Client",
                        "Battery", "Signal", "Sent", "Received"
                    )
                    VALUES (
                        %s, LOCALTIMESTAMP(0), LOCALTIMESTAMP(0), LOCALTIMESTAMP(0) + INTERVAL '60 seconds',
                        true, true, %s, %s,
                        %s, %s, %s,
                        %s, %s, 0, 0
                    )
                    ON CONFLICT ("IMEI") DO UPDATE SET
                        "ID" = EXCLUDED."ID",
                        "UpdatedInDB" = LOCALTIMESTAMP(0),
                        "TimeOut" = LOCALTIMESTAMP(0) + INTERVAL '60 seconds',
                        "Send" = true,
                        "Receive" = true,
                        "IMSI" = EXCLUDED."IMSI",
                        "NetCode" = EXCLUDED."NetCode",
                        "NetName" = EXCLUDED."NetName",
                        "Client" = EXCLUDED."Client",
                        "Battery" = EXCLUDED."Battery",
                        "Signal" = EXCLUDED."Signal"
                    """,
                    (
                        self.phone_id,
                        imei,
                        imsi,
                        net_code,
                        net_name,
                        client_tag,
                        battery_pct,
                        signal_pct,
                    ),
                )
                if imsi and imsi != self.imsi:
                    self.imsi = imsi
                    await cur.execute(
                        "UPDATE sim SET imsi = %s, updated_at = now() WHERE phone_id = %s AND (imsi IS NULL OR imsi = '')",
                        (imsi, self.phone_id),
                    )
                await conn.commit()

    async def _mark_offline_db(self) -> None:
        try:
            async with get_conn() as conn:
                async with conn.cursor() as cur:
                    await cur.execute(
                        """
                        UPDATE phones
                        SET "TimeOut" = LOCALTIMESTAMP(0) - INTERVAL '120 seconds',
                            "Send" = false,
                            "Receive" = false
                        WHERE "ID" = %s
                        """,
                        (self.phone_id,),
                    )
                    await conn.commit()
        except Exception:
            pass

    async def _process_outbound_queue(self) -> None:
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    """
                    SELECT id, gammu_id, destination, text_decoded, text_sha256, created_by_username
                    FROM outbound_message
                    WHERE phone_id = %s
                      AND current_status = 'Queued'
                    ORDER BY queued_at ASC, id ASC
                    LIMIT 20
                    """,
                    (self.phone_id,),
                )
                queued_rows = await cur.fetchall()

        for row in queued_rows:
            if self._stop_requested or not self.desired_running:
                break
            out_id = int(row["id"])
            gammu_id = int(row["gammu_id"])
            dest = str(row["destination"])
            text_decoded = decrypt_sms_text_safe(row["text_decoded"], table="outbound_message")
            creator = str(row["created_by_username"] or "admin")
            unicode_flag = not is_gsm7(text_decoded)

            self.modem_state = "Busy (Sending SMS)"
            try:
                hub.broadcast(
                    {
                        "type": "outbound_transmitting",
                        "phone_id": self.phone_id,
                        "id": out_id,
                        "gammu_id": gammu_id,
                        "destination": dest,
                        "modem_state": self.modem_state,
                    }
                )
            except Exception:
                pass
            self.log(
                f">> AT+CMGS={dest} (msg_id={gammu_id}, encoding={'UCS-2' if unicode_flag else 'GSM-7'}, len={len(text_decoded)})"
            )

            try:
                if self.is_agent and self.agent_id and self.modem_key:
                    from app.services.agent_manager import agent_manager

                    sent_parts = await agent_manager.send_sms_via_agent(
                        self.agent_id,
                        self.modem_key,
                        dest,
                        text_decoded,
                        unicode_flag,
                        timeout=45.0,
                    )
                elif self.is_esp32 and self.esp32_node_id:
                    from app.services.esp32_manager import esp32_manager

                    sent_parts = await esp32_manager.send_sms_via_node(
                        self.esp32_node_id,
                        dest,
                        text_decoded,
                        unicode_flag,
                        timeout=45.0,
                        cmd_id=f"{self.esp32_node_id}-sms-{out_id}-{self._sms_errors.get(out_id, 0)}",
                    )
                else:
                    raise RuntimeError(f"Unsupported or detached device URI '{self.device_path}'")
            except Exception as exc:
                if isinstance(exc, RuntimeError):
                    self._sms_errors[out_id] = self._sms_errors.get(out_id, 0) + 1
                self.modem_state = "ESP32 Disconnected" if self.is_esp32 else "Agent Disconnected"
                retries = self._send_retries.get(out_id, 0) + 1
                self._send_retries[out_id] = retries
                self.log(f"<< SMS TX ERROR to {dest} (attempt {retries}/2): {exc}", logging.ERROR)
                if retries >= 2:
                    self._send_retries.pop(out_id, None)
                    self._sms_errors.pop(out_id, None)
                    async with get_conn() as conn:
                        async with conn.cursor() as cur:
                            await cur.execute('DELETE FROM outbox WHERE "ID" = %s', (gammu_id,))
                            await cur.execute('DELETE FROM outbox_multipart WHERE "ID" = %s', (gammu_id,))
                            await cur.execute(
                                """
                                INSERT INTO sentitems (
                                    "UpdatedInDB", "InsertIntoDB", "SendingDateTime", "DeliveryDateTime",
                                    "Text", "DestinationNumber", "Coding", "UDH", "SMSCNumber", "Class",
                                    "TextDecoded", "ID", "SenderID", "SequencePosition", "Status",
                                    "StatusError", "TPMR", "RelativeValidity", "CreatorID", "StatusCode"
                                )
                                VALUES (
                                    LOCALTIMESTAMP(0), LOCALTIMESTAMP(0), LOCALTIMESTAMP(0), NULL,
                                    '', %s, %s, '', '', -1,
                                    %s, %s, %s, 1, 'SendingError',
                                    1, -1, 255, %s, -1
                                )
                                ON CONFLICT ("ID", "SequencePosition") DO UPDATE SET
                                    "Status" = 'SendingError',
                                    "StatusError" = 1,
                                    "UpdatedInDB" = LOCALTIMESTAMP(0)
                                """,
                                (
                                    dest,
                                    "Unicode_No_Compression" if unicode_flag else "Default_No_Compression",
                                    encrypt_sms_text(text_decoded, table="sentitems"),
                                    gammu_id,
                                    self.phone_id,
                                    creator,
                                ),
                            )
                            await conn.commit()
                break

            self.modem_state = "Idle"
            self._send_retries.pop(out_id, None)
            self._sms_errors.pop(out_id, None)
            tpmr_list = [p["tpmr"] for p in sent_parts]

            async with get_conn() as conn:
                async with conn.cursor() as cur:
                    await cur.execute('DELETE FROM outbox WHERE "ID" = %s', (gammu_id,))
                    await cur.execute('DELETE FROM outbox_multipart WHERE "ID" = %s', (gammu_id,))
                    for part in sent_parts:
                        await cur.execute(
                            """
                            INSERT INTO sentitems (
                                "UpdatedInDB", "InsertIntoDB", "SendingDateTime", "DeliveryDateTime",
                                "Text", "DestinationNumber", "Coding", "UDH", "SMSCNumber", "Class",
                                "TextDecoded", "ID", "SenderID", "SequencePosition", "Status",
                                "StatusError", "TPMR", "RelativeValidity", "CreatorID", "StatusCode"
                            )
                            VALUES (
                                LOCALTIMESTAMP(0), LOCALTIMESTAMP(0), LOCALTIMESTAMP(0), NULL,
                                '', %s, %s, %s, '', -1,
                                %s, %s, %s, %s, 'SendingOK',
                                -1, %s, 255, %s, -1
                            )
                            ON CONFLICT ("ID", "SequencePosition") DO UPDATE SET
                                "Status" = 'SendingOK',
                                "TPMR" = EXCLUDED."TPMR",
                                "UpdatedInDB" = LOCALTIMESTAMP(0)
                            """,
                            (
                                dest,
                                part["coding"],
                                part["udh"],
                                encrypt_sms_text(part["text"], table="sentitems"),
                                gammu_id,
                                self.phone_id,
                                part["seq_pos"],
                                part["tpmr"],
                                creator,
                            ),
                        )
                    await cur.execute(
                        'UPDATE phones SET "Sent" = "Sent" + %s, "UpdatedInDB" = LOCALTIMESTAMP(0) WHERE "ID" = %s',
                        (len(sent_parts), self.phone_id),
                    )
                    await conn.commit()

            self.log(
                f"<< +CMGS OK to {dest} (msg_id={gammu_id}, parts={len(sent_parts)}, "
                f"encoding={'UCS-2' if unicode_flag else 'GSM-7'}, TPMR={tpmr_list})"
            )

    async def _process_status_reports(self, reports: list[dict[str, Any]]) -> None:
        if not reports:
            return
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                for rep in reports:
                    tpmr = int(rep.get("MessageReference", -1))
                    peer = str(rep.get("Number") or "").strip()
                    status_text = str(rep.get("Text") or "").strip()
                    deliv_code = int(rep.get("DeliveryStatus", 0))
                    smsc_dt = _strip_tz(rep.get("SMSCDateTime") or rep.get("DateTime"))

                    if status_text == "Delivered" or (0 <= deliv_code <= 31):
                        new_status = "DeliveryOK"
                        status_err = 0
                    elif status_text == "Failed" or deliv_code >= 64:
                        new_status = "DeliveryFailed"
                        status_err = deliv_code
                    else:
                        new_status = "DeliveryPending"
                        status_err = deliv_code

                    await cur.execute(
                        """
                        UPDATE sentitems
                        SET "Status" = %s,
                            "DeliveryDateTime" = %s,
                            "StatusError" = %s,
                            "StatusCode" = %s,
                            "UpdatedInDB" = LOCALTIMESTAMP(0)
                        WHERE ("ID", "SequencePosition") = (
                            SELECT "ID", "SequencePosition"
                            FROM sentitems
                            WHERE "SenderID" = %s
                               AND "TPMR" = %s
                               AND "Status" IN ('SendingOK', 'SendingOKNoReport', 'DeliveryPending')
                            ORDER BY "SendingDateTime" DESC, "ID" DESC
                            LIMIT 1
                        )
                        RETURNING "ID", "SequencePosition", "DestinationNumber"
                        """,
                        (new_status, smsc_dt, status_err, deliv_code, self.phone_id, tpmr),
                    )
                    matched = await cur.fetchone()

                    if not matched and peer:
                        await cur.execute(
                            """
                            UPDATE sentitems
                            SET "Status" = %s,
                                "DeliveryDateTime" = %s,
                                "StatusError" = %s,
                                "StatusCode" = %s,
                                "TPMR" = CASE WHEN "TPMR" = -1 THEN %s ELSE "TPMR" END,
                                "UpdatedInDB" = LOCALTIMESTAMP(0)
                            WHERE ("ID", "SequencePosition") = (
                                SELECT "ID", "SequencePosition"
                                FROM sentitems
                                WHERE "SenderID" = %s
                                  AND ("DestinationNumber" = %s OR right("DestinationNumber", 8) = right(%s, 8))
                                  AND "Status" IN ('SendingOK', 'SendingOKNoReport', 'DeliveryPending')
                                  AND "SendingDateTime" >= LOCALTIMESTAMP(0) - INTERVAL '24 hours'
                                ORDER BY "SendingDateTime" DESC, "ID" DESC
                                LIMIT 1
                            )
                            RETURNING "ID", "SequencePosition", "DestinationNumber"
                            """,
                            (new_status, smsc_dt, status_err, deliv_code, tpmr, self.phone_id, peer, peer),
                        )
                        matched = await cur.fetchone()

                    await conn.commit()
                    if matched:
                        self.log(
                            f"Carrier delivery report: {new_status} for msg_id={matched['ID']} "
                            f"part={matched['SequencePosition']} ({matched['DestinationNumber']}) "
                            f"TPMR={tpmr} at {smsc_dt}"
                        )
                    else:
                        self.log(
                            f"Unmatched carrier delivery report from {peer}: {new_status} (TPMR={tpmr}, at={smsc_dt})",
                            logging.WARNING,
                        )

    async def _process_incoming_messages(self, messages: list[dict[str, Any]]) -> None:
        if not messages:
            return
        for msg in messages:
            source_event_id = str(msg.get("source_event_id") or "").strip()[:64] or None
            deduped = False
            new_row = None
            async with get_conn() as conn:
                async with conn.cursor() as cur:
                    if source_event_id:
                        await cur.execute(
                            "SELECT inbox_id FROM inbox_meta WHERE source_event_id = %s LIMIT 1",
                            (source_event_id,),
                        )
                        if await cur.fetchone():
                            deduped = True
                    if not deduped:
                        try:
                            await cur.execute(
                                """
                                INSERT INTO inbox (
                                    "ReceivingDateTime", "Text", "SenderNumber", "Coding",
                                    "UDH", "SMSCNumber", "Class", "TextDecoded", "RecipientID", "Processed"
                                )
                                VALUES (%s, '', %s, %s, %s, %s, %s, %s, %s, false)
                                RETURNING "ID"
                                """,
                                (
                                    msg["dt"],
                                    str(msg["sender"]).replace("\x00", ""),
                                    msg["coding"],
                                    str(msg.get("udh") or "").strip().upper()[:40],
                                    str(msg.get("smsc") or "").replace("\x00", ""),
                                    msg["class"],
                                    encrypt_sms_text(str(msg["text"]).replace("\x00", ""), table="inbox"),
                                    self.phone_id,
                                ),
                            )
                            new_row = await cur.fetchone()
                            if source_event_id and new_row and new_row.get("ID") is not None:
                                await cur.execute(
                                    "UPDATE inbox_meta SET source_event_id = %s WHERE inbox_id = %s",
                                    (source_event_id, int(new_row["ID"])),
                                )
                            await cur.execute(
                                'UPDATE phones SET "Received" = "Received" + %s, "UpdatedInDB" = LOCALTIMESTAMP(0) WHERE "ID" = %s',
                                (msg.get("parts_count", 1), self.phone_id),
                            )
                            await conn.commit()
                        except Exception as exc:
                            if source_event_id and (
                                "UniqueViolation" in type(exc).__name__
                                or "inbox_meta_source_event_idx" in str(exc)
                            ):
                                await conn.rollback()
                                deduped = True
                            else:
                                raise

            if deduped:
                self.log(f"Deduplicated retried SMS event_id={source_event_id}")
                continue

            inbox_id = new_row["ID"] if new_row else None
            preview = msg["text"].replace("\n", " ")[:60]
            self.log(
                f"Received SMS id={inbox_id} from {msg['sender']} "
                f"({msg.get('parts_count', 1)} part(s), {len(msg['text'])} chars): {preview}"
            )
            try:
                from app.services.esp32_manager import esp32_manager

                esp32_manager.notify_incoming_sms(self.phone_id, msg["sender"], msg["text"])
            except Exception:
                pass

    async def _run_loop(self) -> None:
        self.log(f"Worker started (device={self.device_path}, enabled={self.enabled})")
        while not self._stop_requested:
            try:
                if not self.desired_running or not self.enabled:
                    if self._connected:
                        self._connected = False
                        await self._mark_offline_db()
                        self.log("Worker stopped.")
                    self.active_state = "inactive"
                    self.sub_state = "dead"
                    self.modem_state = "Stopped"
                    self.started_at = None
                    self.wake_event.clear()
                    await self.wake_event.wait()
                    continue

                if self.is_agent and self.agent_id and self.modem_key:
                    from app.services.agent_manager import agent_manager

                    if not agent_manager.is_modem_online(self.agent_id, self.modem_key):
                        if self._connected:
                            self._connected = False
                            await self._mark_offline_db()
                        self.active_state = "activating"
                        self.sub_state = "waiting-device"
                        self.modem_state = "Agent Disconnected"
                        self.wake_event.clear()
                        try:
                            await asyncio.wait_for(self.wake_event.wait(), timeout=3.0)
                        except asyncio.TimeoutError:
                            pass
                        continue

                    tel = agent_manager.get_modem_telemetry(self.agent_id, self.modem_key)
                    if not self._connected:
                        self._connected = True
                        self.active_state = "active"
                        self.sub_state = "running"
                        self.modem_state = "Idle"
                        self.last_result = "success"
                        self.started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        await self._update_telemetry_db(tel)

                    if _is_network_ready_for_tx(tel.get("network_state")):
                        if self.modem_state.startswith("Waiting for Network"):
                            self.modem_state = "Idle"
                        await self._process_outbound_queue()
                    else:
                        self.modem_state = f"Waiting for Network ({tel.get('network_state')})"
                    self.wake_event.clear()
                    try:
                        await asyncio.wait_for(self.wake_event.wait(), timeout=2.0)
                    except asyncio.TimeoutError:
                        pass
                    continue

                if self.is_esp32 and self.esp32_node_id:
                    from app.services.esp32_manager import esp32_manager

                    node_id = self.esp32_node_id
                    if not esp32_manager.is_node_online(node_id):
                        if self._connected:
                            self._connected = False
                            await self._mark_offline_db()
                        self.active_state = "activating"
                        self.sub_state = "waiting-device"
                        self.modem_state = "ESP32 Disconnected"
                        self.wake_event.clear()
                        try:
                            await asyncio.wait_for(self.wake_event.wait(), timeout=3.0)
                        except asyncio.TimeoutError:
                            pass
                        continue

                    tel = esp32_manager.get_node_telemetry(node_id)
                    if not self._connected:
                        self._connected = True
                        self.active_state = "active"
                        self.sub_state = "running"
                        self.modem_state = "Idle"
                        self.last_result = "success"
                        self.started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                        await self._update_telemetry_db(tel)

                    if _is_network_ready_for_tx(tel.get("network_state")):
                        if self.modem_state.startswith("Waiting for Network"):
                            self.modem_state = "Idle"
                        await self._process_outbound_queue()
                    else:
                        self.modem_state = f"Waiting for Network ({tel.get('network_state')})"
                    self.wake_event.clear()
                    try:
                        await asyncio.wait_for(self.wake_event.wait(), timeout=2.0)
                    except asyncio.TimeoutError:
                        pass
                    continue

                # Waiting for a Go agent to register / report this IMSI (e.g. legacy /dev/ path pending auto-migration)
                if self._connected:
                    self._connected = False
                    await self._mark_offline_db()
                self.active_state = "activating"
                self.sub_state = "waiting-agent"
                self.modem_state = "Waiting for Agent"
                self.wake_event.clear()
                try:
                    await asyncio.wait_for(self.wake_event.wait(), timeout=5.0)
                except asyncio.TimeoutError:
                    pass

            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self.log(f"Worker cycle error: {exc}", logging.WARNING)
                self.active_state = "activating"
                self.sub_state = "reconnecting"
                self.last_result = str(exc)
                self._connected = False
                await asyncio.sleep(3.0)

    def get_status(self, override_device: str | None = None) -> dict[str, Any]:
        eff_dev = (override_device if override_device is not None else self.device_path).strip()
        is_esp = eff_dev.startswith("esp32://")
        parsed_agent = parse_agent_uri(eff_dev)
        is_agent = parsed_agent is not None
        node_id = eff_dev[len("esp32://") :].strip() if is_esp else None
        agent_id = parsed_agent[0] if parsed_agent else None
        modem_key = parsed_agent[1] if parsed_agent else None
        tty_path: str | None = None

        if is_agent and agent_id and modem_key:
            from app.services.agent_manager import agent_manager

            device_present = agent_manager.is_modem_online(agent_id, modem_key)
            endpoint_label = agent_manager.get_modem_endpoint_label(agent_id, modem_key)
            rt = agent_manager.get_modem_runtime(agent_id, modem_key)
            tty_path = rt.tty_path if rt else None
            unit = f"agent@{agent_id}"
            device_type = "agent"
        elif is_esp and node_id:
            from app.services.esp32_manager import esp32_manager

            device_present = esp32_manager.is_node_online(node_id)
            endpoint_label = esp32_manager.get_node_endpoint_label(node_id)
            unit = f"esp32@{node_id}"
            device_type = "esp32"
        else:
            device_present = False
            endpoint_label = None
            unit = f"sim@{self.phone_id}"
            device_type = "none"

        eff_active = self.active_state
        eff_substate = self.sub_state
        eff_modem_state = self.modem_state
        if self.enabled and self.desired_running and not device_present:
            eff_active = "activating"
            eff_substate = "waiting-device"
            eff_modem_state = (
                "ESP32 Disconnected"
                if is_esp
                else ("Agent Disconnected" if is_agent else "Waiting for Agent")
            )

        return {
            "unit": unit,
            "configured_device": eff_dev,
            "service_enabled": self.enabled,
            "service_active": eff_active,
            "service_substate": eff_substate,
            "service_pid": os.getpid() if eff_active == "active" else None,
            "service_started_at": self.started_at if eff_active == "active" else None,
            "service_result": self.last_result,
            "device_present": device_present,
            "symlink_target": endpoint_label,
            "endpoint_label": endpoint_label,
            "modem_state": eff_modem_state,
            "network_state": self.network_state if device_present else "Offline",
            "signal_dbm": self.signal_dbm if device_present else None,
            "csq_rssi": self.csq_rssi if device_present else None,
            "sim_used": self.sim_used,
            "sim_size": self.sim_size,
            "is_esp32": is_esp,
            "esp32_node_id": node_id,
            "is_agent": is_agent,
            "agent_id": agent_id,
            "modem_key": modem_key,
            "tty_path": tty_path,
            "device_type": device_type,
        }


class ModemManager:
    """Manages all per-SIM async remote dispatchers (Go Agent + ESP32)."""

    def __init__(self) -> None:
        self.workers: dict[str, SimModemWorker] = {}
        self.all_logs: deque[str] = deque(maxlen=1000)
        self._started = False

    async def start(self) -> None:
        if os.environ.get("DISABLE_MODEM_WORKERS") == "1":
            logger.info("ModemManager disabled via DISABLE_MODEM_WORKERS=1")
            return
        self._started = True
        await self.sync_from_db()

    async def stop(self) -> None:
        self._started = False
        tasks = [w.stop_task() for w in self.workers.values()]
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self.workers.clear()

    async def sync_from_db(self) -> None:
        if not self._started:
            return
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT phone_id, imsi, device_path, active FROM sim ORDER BY phone_id")
                rows = await cur.fetchall()

        seen_ids: set[str] = set()
        for r in rows:
            pid = str(r["phone_id"])
            imsi = str(r["imsi"] or "")
            dev = str(r["device_path"] or "").strip()
            active = bool(r["active"])

            if not dev:
                old_w = self.workers.pop(pid, None)
                if old_w is not None:
                    await old_w.stop_task()
                continue

            seen_ids.add(pid)
            if pid in self.workers:
                w = self.workers[pid]
                changed_dev = w.device_path != dev
                w.imsi = imsi
                w.device_path = dev
                w.enabled = active
                w.desired_running = active
                if changed_dev:
                    w._connected = False
                    await w._mark_offline_db()
                w.wake_event.set()
                w.start_task()
            else:
                w = SimModemWorker(self, pid, imsi, dev, active)
                self.workers[pid] = w
                w.start_task()

        for pid in list(self.workers.keys()):
            if pid not in seen_ids:
                w = self.workers.pop(pid)
                await w.stop_task()

    async def reload_sim(self, phone_id: str) -> None:
        if not self._started:
            return
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute(
                    "SELECT phone_id, imsi, device_path, active FROM sim WHERE phone_id = %s",
                    (phone_id,),
                )
                row = await cur.fetchone()

        if not row:
            w = self.workers.pop(phone_id, None)
            if w:
                await w.stop_task()
            return

        imsi = str(row["imsi"] or "")
        dev = str(row["device_path"] or "").strip()
        active = bool(row["active"])

        if not dev:
            w = self.workers.pop(phone_id, None)
            if w is not None:
                await w.stop_task()
            return

        if phone_id in self.workers:
            w = self.workers[phone_id]
            changed_dev = w.device_path != dev
            w.imsi = imsi
            w.device_path = dev
            w.enabled = active
            w.desired_running = active
            if changed_dev:
                w._connected = False
                await w._mark_offline_db()
                w.signal_dbm = None
                w.csq_rssi = None
                w.network_state = "Searching..."
                w.modem_state = "ESP32 Disconnected" if w.is_esp32 else "Agent Disconnected"
            w.wake_event.set()
            w.start_task()
        else:
            w = SimModemWorker(self, phone_id, imsi, dev, active)
            self.workers[phone_id] = w
            w.start_task()

    def notify_outbox(self, phone_id: str) -> None:
        w = self.workers.get(phone_id)
        if w is not None:
            w.wake_event.set()

    def get_worker_status(self, phone_id: str, device_path: str | None = None) -> dict[str, Any]:
        eff_dev = (device_path or "").strip() if device_path is not None else None
        if eff_dev is not None and not eff_dev:
            return {
                "unit": f"sim@{phone_id}",
                "configured_device": "",
                "service_enabled": False,
                "service_active": "inactive",
                "service_substate": "detached",
                "service_pid": None,
                "service_started_at": None,
                "service_result": "success",
                "device_present": False,
                "symlink_target": None,
                "endpoint_label": None,
                "modem_state": "No Device Attached",
                "network_state": "No Device",
                "signal_dbm": None,
                "csq_rssi": None,
                "sim_used": 0,
                "sim_size": 30,
                "is_esp32": False,
                "esp32_node_id": None,
                "is_agent": False,
                "agent_id": None,
                "modem_key": None,
                "tty_path": None,
                "device_type": "none",
            }

        w = self.workers.get(phone_id)
        if w is not None:
            return w.get_status(override_device=eff_dev)

        dev = eff_dev or ""
        is_esp = dev.startswith("esp32://")
        parsed_agent = parse_agent_uri(dev)
        is_agent = parsed_agent is not None
        node_id = dev[len("esp32://") :].strip() if is_esp else None
        agent_id = parsed_agent[0] if parsed_agent else None
        modem_key = parsed_agent[1] if parsed_agent else None
        tty_path: str | None = None

        if is_agent and agent_id and modem_key:
            from app.services.agent_manager import agent_manager

            device_present = agent_manager.is_modem_online(agent_id, modem_key)
            endpoint_label = agent_manager.get_modem_endpoint_label(agent_id, modem_key)
            rt = agent_manager.get_modem_runtime(agent_id, modem_key)
            tty_path = rt.tty_path if rt else None
            unit = f"agent@{agent_id}"
            device_type = "agent"
        elif is_esp and node_id:
            from app.services.esp32_manager import esp32_manager

            device_present = esp32_manager.is_node_online(node_id)
            endpoint_label = esp32_manager.get_node_endpoint_label(node_id)
            unit = f"esp32@{node_id}"
            device_type = "esp32"
        else:
            device_present = False
            endpoint_label = None
            unit = f"sim@{phone_id}"
            device_type = "none"

        return {
            "unit": unit,
            "configured_device": dev,
            "service_enabled": False,
            "service_active": "inactive",
            "service_substate": "dead",
            "service_pid": None,
            "service_started_at": None,
            "service_result": "success",
            "device_present": device_present,
            "symlink_target": endpoint_label,
            "endpoint_label": endpoint_label,
            "modem_state": "Stopped",
            "network_state": "Offline",
            "signal_dbm": None,
            "csq_rssi": None,
            "sim_used": 0,
            "sim_size": 30,
            "is_esp32": is_esp,
            "esp32_node_id": node_id,
            "is_agent": is_agent,
            "agent_id": agent_id,
            "modem_key": modem_key,
            "tty_path": tty_path,
            "device_type": device_type,
        }

    async def _resolve_device_uri(self, phone_id: str) -> tuple[SimModemWorker | None, str]:
        w = self.workers.get(phone_id)
        if w is not None and w.device_path:
            return w, w.device_path
        async with get_conn() as conn:
            async with conn.cursor() as cur:
                await cur.execute("SELECT device_path FROM sim WHERE phone_id = %s", (phone_id,))
                row = await cur.fetchone()
        if not row:
            raise RuntimeError(f"SIM {phone_id} not found")
        return w, str(row.get("device_path") or "").strip()

    async def flush_sim_buffer(self, phone_id: str) -> dict[str, Any]:
        w, dev = await self._resolve_device_uri(phone_id)
        parsed = parse_agent_uri(dev)
        if parsed:
            from app.services.agent_manager import agent_manager

            if w:
                w.log(f">> AT+CMGD=1,4 on agent {parsed[0]}/{parsed[1]} (Flushing SIM buffer...)")
            res = await agent_manager.flush_sim_via_agent(parsed[0], parsed[1], worker=w)
            if w:
                w.log(f"<< AT+CMGD OK: Flushed {res['deleted']} slot(s) (SIM {res['sim_used']}/{res['sim_size']})")
            return res
        if dev.startswith("esp32://"):
            from app.services.esp32_manager import esp32_manager

            node_id = dev[len("esp32://") :].strip()
            if w:
                w.log(">> AT+CMGD=1,4 on ESP32 (Flushing SIM SMS storage buffer...)")
            res = await esp32_manager.flush_sim_via_node(node_id, worker=w)
            if w:
                w.log(f"<< AT+CMGD OK: Flushed {res['deleted']} slot(s) (SIM {res['sim_used']}/{res['sim_size']})")
            return res
        raise RuntimeError(f"Modem for SIM {phone_id} is not attached to a Go Agent or ESP32 node")

    async def reinitialize_modem(self, phone_id: str) -> dict[str, Any]:
        w, dev = await self._resolve_device_uri(phone_id)
        parsed = parse_agent_uri(dev)
        if parsed:
            from app.services.agent_manager import agent_manager

            if w:
                w.log(f">> ATZ / Re-initializing modem on agent '{parsed[0]}/{parsed[1]}'...")
            if agent_manager.is_modem_online(parsed[0], parsed[1]):
                await agent_manager.dispatch_command(
                    parsed[0], "reinit", modem_key=parsed[1], payload={"hard": False}, timeout=25.0
                )
            if w:
                w.wake_event.set()
                return w.get_status()
            return self.get_worker_status(phone_id, dev)
        if dev.startswith("esp32://"):
            from app.services.esp32_manager import esp32_manager

            node_id = dev[len("esp32://") :].strip()
            if w:
                w.log(f">> ATZ / Re-initializing SIM800L on ESP32 node '{node_id}'...")
            if esp32_manager.is_node_online(node_id):
                await esp32_manager.dispatch_command(node_id, "reinit", timeout=25.0)
            if w:
                w.wake_event.set()
                return w.get_status()
            return self.get_worker_status(phone_id, dev)
        raise RuntimeError(f"SIM {phone_id} has no Go Agent or ESP32 device attached")

    async def hard_reset_modem(self, phone_id: str) -> dict[str, Any]:
        w, dev = await self._resolve_device_uri(phone_id)
        parsed = parse_agent_uri(dev)
        if parsed:
            from app.services.agent_manager import agent_manager

            if w:
                w.log(f">> AT+CFUN=1,1 hard reset on agent '{parsed[0]}/{parsed[1]}'...")
            res = await agent_manager.dispatch_command(
                parsed[0], "hard_reset", modem_key=parsed[1], payload={"hard": True}, timeout=35.0
            )
            if w:
                w.log(f"<< Hard reset complete on '{parsed[0]}/{parsed[1]}': {res.get('message', 'OK')}")
            return {"ok": True, "phone_id": phone_id, "agent_id": parsed[0], "modem_key": parsed[1], "action": "hard_reset", **res}
        if dev.startswith("esp32://"):
            from app.services.esp32_manager import esp32_manager

            node_id = dev[len("esp32://") :].strip()
            if w:
                w.log(f">> GPIO Hard Reset on ESP32 node '{node_id}'...")
            res = await esp32_manager.dispatch_command(node_id, "hard_reset", timeout=35.0)
            if w:
                w.log(f"<< GPIO Hard Reset complete on '{node_id}': {res.get('message', 'OK')}")
            return {"ok": True, "phone_id": phone_id, "node_id": node_id, "action": "hard_reset", **res}
        raise RuntimeError(f"SIM {phone_id} has no Go Agent or ESP32 device attached")

    async def send_ussd(self, phone_id: str, code: str) -> dict[str, Any]:
        clean_code = code.strip()
        if not clean_code:
            raise ValueError("USSD code cannot be empty")
        w, dev = await self._resolve_device_uri(phone_id)
        if w:
            w.log(f'>> AT+CUSD=1,"{clean_code}",15')

        parsed = parse_agent_uri(dev)
        if parsed:
            from app.services.agent_manager import agent_manager

            res = await agent_manager.dispatch_command(
                parsed[0],
                "ussd",
                modem_key=parsed[1],
                payload={"code": clean_code, "timeout_ms": 20000},
                timeout=30.0,
            )
            reply = str(res.get("response") or res.get("reply") or "OK")
            if w:
                w.log(f"<< +CUSD: {reply}")
            return {"ok": True, "phone_id": phone_id, "code": clean_code, "response": reply, "reply": reply}

        if dev.startswith("esp32://"):
            from app.services.esp32_manager import esp32_manager

            node_id = dev[len("esp32://") :].strip()
            res = await esp32_manager.dispatch_command(
                node_id,
                "ussd",
                payload={"code": clean_code},
                timeout=30.0,
            )
            reply = str(res.get("response") or res.get("reply") or res.get("text") or "OK")
            if w:
                w.log(f"<< +CUSD: {reply}")
            return {"ok": True, "phone_id": phone_id, "code": clean_code, "response": reply, "reply": reply}

        raise RuntimeError("USSD requires a Go Agent modem or ESP32 T-Call node attached to this SIM")

    async def send_at_command(self, phone_id: str, command: str) -> dict[str, Any]:
        clean_cmd = command.strip()
        if not clean_cmd.upper().startswith("AT"):
            raise ValueError("AT command must start with 'AT'")
        w, dev = await self._resolve_device_uri(phone_id)
        if w:
            w.log(f">> {clean_cmd}")

        parsed = parse_agent_uri(dev)
        if parsed:
            from app.services.agent_manager import agent_manager

            res = await agent_manager.dispatch_command(
                parsed[0],
                "at",
                modem_key=parsed[1],
                payload={"command": clean_cmd, "timeout_ms": 10000},
                timeout=20.0,
            )
            reply = str(res.get("response") or "OK")
            if w:
                w.log(f"<< {reply}")
            return {"ok": True, "phone_id": phone_id, "command": clean_cmd, "response": reply}

        if dev.startswith("esp32://"):
            from app.services.esp32_manager import esp32_manager

            node_id = dev[len("esp32://") :].strip()
            res = await esp32_manager.dispatch_command(
                node_id,
                "at",
                payload={"command": clean_cmd},
                timeout=20.0,
            )
            reply = str(res.get("response") or "OK")
            if w:
                w.log(f"<< {reply}")
            return {"ok": True, "phone_id": phone_id, "command": clean_cmd, "response": reply}

        raise RuntimeError("Interactive AT console requires a Go Agent modem or ESP32 T-Call node")

    async def remove_worker(self, phone_id: str) -> None:
        w = self.workers.pop(phone_id, None)
        if w is not None:
            await w.stop_task()

    async def control_worker(
        self,
        phone_id: str,
        imsi: str | None,
        device_path: str | None,
        action: str,
    ) -> dict[str, Any]:
        eff_imsi = (imsi or "").strip()
        eff_dev = (device_path or "").strip()
        w = self.workers.get(phone_id)
        if w is None and self._started and eff_dev:
            w = SimModemWorker(self, phone_id, eff_imsi, eff_dev, enabled=True)
            self.workers[phone_id] = w
            w.start_task()

        if action in ("install", "start", "enable", "restart"):
            if w is not None:
                w.imsi = eff_imsi or w.imsi
                if eff_dev:
                    w.device_path = eff_dev
                w.enabled = True
                w.desired_running = True
                if action in ("install", "restart"):
                    w._connected = False
                w.wake_event.set()
                w.log(f"Worker action '{action}' applied.")
        elif action in ("uninstall", "stop", "disable"):
            if w is not None:
                if action in ("uninstall", "disable"):
                    w.enabled = False
                w.desired_running = False
                w._connected = False
                await w._mark_offline_db()
                w.active_state = "inactive"
                w.sub_state = "dead"
                w.modem_state = "Stopped"
                w.started_at = None
                w.wake_event.set()
                w.log(f"Worker action '{action}' applied.")
        else:
            raise ValueError(f"Unsupported service action: {action}")

        st = self.get_worker_status(phone_id, eff_dev)
        st["action"] = action
        return st

    def get_logs(self, phone_id: str | None = None, lines: int = 150) -> str:
        safe_lines = max(20, min(500, int(lines)))
        if phone_id:
            w = self.workers.get(phone_id)
            if w is None or not w.logs:
                return f"No worker logs yet for SIM {phone_id}."
            return "\n".join(list(w.logs)[-safe_lines:])
        if not self.all_logs:
            return "No modem worker logs yet."
        return "\n".join(list(self.all_logs)[-safe_lines:])


modem_manager = ModemManager()
