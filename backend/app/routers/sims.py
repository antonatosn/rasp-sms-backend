import asyncio
import logging
import re
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel

from app.auth import CurrentUser, get_current_user, require_admin
from app.db import get_conn
from app.services.agent_manager import parse_agent_uri
from app.services.audit_service import extract_client_ip, raise_safe_http_error, record_security_event
from app.services.forward_service import send_test_forward_email
from app.services.modem_manager import modem_manager
from app.services.notification_crypto import EMAIL_CHANNEL_TYPES, sanitize_log_value
from app.services.notification_service import notification_service
from app.services.system_manager import get_sim_service_status

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/sims", tags=["sims"])


class SimUpdateRequest(BaseModel):
    label: str | None = None
    color: str | None = None
    imsi: str | None = None
    device_path: str | None = None
    active: bool | None = None
    forward_enabled: bool | None = None
    forward_emails: list[str] | None = None
    forward_sender: str | None = None
    forward_channel_ids: list[int] | None = None


class ForwardTestRequest(BaseModel):
    channel_ids: list[int] | None = None


class UssdRequest(BaseModel):
    code: str


class AtCommandRequest(BaseModel):
    command: str


@router.get("")
async def list_sims(user: CurrentUser = Depends(get_current_user)):
    if not user.allowed_sims and not user.is_admin:
        return []
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """
                WITH inbox_stats AS (
                    SELECT
                        m.phone_id,
                        count(*) FILTER (WHERE m.read_at IS NULL) AS unread_count,
                        count(*) AS inbox_count
                    FROM inbox_meta m
                    JOIN inbox i ON i."ID" = m.inbox_id
                    WHERE m.deleted_in_ui = false
                      AND (i."TextDecoded" <> '' OR i."UDH" = '')
                      AND (%s OR m.phone_id = ANY(%s))
                    GROUP BY m.phone_id
                ),
                outbound_stats AS (
                    SELECT
                        o.phone_id,
                        count(*) AS sent_count
                    FROM outbound_message o
                    WHERE o.deleted_in_ui = false
                      AND (%s OR o.phone_id = ANY(%s))
                    GROUP BY o.phone_id
                )
                SELECT
                    s.phone_id,
                    s.label,
                    s.color,
                    s.imsi,
                    s.device_path,
                    s.active,
                    s.forward_enabled,
                    s.forward_emails,
                    s.forward_sender,
                    s.forward_channel_ids,
                    p."IMEI" AS imei,
                    p."NetName" AS net_name,
                    p."NetCode" AS net_code,
                    p."Signal" AS signal,
                    p."Battery" AS battery,
                    p."UpdatedInDB" AS last_seen,
                    p."TimeOut" AS timeout_at,
                    (p."TimeOut" IS NOT NULL AND p."TimeOut" >= LOCALTIMESTAMP(0) - INTERVAL '60 seconds') AS online,
                    COALESCE(ist.unread_count, 0) AS unread_count,
                    COALESCE(ist.inbox_count, 0) AS inbox_count,
                    COALESCE(ost.sent_count, 0) AS sent_count
                FROM sim s
                LEFT JOIN LATERAL (
                    SELECT *
                    FROM phones p
                    WHERE p."ID" = s.phone_id
                    ORDER BY p."UpdatedInDB" DESC
                    LIMIT 1
                ) p ON true
                LEFT JOIN inbox_stats ist ON ist.phone_id = s.phone_id
                LEFT JOIN outbound_stats ost ON ost.phone_id = s.phone_id
                WHERE (%s OR s.phone_id = ANY(%s))
                ORDER BY s.active DESC, s.phone_id ASC
                """,
                (
                    user.is_admin,
                    user.allowed_sims,
                    user.is_admin,
                    user.allowed_sims,
                    user.is_admin,
                    user.allowed_sims,
                ),
            )
            rows = await cur.fetchall()

    svc_statuses = await asyncio.gather(
        *(get_sim_service_status(r["phone_id"], r["device_path"]) for r in rows)
    )
    result = []
    for r, svc in zip(rows, svc_statuses):
        item = dict(r)
        dev_path = str(item.get("device_path") or "").strip()
        is_esp32 = bool(svc.get("is_esp32", dev_path.startswith("esp32://")))
        is_agent = bool(svc.get("is_agent", parse_agent_uri(dev_path) is not None))
        device_type = "esp32" if is_esp32 else ("agent" if is_agent else "none")
        if device_type == "none":
            is_online = False
        else:
            is_online = bool(item.get("active") and svc.get("device_present"))

        item["online"] = is_online
        item["device_type"] = device_type
        item["device_present"] = svc["device_present"]
        item["symlink_target"] = svc.get("symlink_target")
        item["endpoint_label"] = svc.get("endpoint_label")
        item["service_unit"] = svc["unit"]
        item["service_enabled"] = svc["service_enabled"]
        item["service_active"] = svc["service_active"]
        item["service_substate"] = svc["service_substate"]
        item["service_pid"] = svc["service_pid"]
        item["service_started_at"] = svc["service_started_at"]

        if is_online:
            sig_pct = item.get("signal")
            csq_val = svc.get("csq_rssi")
            dbm_val = svc.get("signal_dbm")
            if csq_val is None and isinstance(sig_pct, int) and sig_pct >= 0:
                csq_val = max(0, min(31, round((sig_pct / 100.0) * 31)))
            if dbm_val is None and csq_val is not None:
                dbm_val = -113 + (2 * csq_val)
            item["modem_state"] = svc.get("modem_state") or "Idle"
            item["network_state"] = svc.get("network_state") or (
                "Registered (Home)" if item.get("net_name") else "Searching..."
            )
            item["signal_dbm"] = dbm_val
            item["csq_rssi"] = csq_val
        else:
            item["signal"] = None
            item["signal_dbm"] = None
            item["csq_rssi"] = None
            if device_type == "none":
                item["modem_state"] = "No Device Attached"
                item["network_state"] = "No Device"
            else:
                item["modem_state"] = svc.get("modem_state") or (
                    "ESP32 Disconnected" if is_esp32 else "Agent Disconnected"
                )
                item["network_state"] = "Offline"

        item["sim_used"] = svc.get("sim_used", 0)
        item["sim_size"] = svc.get("sim_size", 30)
        item["is_esp32"] = is_esp32
        item["esp32_node_id"] = svc.get("esp32_node_id")
        item["is_agent"] = is_agent
        item["agent_id"] = svc.get("agent_id")
        item["modem_key"] = svc.get("modem_key")
        item["tty_path"] = svc.get("tty_path")

        if is_agent and svc.get("agent_id") and svc.get("modem_key"):
            from app.services.agent_manager import agent_manager

            rt = agent_manager.get_modem_runtime(str(svc["agent_id"]), str(svc["modem_key"]))
            if rt is not None and is_online:
                if rt.signal is not None:
                    item["signal"] = rt.signal
                if rt.signal_dbm is not None:
                    item["signal_dbm"] = rt.signal_dbm
                if rt.csq_rssi is not None:
                    item["csq_rssi"] = rt.csq_rssi
                if rt.net_name:
                    item["net_name"] = rt.net_name
                if rt.net_code:
                    item["net_code"] = rt.net_code
                if rt.imei:
                    item["imei"] = rt.imei
                item["sim_used"] = rt.sim_used
                item["sim_size"] = rt.sim_size
                item["network_state"] = rt.network_state

        if is_esp32 and svc.get("esp32_node_id"):
            from app.services.esp32_manager import esp32_manager

            node_id = str(svc["esp32_node_id"])
            if node_id in esp32_manager.sessions:
                tel = esp32_manager.get_node_telemetry(node_id)
                if tel.get("battery_pct") is not None:
                    item["battery"] = tel["battery_pct"]
                item["battery_mv"] = tel.get("battery_mv")
                item["charging"] = bool(tel.get("charging"))
                item["usb_power"] = tel.get("usb_power")
                item["battery_full"] = bool(tel.get("battery_full"))
                item["power_source"] = tel.get("power_source") or ""
                item["pmu_chip"] = tel.get("pmu_chip") or ""
                item["sim_vbat_mv"] = tel.get("sim_vbat_mv")
        result.append(item)
    return result


@router.post("/{phone_id}/flush-sim")
async def flush_sim_storage(phone_id: str, _: CurrentUser = Depends(require_admin)):
    try:
        res = await modem_manager.flush_sim_buffer(phone_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise_safe_http_error(exc, "Failed to flush SIM storage", status_code=400)
    return {"ok": True, **res}


@router.post("/{phone_id}/reinit")
async def reinitialize_sim_modem(phone_id: str, _: CurrentUser = Depends(require_admin)):
    try:
        st = await modem_manager.reinitialize_modem(phone_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise_safe_http_error(exc, "Failed to re-initialize modem", status_code=400)
    return {"ok": True, "status": st}


@router.post("/{phone_id}/hard-reset")
async def hard_reset_sim_modem(phone_id: str, _: CurrentUser = Depends(require_admin)):
    try:
        res = await modem_manager.hard_reset_modem(phone_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise_safe_http_error(exc, "Failed to hard-reset modem", status_code=400)
    return {"ok": True, **res}


@router.post("/{phone_id}/ussd")
async def send_sim_ussd(
    phone_id: str,
    body: UssdRequest,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
):
    if not user.can_access_sim(phone_id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied for this SIM")
    service = re.match(r"[*#]*[0-9]*", (body.code or "").strip()).group(0)[:8]
    await record_security_event(
        "sim_ussd_sent",
        severity="warn",
        actor_user_id=user.id,
        actor_username=user.username,
        client_ip=extract_client_ip(request),
        target=phone_id,
        detail=f"Sent USSD code '{service}...' to SIM '{phone_id}'",
        alert_event="security.admin_action",
    )
    try:
        res = await modem_manager.send_ussd(phone_id, body.code)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"USSD command failed: {exc}") from exc
    return res


@router.post("/{phone_id}/at-command")
async def send_sim_at_command(
    phone_id: str,
    body: AtCommandRequest,
    request: Request,
    admin: CurrentUser = Depends(require_admin),
):
    raw_cmd = (body.command or "").strip()
    cmd_verb = raw_cmd.splitlines()[0].split("=", 1)[0].split("?", 1)[0].split(" ", 1)[0][:32] if raw_cmd else "AT"
    await record_security_event(
        "sim_at_command_sent",
        severity="warn",
        actor_user_id=admin.id,
        actor_username=admin.username,
        client_ip=extract_client_ip(request),
        target=phone_id,
        detail=f"Sent AT command '{cmd_verb}' to SIM '{phone_id}'",
        alert_event="security.admin_action",
    )
    try:
        res = await modem_manager.send_at_command(phone_id, body.command)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"AT command failed: {exc}") from exc
    return res


@router.get("/{phone_id}/console-logs")
async def get_sim_console_logs(
    phone_id: str,
    lines: int = 150,
    user: CurrentUser = Depends(get_current_user),
):
    if not user.can_access_sim(phone_id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied for this SIM")
    log_text = modem_manager.get_logs(phone_id=phone_id, lines=lines)
    st = modem_manager.get_worker_status(phone_id)
    return {
        "phone_id": phone_id,
        "unit": st["unit"],
        "modem_state": st.get("modem_state", "Idle"),
        "logs": log_text,
    }


@router.patch("/{phone_id}")
async def update_sim(
    phone_id: str,
    body: SimUpdateRequest,
    request: Request,
    user: CurrentUser = Depends(get_current_user),
):
    if not user.can_access_sim(phone_id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied for this SIM")
    if (body.active is not None or body.imsi is not None or body.device_path is not None) and not user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only admin can modify SIM hardware/active state")

    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute("SELECT * FROM sim WHERE phone_id = %s", (phone_id,))
            existing = await cur.fetchone()
            if not existing:
                raise HTTPException(status_code=404, detail="SIM not found")

            if body.label is not None:
                await cur.execute("UPDATE sim SET label = %s, updated_at = now() WHERE phone_id = %s", (body.label.strip(), phone_id))
            if body.color is not None:
                await cur.execute("UPDATE sim SET color = %s, updated_at = now() WHERE phone_id = %s", (body.color.strip(), phone_id))
            if body.imsi is not None:
                await cur.execute("UPDATE sim SET imsi = %s, updated_at = now() WHERE phone_id = %s", (body.imsi.strip(), phone_id))
            if body.device_path is not None:
                await cur.execute("UPDATE sim SET device_path = %s, updated_at = now() WHERE phone_id = %s", (body.device_path.strip(), phone_id))
            if body.active is not None:
                await cur.execute("UPDATE sim SET active = %s, updated_at = now() WHERE phone_id = %s", (body.active, phone_id))
            if body.forward_enabled is not None:
                await cur.execute(
                    "UPDATE sim SET forward_enabled = %s, updated_at = now() WHERE phone_id = %s",
                    (body.forward_enabled, phone_id),
                )
            if body.forward_emails is not None:
                cleaned = [e.strip() for e in body.forward_emails if e and e.strip()]
                await cur.execute(
                    "UPDATE sim SET forward_emails = %s, updated_at = now() WHERE phone_id = %s",
                    (cleaned, phone_id),
                )
            if body.forward_sender is not None:
                await cur.execute(
                    "UPDATE sim SET forward_sender = %s, updated_at = now() WHERE phone_id = %s",
                    (body.forward_sender.strip(), phone_id),
                )
            if "forward_channel_ids" in body.model_fields_set:
                if body.forward_channel_ids is None:
                    norm_ids = None
                else:
                    seen: set[int] = set()
                    norm_ids = []
                    for cid in body.forward_channel_ids:
                        ival = int(cid)
                        if ival > 0 and ival not in seen:
                            seen.add(ival)
                            norm_ids.append(ival)
                await cur.execute(
                    "UPDATE sim SET forward_channel_ids = %s, updated_at = now() WHERE phone_id = %s",
                    (norm_ids, phone_id),
                )
            await conn.commit()

            await cur.execute("SELECT * FROM sim WHERE phone_id = %s", (phone_id,))
            updated = await cur.fetchone()
            if body.active is not None or body.imsi is not None or body.device_path is not None:
                await modem_manager.reload_sim(phone_id)
    keys = ("forward_enabled", "forward_emails", "forward_sender", "forward_channel_ids")
    changed: list[str] = []
    if updated:
        for k in keys:
            if k == "forward_channel_ids":
                if existing.get(k) != updated.get(k):
                    changed.append(k)
            elif (existing.get(k) or None) != (updated.get(k) or None):
                changed.append(k)
    if changed:
        to = ", ".join(f"{e[:1]}***@{e.rpartition('@')[2]}" for e in updated.get("forward_emails") or [])
        ch_ids = updated.get("forward_channel_ids")
        ch_summary = "auto" if ch_ids is None else (",".join(str(i) for i in ch_ids) or "none")
        await record_security_event(
            "sim_forwarding_updated",
            severity="warn",
            actor_user_id=user.id,
            actor_username=user.username,
            client_ip=extract_client_ip(request),
            target=phone_id,
            detail=(
                f"Updated SIM forwarding for '{phone_id}' "
                f"(changed: {', '.join(changed)}; enabled={bool(updated.get('forward_enabled'))}, "
                f"channels={ch_summary}, to: {to or 'nobody'})"
            ),
            alert_event="security.admin_action",
        )
    return updated


def _sanitize_channel_test_result(item: dict, *, is_admin: bool) -> dict:
    if is_admin:
        return item
    ok = bool(item.get("ok"))
    return {
        "channel_id": item.get("channel_id"),
        "channel_name": item.get("channel_name"),
        "channel_type": item.get("channel_type"),
        "provider_label": item.get("provider_label"),
        "ok": ok,
        "delivery_id": item.get("delivery_id"),
        "error_message": None if ok else "Delivery failed",
    }


@router.post("/{phone_id}/forward/test")
async def test_sim_forwarding(
    phone_id: str,
    body: ForwardTestRequest | None = None,
    user: CurrentUser = Depends(get_current_user),
):
    if not user.can_access_sim(phone_id):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied for this SIM")
    async with get_conn() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                "SELECT forward_sender, forward_emails, forward_channel_ids FROM sim WHERE phone_id = %s",
                (phone_id,),
            )
            row = await cur.fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="SIM not found")

    requested_ids = (
        body.channel_ids
        if (body is not None and "channel_ids" in body.model_fields_set)
        else row.get("forward_channel_ids")
    )
    recipients = [e.strip() for e in (row.get("forward_emails") or []) if e and e.strip()]
    sender = row.get("forward_sender") or ""

    channel_results = await notification_service.test_sim_forwarding_channels(
        phone_id,
        channel_ids=requested_ids,
        email_recipients=recipients or None,
        email_sender=sender or None,
    )
    email_channel_tested = any(
        str(r.get("channel_type") or "") in EMAIL_CHANNEL_TYPES
        for r in channel_results
    )
    needs_legacy_email_test = (
        requested_ids is None
        and bool(recipients)
        and not email_channel_tested
    )

    if channel_results:
        all_results = list(channel_results)
        if needs_legacy_email_test:
            try:
                await send_test_forward_email(phone_id, sender, recipients)
                all_results.append(
                    {
                        "channel_id": None,
                        "channel_name": "Default Email",
                        "channel_type": "email_smtp",
                        "provider_label": "Default Email",
                        "ok": True,
                        "delivery_id": None,
                        "http_status": None,
                        "response_snippet": f"Delivered to {len(recipients)} recipient(s)",
                        "error_message": None,
                    }
                )
            except Exception as exc:
                logger.warning(
                    "Default Email test forward failed for SIM %s: %s",
                    sanitize_log_value(phone_id, 32),
                    sanitize_log_value(exc, 300),
                )
                all_results.append(
                    {
                        "channel_id": None,
                        "channel_name": "Default Email",
                        "channel_type": "email_smtp",
                        "provider_label": "Default Email",
                        "ok": False,
                        "delivery_id": None,
                        "http_status": None,
                        "response_snippet": None,
                        "error_message": "Failed to send test email (check server logs)",
                    }
                )

        safe_results = [_sanitize_channel_test_result(r, is_admin=user.is_admin) for r in all_results]
        succeeded = sum(1 for r in safe_results if r["ok"])
        failed = len(safe_results) - succeeded
        if succeeded == 0:
            if user.is_admin:
                errs = "; ".join(
                    f"{r['channel_name']}: {r.get('error_message') or 'Failed'}"
                    for r in safe_results
                )
                raise HTTPException(status_code=400, detail=f"Test forward failed: {errs}")
            names = ", ".join(str(r["channel_name"]) for r in safe_results)
            raise HTTPException(
                status_code=400,
                detail=f"Test forward failed for: {names}. Contact an administrator to review delivery logs.",
            )
        return {
            "ok": True,
            "tested": len(safe_results),
            "succeeded": succeeded,
            "failed": failed,
            "channels": safe_results,
            "recipients": recipients,
        }

    # Backward-compatible legacy SMTP fallback only when no explicit channel selection was saved and recipients exist
    if needs_legacy_email_test:
        try:
            await send_test_forward_email(phone_id, sender, recipients)
        except Exception as exc:
            raise_safe_http_error(exc, "Failed to send test email", status_code=400, log=logger)
        return {
            "ok": True,
            "tested": 1,
            "succeeded": 1,
            "failed": 0,
            "channels": [],
            "recipients": recipients,
        }

    raise HTTPException(
        status_code=400,
        detail="No enabled and configured notification services are selected for this SIM.",
    )
