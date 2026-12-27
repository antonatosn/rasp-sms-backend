from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import secrets
import time
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, Field

from app.auth import CurrentUser, require_admin
from app.services.audit_service import extract_client_ip, raise_safe_http_error, record_security_event
from app.services.esp32_manager import esp32_manager

logger = logging.getLogger("sms.esp32_router")

router = APIRouter(prefix="/api/esp32", tags=["esp32"])

# In-memory short-lived store for OTA .bin uploads: token -> (created_mono, bytes, filename)
_ota_blobs: dict[str, tuple[float, bytes, str]] = {}
_OTA_TTL_SEC = 600.0
# Periodic server-side JSON keepalive so the ESP32 WS client resets its 65 s stale-frame
# timer even when no commands or ACKs are in flight.
ESP32_WS_KEEPALIVE_SEC = 30.0


def _prune_ota_blobs() -> None:
    now = time.monotonic()
    expired = [tok for tok, (ts, _, _) in _ota_blobs.items() if (now - ts) > _OTA_TTL_SEC]
    for tok in expired:
        _ota_blobs.pop(tok, None)


class ProvisionEsp32NodeBody(BaseModel):
    node_id: str = Field(..., min_length=2, max_length=64)
    label: str = Field("", max_length=120)
    phone_id: str | None = Field(None, max_length=32)
    sim_label: str = Field("", max_length=120)
    sim_color: str = Field("#10b981", max_length=16)
    color: str | None = Field(None, max_length=16)
    board_revision: str = Field("auto", max_length=32)
    server_origin: str | None = Field(None, max_length=200)
    create_sim: bool = True


class RotateKeyBody(BaseModel):
    server_origin: str | None = Field(None, max_length=200)


class RenameEsp32NodeBody(BaseModel):
    new_node_id: str | None = Field(None, max_length=64)
    label: str | None = Field(None, max_length=120)
    phone_id: str | None = Field(None, max_length=32)
    push_to_device: bool = True


class DiscoverPhoneNumberBody(BaseModel):
    peer_phone_id: str | None = Field(None, max_length=32)
    target_number: str | None = Field(None, max_length=32)
    ussd_code: str | None = Field(None, max_length=32)
    allow_ussd: bool = True
    allow_call: bool = True
    allow_sms: bool = True
    apply_rename: bool = False
    write_to_sim: bool = False


class Esp32CommandBody(BaseModel):
    type: str = Field(..., min_length=2, max_length=32)
    payload: dict[str, Any] = Field(default_factory=dict)
    timeout: float = Field(30.0, ge=2.0, le=90.0)


def _infer_origin(request: Request, explicit_origin: str | None = None) -> str:
    if explicit_origin and explicit_origin.strip():
        return explicit_origin.strip().rstrip("/")
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme or "https"
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or "sms.example.com"
    return f"{proto}://{host}".rstrip("/")


def _extract_http_credentials(request: Request, body: dict[str, Any] | None = None) -> tuple[str, str]:
    node_id = (
        request.headers.get("x-esp32-node")
        or request.query_params.get("node_id")
        or (str(body.get("node_id") or "") if body else "")
    ).strip()

    auth_hdr = request.headers.get("authorization") or ""
    bearer_key = ""
    if auth_hdr.lower().startswith("bearer "):
        bearer_key = auth_hdr[7:].strip()

    api_key = (
        request.headers.get("x-esp32-key")
        or bearer_key
        or request.query_params.get("token")
        or (str(body.get("api_key") or "") if body else "")
    ).strip()
    return node_id, api_key


# ---------------------------------------------------------------------------
# Admin Endpoints (Node Provisioning, Key Rotation, Telemetry, Commands)
# ---------------------------------------------------------------------------


@router.get("/nodes")
async def api_list_esp32_nodes(_: CurrentUser = Depends(require_admin)):
    return await esp32_manager.list_nodes()


@router.post("/nodes")
async def api_provision_esp32_node(
    body: ProvisionEsp32NodeBody,
    request: Request,
    admin: CurrentUser = Depends(require_admin),
):
    origin = _infer_origin(request, body.server_origin)
    effective_color = body.color or body.sim_color or "#10b981"
    try:
        res = await esp32_manager.provision_node(
            node_id=body.node_id,
            label=body.label,
            phone_id=body.phone_id,
            sim_label=body.sim_label,
            sim_color=effective_color,
            board_revision=body.board_revision,
            server_origin=origin,
            create_sim=body.create_sim,
        )
        prov_id = (res.get("node_id") if isinstance(res, dict) else None) or body.node_id
        await record_security_event(
            "esp32_node_created",
            severity="warn",
            actor_user_id=admin.id,
            actor_username=admin.username,
            client_ip=extract_client_ip(request),
            target=str(prov_id),
            detail=f"Provisioned ESP32 node '{prov_id}' (board_revision={body.board_revision}, create_sim={body.create_sim})",
            alert_event="security.admin_action",
        )
        return {"ok": True, **res}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/nodes/{node_id}/rotate-key")
async def api_rotate_esp32_node_key(
    node_id: str,
    request: Request,
    body: RotateKeyBody | None = None,
    admin: CurrentUser = Depends(require_admin),
):
    origin = _infer_origin(request, body.server_origin if body else None)
    try:
        res = await esp32_manager.rotate_node_key(node_id=node_id, server_origin=origin)
        await record_security_event(
            "esp32_key_rotated",
            severity="warn",
            actor_user_id=admin.id,
            actor_username=admin.username,
            client_ip=extract_client_ip(request),
            target=node_id,
            detail=f"Rotated API key for ESP32 node '{node_id}'",
            alert_event="security.admin_action",
        )
        return {"ok": True, **res}
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"ESP32 node '{node_id}' not found") from exc


@router.patch("/nodes/{node_id}")
async def api_rename_esp32_node(
    node_id: str,
    body: RenameEsp32NodeBody,
    _: CurrentUser = Depends(require_admin),
):
    try:
        return await esp32_manager.rename_node(
            node_id=node_id,
            new_node_id=body.new_node_id,
            label=body.label,
            phone_id=body.phone_id,
            push_to_device=body.push_to_device,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/nodes/{node_id}/discover-number")
async def api_discover_esp32_phone_number(
    node_id: str,
    body: DiscoverPhoneNumberBody | None = None,
    _: CurrentUser = Depends(require_admin),
):
    req = body or DiscoverPhoneNumberBody()
    try:
        return await esp32_manager.discover_phone_number(
            node_id=node_id,
            peer_phone_id=req.peer_phone_id,
            target_number=req.target_number,
            ussd_code=req.ussd_code,
            allow_ussd=req.allow_ussd,
            allow_call=req.allow_call,
            allow_sms=req.allow_sms,
            apply_rename=req.apply_rename,
            write_to_sim=req.write_to_sim,
        )
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.delete("/nodes/{node_id}")
async def api_delete_esp32_node(
    node_id: str,
    request: Request,
    delete_sim: bool = Query(default=False),
    admin: CurrentUser = Depends(require_admin),
):
    deleted = await esp32_manager.delete_node(node_id, delete_sim=delete_sim)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"ESP32 node '{node_id}' not found")
    await record_security_event(
        "esp32_node_deleted",
        severity="warn",
        actor_user_id=admin.id,
        actor_username=admin.username,
        client_ip=extract_client_ip(request),
        target=node_id,
        detail=f"Deleted ESP32 node '{node_id}' (delete_sim={delete_sim})",
        alert_event="security.admin_action",
    )
    return {"ok": True, "node_id": node_id, "deleted": node_id, "delete_sim": delete_sim}


@router.post("/nodes/{node_id}/command")
async def api_send_esp32_command(
    node_id: str,
    body: Esp32CommandBody,
    request: Request,
    admin: CurrentUser = Depends(require_admin),
):
    allowed_types = {
        "at",
        "ussd",
        "send_ussd",
        "hard_reset",
        "reset_modem",
        "reinit",
        "flush_sim",
        "reboot_esp32",
        "ota_update",
        "ping",
        "send_sms",
        "get_config",
        "set_config",
        "wifi_scan",
        "diag",
        "full_diag",
        "server_diag",
        "net_ping",
        "traceroute",
        "ntp_probe",
        "view_logs",
        "clear_logs",
        "poll_sms",
        "sync_ntp",
        "pulse_pwkey",
        "locate_blink",
        "identify",
        "modem_cooldown",
        "modem_resume",
    }
    cmd_type = body.type.strip().lower()
    if cmd_type not in allowed_types:
        raise HTTPException(status_code=400, detail=f"Unsupported command type: {cmd_type}")
    non_throwing_types = {
        "at",
        "ussd",
        "send_ussd",
        "flush_sim",
        "diag",
        "full_diag",
        "server_diag",
        "net_ping",
        "traceroute",
        "ntp_probe",
        "view_logs",
        "clear_logs",
        "poll_sms",
        "sync_ntp",
        "pulse_pwkey",
        "locate_blink",
        "identify",
        "modem_cooldown",
        "modem_resume",
    }
    if cmd_type == "modem_cooldown" and body.payload and "duration_sec" in body.payload:
        raw_dur = body.payload.get("duration_sec")
        if isinstance(raw_dur, bool) or not isinstance(raw_dur, int) or raw_dur < 0 or raw_dur > 1800:
            raise HTTPException(status_code=400, detail="duration_sec must be an integer between 0 and 1800")
    try:
        if cmd_type == "flush_sim":
            payload = body.payload or {}
            if bool(payload.get("force")) and not payload.get("confirm") and not payload.get("unconfirmed"):
                res = await esp32_manager.flush_sim_via_node(node_id=node_id, force=True)
            else:
                res = await esp32_manager.dispatch_command(
                    node_id=node_id,
                    cmd_type="flush_sim",
                    payload=payload,
                    timeout=max(float(body.timeout), 65.0),
                    raise_on_error=False,
                )
                rem = res.get("remaining")
                if isinstance(rem, list) and rem:
                    archived = await esp32_manager.archive_sim_pdus(node_id, rem)
                    res = {**res, "archived": len(archived)}
        else:
            res = await esp32_manager.dispatch_command(
                node_id=node_id,
                cmd_type=cmd_type,
                payload=body.payload,
                timeout=body.timeout,
                raise_on_error=(cmd_type not in non_throwing_types),
            )
        await record_security_event(
            "esp32_command_sent",
            severity="warn",
            actor_user_id=admin.id,
            actor_username=admin.username,
            client_ip=extract_client_ip(request),
            target=node_id,
            detail=f"Sent command '{cmd_type}' to ESP32 node '{node_id}'",
            alert_event="security.admin_action",
        )
        return {"ok": True, "node_id": node_id, "command": cmd_type, "result": res}
    except Exception as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@router.get("/nodes/{node_id}/sim-archive")
async def api_list_esp32_sim_archive(
    node_id: str,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    _: CurrentUser = Depends(require_admin),
):
    return await esp32_manager.list_sim_archive(node_id=node_id, limit=limit, offset=offset)


@router.delete("/nodes/{node_id}/sim-archive/{archive_id}")
async def api_delete_esp32_sim_archive_entry(
    node_id: str,
    archive_id: int,
    _: CurrentUser = Depends(require_admin),
):
    deleted = await esp32_manager.delete_sim_archive_entry(node_id=node_id, archive_id=archive_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Archive entry {archive_id} not found for node '{node_id}'")
    return {"ok": True, "node_id": node_id, "deleted_id": archive_id}


@router.post("/nodes/{node_id}/ota-upload")
async def api_upload_esp32_ota_bin(
    node_id: str,
    request: Request,
    admin: CurrentUser = Depends(require_admin),
):
    _prune_ota_blobs()
    raw = await request.body()
    ctype = (request.headers.get("content-type") or "").lower()
    filename = request.headers.get("x-filename") or "firmware.bin"
    data = raw
    if "multipart/form-data" in ctype and b"\r\n\r\n" in raw:
        # Extract binary payload from single-part multipart body without requiring python-multipart
        header_end = raw.find(b"\r\n\r\n") + 4
        tail_bound = raw.rfind(b"\r\n--")
        if tail_bound > header_end:
            data = raw[header_end:tail_bound]
    if not data or len(data) < 1024:
        raise HTTPException(status_code=400, detail="Invalid or empty .bin firmware file")
    if len(data) > 4 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Firmware file exceeds 4MB ESP32 flash limit")

    token = secrets.token_urlsafe(24)
    sha256_hex = hashlib.sha256(data).hexdigest()
    _ota_blobs[token] = (time.monotonic(), data, filename)

    origin = _infer_origin(request)
    ota_url = f"{origin}/api/esp32/ota-bin/{token}.bin"
    try:
        res = await esp32_manager.dispatch_command(
            node_id=node_id,
            cmd_type="ota_update",
            payload={"url": ota_url, "sha256": sha256_hex},
            timeout=85.0,
        )
        await record_security_event(
            "esp32_ota_uploaded",
            severity="warn",
            actor_user_id=admin.id,
            actor_username=admin.username,
            client_ip=extract_client_ip(request),
            target=node_id,
            detail=f"Uploaded OTA firmware to ESP32 node '{node_id}' (size_bytes={len(data)}, sha256={sha256_hex[:16]})",
            alert_event="security.admin_action",
        )
        return {
            "ok": True,
            "node_id": node_id,
            "filename": filename,
            "size_bytes": len(data),
            "sha256": sha256_hex,
            "ota_url": ota_url,
            "result": res,
        }
    except Exception as exc:
        _ota_blobs.pop(token, None)
        raise_safe_http_error(exc, f"OTA update failed for ESP32 node '{node_id}'", status_code=503, log=logger)


@router.get("/ota-bin/{token}.bin")
async def api_serve_esp32_ota_bin(token: str):
    _prune_ota_blobs()
    # Single-use download token: burn immediately upon fetch
    entry = _ota_blobs.pop(token, None)
    if not entry:
        raise HTTPException(status_code=404, detail="OTA firmware token expired or not found")
    _, blob, filename = entry
    return Response(
        content=blob,
        media_type="application/octet-stream",
        headers={
            "Content-Length": str(len(blob)),
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Firmware-SHA256": hashlib.sha256(blob).hexdigest(),
        },
    )


# ---------------------------------------------------------------------------
# ESP32 T-Call Hardware Endpoints (HTTP Fallback + Bidirectional WebSocket)
# ---------------------------------------------------------------------------


@router.post("/heartbeat")
async def api_esp32_heartbeat(request: Request):
    try:
        payload = await request.json()
        if not isinstance(payload, dict):
            payload = {}
    except Exception:
        payload = {}

    node_id, api_key = _extract_http_credentials(request, payload)
    auth_row = await esp32_manager.authenticate_node(node_id, api_key)
    if not auth_row:
        raise HTTPException(status_code=401, detail="Invalid ESP32 node_id or api_key")

    sess = esp32_manager.get_or_create_session(node_id, auth_row.get("phone_id"))
    ack = await esp32_manager.handle_node_event(node_id, {"type": "telemetry", **payload})

    # Drain up to 10 queued commands for HTTP-polling nodes
    commands: list[dict[str, Any]] = []
    while sess.pending_commands and len(commands) < 10:
        commands.append(sess.pending_commands.popleft())

    return {**ack, "commands": commands}


@router.post("/events")
async def api_esp32_events(request: Request):
    try:
        raw_body = (await request.body()).decode("utf-8", errors="replace")
        payload = json.loads(raw_body, strict=False)
        if not isinstance(payload, dict):
            raise ValueError("Payload must be a JSON object")
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON payload")

    node_id, api_key = _extract_http_credentials(request, payload)
    auth_row = await esp32_manager.authenticate_node(node_id, api_key)
    if not auth_row:
        raise HTTPException(status_code=401, detail="Invalid ESP32 node_id or api_key")

    esp32_manager.get_or_create_session(node_id, auth_row.get("phone_id"))
    res = await esp32_manager.handle_node_event(node_id, payload)
    if payload.get("event_id") is not None and isinstance(res, dict):
        return {**res, "event_id": payload["event_id"]}
    return res


@router.websocket("/ws")
async def api_esp32_websocket(ws: WebSocket):
    await ws.accept()

    # Check if credentials were provided in handshake headers or query parameters
    auth_hdr = ws.headers.get("authorization") or ""
    bearer_key = auth_hdr[7:].strip() if auth_hdr.lower().startswith("bearer ") else ""
    node_id = (ws.headers.get("x-esp32-node") or ws.query_params.get("node_id") or "").strip()
    api_key = (ws.headers.get("x-esp32-key") or bearer_key or ws.query_params.get("token") or "").strip()

    auth_row = await esp32_manager.authenticate_node(node_id, api_key) if (node_id and api_key) else None
    keepalive_task: asyncio.Task[None] | None = None

    try:
        if not auth_row:
            # Expect the first frame to be {"type": "hello", "node_id": "...", "api_key": "..."}
            first_raw = await ws.receive_text()
            first_msg = json.loads(first_raw, strict=False)
            if not isinstance(first_msg, dict):
                await ws.close(code=4400)
                return
            node_id = str(first_msg.get("node_id") or node_id).strip()
            api_key = str(first_msg.get("api_key") or api_key).strip()
            auth_row = await esp32_manager.authenticate_node(node_id, api_key)
            if not auth_row:
                await ws.send_json({"type": "error", "error": "Unauthorized ESP32 node"})
                await ws.close(code=4401)
                return
            await esp32_manager.attach_websocket(node_id, auth_row.get("phone_id"), ws)
            res = await esp32_manager.handle_node_event(node_id, first_msg)
            await ws.send_json({"type": "hello_ack", **res})
        else:
            await esp32_manager.attach_websocket(node_id, auth_row.get("phone_id"), ws)
            await ws.send_json(
                {
                    "type": "hello_ack",
                    "ok": True,
                    "node_id": node_id,
                    "phone_id": auth_row.get("phone_id"),
                }
            )

        async def _keepalive_loop() -> None:
            try:
                while True:
                    await asyncio.sleep(ESP32_WS_KEEPALIVE_SEC)
                    await ws.send_json({"type": "ping"})
            except (asyncio.CancelledError, WebSocketDisconnect, RuntimeError):
                return
            except Exception:
                return

        keepalive_task = asyncio.create_task(_keepalive_loop())

        while True:
            raw_text = await ws.receive_text()
            try:
                msg = json.loads(raw_text, strict=False)
            except Exception as parse_exc:
                safe_id = str(node_id or "").replace("\r", "").replace("\n", "")
                logger.warning(
                    "ESP32 %s sent malformed JSON frame (len=%d): %s",
                    safe_id,
                    len(raw_text),
                    parse_exc,
                )
                continue
            if not isinstance(msg, dict):
                continue
            msg_type = str(msg.get("type") or "").strip().lower()
            event_id = msg.get("event_id")
            if msg_type == "ping":
                sess = esp32_manager.sessions.get(node_id)
                if sess is not None:
                    sess.last_seen_mono = time.monotonic()
                await ws.send_json({"type": "pong"})
                continue
            try:
                res = await esp32_manager.handle_node_event(node_id, msg)
            except Exception as ev_exc:
                safe_id = str(node_id or "").replace("\r", "").replace("\n", "")
                safe_type = str(msg_type or "").replace("\r", "").replace("\n", "")[:64]
                safe_err = str(ev_exc).replace("\r", "").replace("\n", "")[:300]
                logger.warning("ESP32 %s event '%s' failed: %s", safe_id, safe_type, safe_err)
                ack_err: dict[str, Any] = {"type": "ack", "ok": False, "error": str(ev_exc)}
                if event_id is not None:
                    ack_err["event_id"] = event_id
                await ws.send_json(ack_err)
                continue
            if msg_type not in ("cmd_result", "cmd_queued", "pong") and isinstance(res, dict):
                ack_out: dict[str, Any] = {"type": "ack", **res}
                if event_id is not None:
                    ack_out["event_id"] = event_id
                await ws.send_json(ack_out)

    except WebSocketDisconnect:
        pass
    except Exception as exc:
        safe_id = str(node_id or "").replace("\r", "").replace("\n", "")
        safe_exc = str(exc).replace("\r", "").replace("\n", "")[:300]
        logger.warning("ESP32 WebSocket closed unexpectedly for %s: %s", safe_id, safe_exc)
    finally:
        if keepalive_task is not None:
            keepalive_task.cancel()
            try:
                await keepalive_task
            except asyncio.CancelledError:
                pass
        if node_id:
            await esp32_manager.detach_websocket(node_id, ws)
